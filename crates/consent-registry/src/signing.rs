//! Makes the finished file: a C2PA manifest with the consents and a link to the registry's record, signed by the
//! registry's claim signer, with the sender's CAWG identity assertion over them. The sender's wallet makes that
//! signature while c2pa-rs builds the manifest.

use std::{
    io::Cursor,
    path::Path,
    sync::{Arc, Mutex},
};

use anyhow::{anyhow, bail, Result};
use c2pa::{
    identity::{
        builder::{CredentialHolder, IdentityAssertionBuilder, IdentityAssertionSigner, IdentityBuilderError},
        SignerPayload,
    },
    settings::Settings,
    Builder, BuilderIntent, Context, Reader, SigningAlg,
};
use cawg_consent_test::{c2pa_settings_toml, contract::manifest_definition, pem_chain_to_der, pki, CONSENT_LABEL};
use ciborium::Value as Cbor;
use coset::{iana, CborSerializable, CoseSign1, HeaderBuilder, SignatureContext, TaggedCborSerializable};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const REGISTRY_LABEL: &str = "cawg.registry";
const X5CHAIN: i64 = 33;
const CBOR_ASSERTION_UUID: [u8; 16] = [0x63, 0x62, 0x6F, 0x72, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71];

/// Asks the wallet: the bytes to sign, and those of each assertion it checks. Returns 64 bytes.
pub type Sign = Box<dyn Fn(&[u8], &[(String, Vec<u8>)]) -> Result<Vec<u8>> + Send + Sync>;

pub fn registry_assertion(record_url: &str) -> Value {
    json!({ "registries": [{ "url": record_url }] })
}

struct Wallet {
    sign: Sign,
    chain: Vec<Vec<u8>>,
    /// The content of `cawg.registry`, as CBOR.
    registry: Vec<u8>,
    /// Why the wallet didn't sign: c2pa-rs would only keep the text.
    failed: Arc<Mutex<Option<anyhow::Error>>>,
}

fn builder_error(e: impl std::fmt::Display) -> IdentityBuilderError {
    IdentityBuilderError::SignerError(e.to_string())
}

impl CredentialHolder for Wallet {
    fn sig_type(&self) -> &'static str {
        "cawg.x509.cose"
    }

    fn reserve_size(&self) -> usize {
        self.chain.iter().map(Vec::len).sum::<usize>() + 512
    }

    fn sign(&self, payload: &SignerPayload) -> Result<Vec<u8>, IdentityBuilderError> {
        let cbor = c2pa_cbor::to_vec(payload).map_err(|e| IdentityBuilderError::CborGenerationError(e.to_string()))?;
        let x5chain = match self.chain.as_slice() {
            [leaf] => Cbor::Bytes(leaf.clone()),
            chain => Cbor::Array(chain.iter().cloned().map(Cbor::Bytes).collect()),
        };
        let header = HeaderBuilder::new().algorithm(iana::Algorithm::EdDSA).value(X5CHAIN, x5chain).build();
        let protected = coset::ProtectedHeader { original_data: Some(header.clone().to_vec().map_err(builder_error)?), header };
        let to_be_signed = coset::sig_structure_data(SignatureContext::CoseSign1, protected.clone(), None, b"", &cbor);
        let signature = self.registry_bytes(payload).and_then(|bytes| (self.sign)(&to_be_signed, &[(REGISTRY_LABEL.into(), bytes)])).map_err(|e| {
            let text = builder_error(&e);
            *self.failed.lock().unwrap() = Some(e);
            text
        })?;
        CoseSign1 { protected, unprotected: Default::default(), payload: None, signature }.to_tagged_vec().map_err(builder_error)
    }
}

impl Wallet {
    /// The registry assertion's bytes, which c2pa-rs has hashed: made again with the salt it used.
    fn registry_bytes(&self, payload: &SignerPayload) -> Result<Vec<u8>> {
        let suffix = format!("c2pa.assertions/{REGISTRY_LABEL}");
        let reference = payload.referenced_assertions.iter().find(|r| r.url().ends_with(&suffix)).ok_or_else(|| anyhow!("the registry link is not signed"))?;
        let bytes = cbor_assertion(REGISTRY_LABEL, &self.registry, reference.salt().as_deref());
        if reference.alg().is_some_and(|alg| alg != "sha256") || Sha256::digest(&bytes).as_slice() != reference.hash().as_slice() {
            bail!("the registry link could not be made again as it was hashed");
        }
        Ok(bytes)
    }
}

/// The payload of a CBOR assertion's JUMBF superbox: what the claim hashes for it.
fn cbor_assertion(label: &str, cbor: &[u8], salt: Option<&[u8]>) -> Vec<u8> {
    fn boxed(kind: &[u8; 4], content: &[u8]) -> Vec<u8> {
        [&(content.len() as u32 + 8).to_be_bytes()[..], kind, content].concat()
    }
    let salted = salt.map(|s| boxed(b"c2sh", s)).unwrap_or_default();
    // Requestable and labelled; with a salt, private data too
    let toggles = if salt.is_some() { 0x13 } else { 0x03 };
    let description = [&CBOR_ASSERTION_UUID[..], &[toggles], label.as_bytes(), &[0], &salted].concat();
    [boxed(b"jumd", &description), boxed(b"cbor", cbor)].concat()
}

/// Signs `asset` (JPEG). Blocks while the wallet signs.
pub fn finish(root: &Path, asset: &[u8], consents: &[Value], record_url: &str, chain: Vec<Vec<u8>>, sign: Sign) -> Result<Vec<u8>> {
    let settings = Settings::new().with_toml(&c2pa_settings_toml(root, false)?)?;
    let context = Context::new().with_settings(settings)?.into_shared();
    let link = registry_assertion(record_url);
    let mut definition = manifest_definition(consents, "consent-registry");
    definition["assertions"].as_array_mut().expect("made above").push(json!({ "label": REGISTRY_LABEL, "created": false, "data": link }));
    let mut builder = Builder::from_shared_context(&context).with_definition(definition.to_string().as_str())?;
    // The upload becomes the parent ingredient, so any Content Credentials it has are kept
    builder.set_intent(BuilderIntent::Edit);

    let claim = c2pa_raw_crypto::signer_from_private_key(pki(root, "claim-signer.key")?.as_bytes(), SigningAlg::Es256)?;
    let mut signer = IdentityAssertionSigner::new(claim, pem_chain_to_der(&pki(root, "claim-signer.chain.pem")?)?);
    let failed = Arc::new(Mutex::new(None));
    let wallet = Wallet { sign, chain, registry: c2pa_cbor::to_vec(&link).map_err(|e| anyhow!("CBOR: {e}"))?, failed: failed.clone() };
    let mut identity = IdentityAssertionBuilder::for_credential_holder(wallet);
    identity.add_referenced_assertions(&[CONSENT_LABEL, REGISTRY_LABEL]);
    signer.add_identity_assertion(identity);

    let mut out = Cursor::new(Vec::new());
    let done = builder.sign(&signer, "image/jpeg", &mut Cursor::new(asset), &mut out);
    if let Some(error) = failed.lock().unwrap().take() {
        return Err(error);
    }
    done?;
    Ok(out.into_inner())
}

/// The file's identity assertion as CBOR, for the wallet to compare with what it signed.
pub fn identity_assertion(root: &Path, file: &[u8]) -> Result<Vec<u8>> {
    let settings = Settings::new().with_toml(&c2pa_settings_toml(root, false)?)?;
    let reader = Reader::from_shared_context(&Context::new().with_settings(settings)?.into_shared()).with_stream("image/jpeg", Cursor::new(file))?;
    let detailed: Value = serde_json::from_str(&reader.detailed_json())?;
    let assertion = &detailed["manifests"][reader.active_label().unwrap_or_default()]["assertion_store"]["cawg.identity"];
    let text = |v: &Value| v.as_str().map(|s| Cbor::Text(s.into())).ok_or_else(|| anyhow!("the identity assertion is not as expected"));
    let named = |name: &str, value: Cbor| (Cbor::Text(name.into()), value);
    let payload = &assertion["signer_payload"];
    let mut references = Vec::new();
    for r in payload["referenced_assertions"].as_array().ok_or_else(|| anyhow!("no identity assertion"))? {
        let mut reference = vec![named("url", text(&r["url"])?)];
        if !r["alg"].is_null() {
            reference.push(named("alg", text(&r["alg"])?));
        }
        reference.push(named("hash", Cbor::Bytes(bytes(&r["hash"])?)));
        references.push(Cbor::Map(reference));
    }
    let whole = Cbor::Map(vec![
        named("signer_payload", Cbor::Map(vec![named("referenced_assertions", Cbor::Array(references)), named("sig_type", text(&payload["sig_type"])?)])),
        named("signature", Cbor::Bytes(bytes(&assertion["signature"])?)),
        named("pad1", Cbor::Bytes(bytes(&assertion["pad1"])?)),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&whole, &mut out)?;
    Ok(out)
}

/// Bytes as c2pa-rs writes them in JSON: a list of numbers, or base64 (some as `b64'…'`).
fn bytes(v: &Value) -> Result<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    match v {
        Value::String(s) => Ok(STANDARD.decode(s.strip_prefix("b64'").and_then(|s| s.strip_suffix('\'')).unwrap_or(s))?),
        Value::Array(a) => a.iter().map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()).ok_or_else(|| anyhow!("not a byte"))).collect(),
        _ => bail!("not bytes"),
    }
}
