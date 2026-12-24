//! Consent with a mobile document (ISO/IEC 18013-5), over OpenID4VP.
//!
//! What a mobile document signs can't be put in a public file, so it stays here: the holder agrees to the consent, named by
//! its hash, as transaction data, and the registry signs the credential for them with its own certificate.

use std::time::Duration;

use anyhow::{anyhow, bail, Context as _, Result};
use owt_agent::Agent;
use owt_didcomm::{did::key::did_key_url, P256KeyPair};
use owt_vc::{
    transaction::{CONSENT_TRANSACTION, WITHDRAWAL_TRANSACTION},
    x509::Certificate,
};
use owt_verifier::{OpenIdConfig, OpenIdOptions, PresentedCredential, SessionState, TrustedIssuer, Verifier, VerifierConfig};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::model::Media;

const QUERY: &str = "id";
const LONGEST: usize = 300;

#[derive(Clone)]
pub struct MdocConfig {
    pub doc_type: String,
    /// Where the document has `given_name` and `family_name`.
    pub namespace: String,
    /// The certificates that issuers' certificates must lead to.
    pub issuers: Vec<Certificate>,
}

impl MdocConfig {
    /// None without `MDOC_ISSUER_CA`, a file of PEM certificates.
    pub fn from_env() -> Result<Option<Self>> {
        let var = |name: &str| std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let Some(path) = var("MDOC_ISSUER_CA") else { return Ok(None) };
        let pem = std::fs::read_to_string(&path).with_context(|| format!("MDOC_ISSUER_CA {path}"))?;
        Ok(Some(Self {
            doc_type: var("MDOC_TYPE").unwrap_or_else(|| "org.iso.18013.5.1.mDL".into()),
            namespace: var("MDOC_NAMESPACE").unwrap_or_else(|| "org.iso.18013.5.1".into()),
            issuers: owt_vc::x509::parse_pem_chain(&pem).map_err(|e| anyhow!("MDOC_ISSUER_CA: {e}"))?,
        }))
    }
}

pub struct Mdocs {
    config: MdocConfig,
    verifier: Verifier,
}

/// Who agreed, from their document.
pub struct Agreed {
    pub name: String,
    pub vouched_by: String,
    /// The did:key of the document's key.
    pub key: String,
    /// All that was shown and agreed to, to keep.
    pub evidence: Value,
}

impl Mdocs {
    pub fn new(agent: &Agent, config: MdocConfig, url: &str) -> Result<Self> {
        let key = P256KeyPair::generate();
        let openid = OpenIdConfig::with_did(&format!("{url}/openid4vp"), &did_key_url(&key.public()), key.into())?.named(crate::NAME);
        let trusted_issuers = config.issuers.iter().map(|c| TrustedIssuer::certificate(c.clone()).only_for([&config.doc_type])).collect();
        let lifetime = Duration::from_secs(10 * 60);
        let verifier = Verifier::new(agent, VerifierConfig { openid: Some(openid), trusted_issuers, lifetime, ..Default::default() })?;
        Ok(Self { config, verifier })
    }

    pub fn router(&self) -> axum::Router {
        self.verifier.openid_router()
    }

    /// Asks for the holder's name and their agreement. Returns the link to show, and the id to wait on.
    pub async fn ask(&self, transaction: Value) -> Result<(String, String)> {
        let claims: Vec<Value> = ["given_name", "family_name"].iter().map(|c| json!({ "path": [self.config.namespace, c] })).collect();
        let query = json!({ "credentials": [{ "id": QUERY, "format": "mso_mdoc", "meta": { "doctype_value": self.config.doc_type }, "claims": claims }] });
        let asked = self.verifier.request_by_openid(query, OpenIdOptions { transaction_data: vec![transaction], ..Default::default() }).await?;
        Ok((asked.link, asked.session.id))
    }

    /// Waits for the answer, and checks that it is `transaction` that they agreed to.
    pub async fn agreed(&self, session: &str, transaction: &Value) -> Result<Agreed> {
        let session = self.verifier.finished(session).await?;
        let shown = match session.state {
            SessionState::Verified { credentials } => credentials,
            SessionState::Declined { .. } => bail!("declined in the wallet"),
            SessionState::Failed { reason } => bail!("the document was not accepted: {reason}"),
            _ => bail!("nobody answered in time"),
        };
        let [shown] = shown.as_slice() else { bail!("expected one document") };
        self.check(shown, transaction)
    }

    fn check(&self, shown: &PresentedCredential, transaction: &Value) -> Result<Agreed> {
        if !shown.is_acceptable() {
            bail!("the document is not from an issuer this registry trusts, or is no longer valid");
        }
        if !shown.agreed_to.contains(transaction) {
            bail!("the document's holder did not agree to this");
        }
        let claim = |name: &str| shown.claims.get(&self.config.namespace).and_then(|ns| ns[name].as_str()).map(str::trim).filter(|v| !v.is_empty());
        let (Some(given), Some(family)) = (claim("given_name"), claim("family_name")) else { bail!("the document does not show its holder's name") };
        let key = shown.holder.clone().ok_or_else(|| anyhow!("the document is not bound to a key"))?;
        Ok(Agreed { name: format!("{given} {family}"), vouched_by: shown.issuer.clone(), key, evidence: serde_json::to_value(shown)? })
    }
}

/// Fits the wallet's limit for what a person is to read.
fn short(text: &str) -> String {
    if text.chars().count() <= LONGEST {
        return text.to_string();
    }
    text.chars().take(LONGEST - 1).chain(['…']).collect()
}

/// The consent in `credential`, for its holder to agree to. The hash is over the JCS of the credential as the sender
/// signed it, which is what goes in the file.
pub fn consent(media: &Media, credential: &Value) -> Result<Value> {
    let jcs = serde_json_canonicalizer::to_vec(credential).map_err(|e| anyhow!("JCS: {e}"))?;
    let mut out = transaction(CONSENT_TRANSACTION, media, credential);
    out["media_sha256"] = json!(media.asset_hash);
    out["asked_by"] = json!(short(&media.sender.name));
    out["credential_sha256"] = json!(owt_didcomm::encoding::b64url_encode(Sha256::digest(jcs)));
    let terms: Vec<String> = media.terms_shown().into_iter().map(|(label, value)| format!("{label}: {value}")).collect();
    if !terms.is_empty() {
        let terms = terms.join("; ");
        // Cut short, the person would agree to what they can't see
        if terms.chars().count() > LONGEST {
            bail!("the terms are too long to show in a wallet with a mobile document; use a certificate or an identity card");
        }
        out["terms"] = json!(terms);
    }
    Ok(out)
}

pub fn withdrawal(media: &Media, credential: &Value) -> Value {
    transaction(WITHDRAWAL_TRANSACTION, media, credential)
}

fn transaction(kind: &str, media: &Media, credential: &Value) -> Value {
    json!({
        "type": kind,
        "credential_ids": [QUERY],
        "transaction_data_hashes_alg": ["sha-256"],
        "statement": media.contract.statement,
        "media": short(&media.file_name),
        "credential": credential["id"],
    })
}
