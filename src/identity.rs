//! Who made a proof, when the proof itself says so.
//!
//! A participant who doesn't sign a `cawg.identity` assertion in the file
//! puts their identity in their proof, as `signerIdentity`: the certificate
//! chain for the proof's key, or an identity card bound to that key. It is
//! part of the proof options, so the proof covers it: another certificate or
//! card can't be put in its place.

use std::collections::HashMap;

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::AnyDataIntegrity;
use ssi_json_ld::ContextLoader;
use ssi_verification_methods::AnyMethod;

use crate::{did_of_vm, pem_chain_to_der, resolve_did_key, signer_cert};

const VC_V2: &str = "https://www.w3.org/ns/credentials/v2";
const MAX_CHAIN: usize = 5;
/// The purposes a signer's certificate may have: the ones the C2PA trust
/// configuration takes for `cawg.identity` (email protection, document signing).
const EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";
const DOCUMENT_SIGNING: &str = "1.3.6.1.5.5.7.3.36";

/// Who signed, and whose word that is.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Signer {
    /// `x509` or `credential`.
    pub kind: &'static str,
    pub name: String,
    /// The certificate's root, or the card's issuer.
    pub vouched_by: String,
    /// Emails the certificate attests. A card has none.
    pub emails: Vec<String>,
}

/// An issuer of identity cards that a verifier trusts to name people.
#[derive(Clone)]
pub struct CardIssuer {
    pub did_document: Value,
    /// The JSON-LD contexts its cards use, by URL. Others are refused, since
    /// a context decides what a card's fields mean.
    pub contexts: HashMap<String, Value>,
}

/// `signerIdentity` for a certificate chain (PEM, leaf first).
pub fn x509_identity(chain_pem: &str) -> Result<Value> {
    let chain: Vec<String> = pem_chain_to_der(chain_pem)?.iter().map(|der| STANDARD.encode(der)).collect();
    Ok(json!({ "type": "x509", "x5c": chain }))
}

/// `signerIdentity` for a derived identity card. Refuses one that shows more
/// than its holder's name: the file is public, for good.
pub fn card_identity(card: &Value) -> Result<Value> {
    card_name(card)?;
    let subject = card["credentialSubject"].as_object().ok_or_else(|| anyhow!("the card has no subject"))?;
    if let Some(extra) = subject.keys().find(|k| !matches!(k.as_str(), "id" | "type" | "given_name" | "family_name")) {
        bail!("the card would publish `{extra}`; show only the name");
    }
    Ok(json!({ "type": "credential", "credential": card }))
}

/// Checks a proof's `signerIdentity` for the proof's key, as of the moment
/// the proof says it was made. `cawg_root_pem` is the trusted root.
pub fn check_signer(identity: &Value, verification_method: &str, created: &str, cawg_root_pem: &str, issuers: &[CardIssuer]) -> Result<Signer> {
    let at = time(created).context("the proof's `created`")?;
    match identity["type"].as_str() {
        Some("x509") => {
            let chain = identity["x5c"].as_array().ok_or_else(|| anyhow!("no x5c"))?;
            let chain = chain
                .iter()
                .map(|c| STANDARD.decode(c.as_str().unwrap_or_default()).map_err(|e| anyhow!("x5c: {e}")))
                .collect::<Result<Vec<_>>>()?;
            check_certificate(&chain, cawg_root_pem, verification_method, at)
        }
        Some("credential") => check_card(&identity["credential"], did_of_vm(verification_method), at, issuers),
        other => bail!("unknown signerIdentity type {other:?}"),
    }
}

pub(crate) fn time(text: &str) -> Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(text).map_err(|e| anyhow!("`{text}`: {e}"))?.with_timezone(&Utc))
}

// ---------------------------------------------------------------- certificate

/// c2pa-rs checks the certificates of `cawg.identity` signers. This one is
/// in the consent credential, where nobody else looks, so all of it is checked here
/// but revocation.
fn check_certificate(chain: &[Vec<u8>], root_pem: &str, verification_method: &str, at: DateTime<Utc>) -> Result<Signer> {
    use x509_parser::prelude::*;
    let root = pem_chain_to_der(root_pem)?.remove(0);
    let mut ders: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    if ders.is_empty() || ders.len() > MAX_CHAIN {
        bail!("expected 1 to {MAX_CHAIN} certificates");
    }
    if ders.last() != Some(&root.as_slice()) {
        ders.push(&root);
    }
    if ders.len() < 2 {
        bail!("the signer's certificate is the root itself");
    }
    let certs = ders
        .iter()
        .map(|der| match X509Certificate::from_der(der) {
            Ok(([], cert)) => Ok(cert),
            Ok(_) => Err(anyhow!("certificate: trailing bytes")),
            Err(e) => Err(anyhow!("certificate: {e}")),
        })
        .collect::<Result<Vec<_>>>()?;

    let asn1_at = ASN1Time::from_timestamp(at.timestamp()).map_err(|e| anyhow!("time: {e}"))?;
    for cert in &certs {
        if !cert.validity().is_valid_at(asn1_at) {
            bail!("the certificate of {} was not valid when the consent was signed ({at})", cert.subject());
        }
    }
    for (i, pair) in certs.windows(2).enumerate() {
        let (cert, issuer) = (&pair[0], &pair[1]);
        if cert.issuer() != issuer.subject() || cert.verify_signature(Some(issuer.public_key())).is_err() {
            bail!("the certificate chain does not lead to the trusted CAWG root");
        }
        let constraints = issuer.basic_constraints()?.map(|b| b.value);
        let may_sign = issuer.key_usage()?.is_none_or(|u| u.value.key_cert_sign());
        // Intermediates below issuer i+1: i of them.
        let depth_ok = constraints.is_some_and(|b| b.ca && b.path_len_constraint.is_none_or(|n| i as u64 <= u64::from(n)));
        if !depth_ok || !may_sign {
            bail!("{} may not issue this certificate", issuer.subject());
        }
    }

    let leaf = &certs[0];
    if leaf.basic_constraints()?.is_some_and(|b| b.value.ca) {
        bail!("the signer's certificate is a CA's");
    }
    if !leaf.key_usage()?.is_none_or(|u| u.value.digital_signature()) {
        bail!("the signer's certificate is not for signatures");
    }
    let usage = leaf.extended_key_usage()?.ok_or_else(|| anyhow!("the signer's certificate names no purpose"))?.value;
    let document_signing = usage.other.iter().any(|oid| oid.to_id_string() == DOCUMENT_SIGNING);
    if !usage.email_protection && !document_signing {
        bail!("the signer's certificate is for neither {EMAIL_PROTECTION} nor {DOCUMENT_SIGNING}");
    }

    let signer = signer_cert(&chain[0])?;
    if resolve_did_key(verification_method)?.to_bytes() != signer.ed25519_key {
        bail!("the certificate is for another key than the one that signed");
    }
    let common_name = |name: &X509Name| name.iter_common_name().next().and_then(|c| c.as_str().ok()).map(str::to_string);
    let name = common_name(leaf.subject())
        .or_else(|| signer.emails.first().cloned())
        .ok_or_else(|| anyhow!("the certificate names nobody"))?;
    let root = certs.last().expect("checked above").subject();
    Ok(Signer { kind: "x509", name, vouched_by: common_name(root).unwrap_or_else(|| root.to_string()), emails: signer.emails })
}

// ---------------------------------------------------------------- identity card

/// Given and family name, as disclosed.
fn card_name(card: &Value) -> Result<String> {
    let part = |field: &str| card["credentialSubject"][field].as_str().map(str::trim).filter(|s| !s.is_empty());
    match (part("given_name"), part("family_name")) {
        (Some(given), Some(family)) => Ok(format!("{given} {family}")),
        _ => bail!("the card does not show its holder's name"),
    }
}

/// An identity card is a W3C credential with an `ecdsa-sd-2023` derived
/// proof, bound to its holder's did:key. Its revocation is not checked here.
fn check_card(card: &Value, signer_did: &str, at: DateTime<Utc>, issuers: &[CardIssuer]) -> Result<Signer> {
    let issuer = card["issuer"].as_str().ok_or_else(|| anyhow!("the card has no issuer"))?;
    let trusted = issuers
        .iter()
        .find(|i| i.did_document["id"] == issuer)
        .ok_or_else(|| anyhow!("{issuer} is not trusted to issue identity cards"))?;
    if card["credentialSubject"]["id"] != signer_did {
        bail!("the card belongs to another key than the one that signed");
    }
    let types = card["type"].as_array().cloned().unwrap_or_default();
    if !types.iter().any(|t| t == "VerifiableCredential") {
        bail!("the card is not a verifiable credential");
    }

    // Exactly the contexts known for this issuer, so that a field can't be given another meaning.
    let contexts = card["@context"].as_array().ok_or_else(|| anyhow!("the card has no contexts"))?;
    if contexts.first().is_none_or(|c| c != VC_V2) {
        bail!("the card is not a W3C credential, version 2");
    }
    for context in &contexts[1..] {
        if !context.as_str().is_some_and(|url| trusted.contexts.contains_key(url)) {
            bail!("the card uses an unknown context: {context}");
        }
    }

    for (field, not_yet) in [("validFrom", true), ("validUntil", false)] {
        let limit = time(card[field].as_str().unwrap_or_default()).with_context(|| format!("the card's {field}"))?;
        if (not_yet && at < limit) || (!not_yet && at > limit) {
            bail!("the card was not valid when the consent was signed ({at}): {field} {limit}");
        }
    }

    let proof = &card["proof"];
    if proof["type"] != "DataIntegrityProof" || proof["cryptosuite"] != "ecdsa-sd-2023" || proof["proofPurpose"] != "assertionMethod" {
        bail!("the card must have one ecdsa-sd-2023 proof by its issuer");
    }
    let method = proof["verificationMethod"].as_str().unwrap_or_default();
    let key = issuer_key(&trusted.did_document, method).ok_or_else(|| anyhow!("{method} is not a key {issuer} signs with"))?;
    verify_card_proof(card, key, &trusted.contexts, at)?;

    Ok(Signer { kind: "credential", name: card_name(card)?, vouched_by: issuer.to_string(), emails: vec![] })
}

/// The Multikey an issuer lists under `assertionMethod`.
fn issuer_key(did_document: &Value, method: &str) -> Option<Value> {
    let did = did_document["id"].as_str()?;
    if did_of_vm(method) != did || !did_document["assertionMethod"].as_array()?.iter().any(|m| m == method) {
        return None;
    }
    let key = did_document["verificationMethod"].as_array()?.iter().find(|m| m["id"] == method)?;
    Some(json!({
        "id": method,
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": key["publicKeyMultibase"].as_str()?,
    }))
}

/// The cryptosuite is SpruceID's `ssi`. No network: the key and contexts are given.
fn verify_card_proof(card: &Value, key: Value, contexts: &HashMap<String, Value>, at: DateTime<Utc>) -> Result<()> {
    let id = iref::IriBuf::new(key["id"].as_str().unwrap_or_default().to_string()).map_err(|e| anyhow!("key id: {e}"))?;
    let keys: HashMap<iref::IriBuf, AnyMethod> = HashMap::from([(id, convert(&key)?)]);
    let loader = ContextLoader::empty()
        .with_static_loader()
        .with_context_map_from(contexts.iter().map(|(url, c)| (url.clone(), c.to_string())).collect())
        .map_err(|e| anyhow!("contexts: {e}"))?;
    let credential: AnyDataIntegrity = convert(card)?;
    let parameters = VerificationParameters::from_resolver(&keys).with_json_ld_loader(loader).with_date_time(at);
    // `ssi` runs on whatever a file holds; a panic in it is a refusal, not a crash.
    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| futures_executor::block_on(credential.verify(parameters))))
        .map_err(|_| anyhow!("the card's proof can't be processed"))?;
    match checked {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => bail!("the card issuer's signature does not verify: {e}"),
        Err(e) => bail!("the card issuer's signature could not be checked: {e}"),
    }
}

/// Through text, so that `ssi` reads numbers as they were written.
fn convert<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T> {
    use json_syntax::Parse;
    let (parsed, _) = json_syntax::Value::parse_str(&value.to_string()).map_err(|e| anyhow!("{e}"))?;
    json_syntax::from_value(parsed).map_err(|e| anyhow!("{e}"))
}
