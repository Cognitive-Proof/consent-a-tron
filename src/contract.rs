//! Consent contracts between a sender and any number of receivers.
//!
//! Each person who consents gets a credential of their own, so one of them
//! declining or withdrawing leaves the others' consent standing. The sender
//! is the issuer of all of them. A receiver is named by an opaque URL at the
//! registry, never by email: who they are is in their signature
//! ([`crate::identity`]).

use std::path::Path;

use anyhow::{anyhow, bail, Context as _, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::{uuid_v4, BASE_SCHEMA_ID, CONSENT_LABEL};

const MAX_TEXT: usize = 300;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Contract {
    pub id: String,
    pub version: u32,
    pub title: String,
    /// What each person consents to, in the words they are shown.
    pub statement: String,
    /// What the sender's own consent is about, if they give one.
    #[serde(default)]
    pub sender: Option<Domain>,
    /// What a receiver's consent is about.
    pub receiver: Domain,
    /// How many receivers must have signed before the file can be finished.
    pub min_receivers: usize,
    /// Whether consent can be withdrawn at the registry.
    pub withdrawable: bool,
    pub terms: Vec<Term>,
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Domain {
    /// Use of a person: they are in the media.
    Identity,
    /// Use of a work: they hold rights in it.
    Asset,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Term {
    pub name: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: TermKind,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub required: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TermKind {
    Text,
    Select,
    Url,
}

/// Who a credential is for.
#[derive(Clone, Copy, Debug)]
pub enum Party<'a> {
    /// The sender, consenting for themselves with one signature.
    Sender,
    /// A receiver, by their opaque URL at the registry.
    Receiver(&'a str),
}

pub struct Consent<'a> {
    pub sender_did: &'a str,
    pub party: Party<'a>,
    /// The values of the contract's terms, by name.
    pub terms: &'a Map<String, Value>,
    pub asset_hash_b64: &'a str,
    /// The public registry record of this media's consents.
    pub record_url: &'a str,
    pub valid_from: &'a str,
}

impl Contract {
    /// Reads `<root>/contracts/<id>.json`.
    pub fn load(root: &Path, id: &str) -> Result<Self> {
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            bail!("no contract `{id}`");
        }
        let path = root.join("contracts").join(format!("{id}.json"));
        let text = std::fs::read_to_string(&path).with_context(|| format!("no contract `{id}`"))?;
        serde_json::from_str(&text).with_context(|| path.display().to_string())
    }

    /// The unsigned credential for one person's consent.
    pub fn credential(&self, c: &Consent) -> Result<Value> {
        let (subject, domain) = match c.party {
            Party::Sender => {
                let domain = self.sender.ok_or_else(|| anyhow!("the sender gives no consent of their own in `{}`", self.id))?;
                (c.sender_did, domain)
            }
            Party::Receiver(id) => {
                if !is_https(id) || id.contains('@') {
                    bail!("a receiver is named by an https URL at the registry");
                }
                (id, self.receiver)
            }
        };
        if !is_https(c.record_url) {
            bail!("the registry record must be an https URL");
        }
        let mut consent = self.check_terms(c.terms)?;
        consent.insert("contract".into(), json!(format!("urn:consent-o-tron:contract:{}:{}", self.id, self.version)));
        consent.insert("statement".into(), json!(self.statement));

        let mut subject = json!({
            "id": subject,
            "consentDomain": domain,
            "assetBinding": { "bindingType": "c2pa.hash.data", "alg": "sha256", "hash": c.asset_hash_b64 },
            "consent": consent,
        });
        // A consentRecord may withdraw consent, so consent that can't be withdrawn names none.
        if self.withdrawable {
            subject["consentRecord"] = json!({ "id": c.record_url, "type": "consent_authority" });
        }
        Ok(json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://cawg.io/consent/v1"],
            "id": format!("urn:uuid:{}", uuid_v4()),
            "type": ["VerifiableCredential", "CawgConsentCredential"],
            "issuer": c.sender_did,
            "validFrom": c.valid_from,
            "credentialSchema": [{ "id": BASE_SCHEMA_ID, "type": "JsonSchema" }],
            "credentialSubject": subject,
        }))
    }

    /// Why the file can't be finished yet with this many receivers signed, if it can't.
    pub fn missing(&self, terms: &Map<String, Value>, receivers_signed: usize) -> Option<String> {
        let holders = terms.get("rightsHolders").and_then(Value::as_str);
        if holders == Some("sole") && receivers_signed > 0 {
            return Some("the sender said they are the only rights holder, but others signed".into());
        }
        let needed = self.min_receivers.max(usize::from(holders == Some("joint")));
        (receivers_signed < needed).then(|| format!("{receivers_signed} of at least {needed} receivers have signed"))
    }

    fn check_terms(&self, given: &Map<String, Value>) -> Result<Map<String, Value>> {
        if let Some(unknown) = given.keys().find(|k| !self.terms.iter().any(|t| &t.name == *k)) {
            bail!("`{}` has no term `{unknown}`", self.id);
        }
        let mut out = Map::new();
        for term in &self.terms {
            let value = match given.get(&term.name) {
                None => "",
                Some(v) => v.as_str().ok_or_else(|| anyhow!("{} must be text", term.label))?.trim(),
            };
            if value.is_empty() {
                if term.required {
                    bail!("{} is required", term.label);
                }
                continue;
            }
            let fits = match term.kind {
                TermKind::Text => value.chars().count() <= MAX_TEXT && !value.chars().any(char::is_control),
                TermKind::Select => term.options.iter().any(|o| o == value),
                TermKind::Url => is_https(value),
            };
            if !fits {
                bail!("{}: `{value}` is not allowed", term.label);
            }
            out.insert(term.name.clone(), json!(value));
        }
        Ok(out)
    }
}

fn is_https(url: &str) -> bool {
    url.len() <= 2048
        && url.strip_prefix("https://").is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_alphanumeric()))
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Builder definition for a manifest with the consents of several people.
/// They are gathered, not created: the claim signer isn't the one declaring.
pub fn manifest_definition(credentials: &[Value], generator: &str) -> Value {
    json!({
        "claim_generator_info": [{ "name": generator, "version": env!("CARGO_PKG_VERSION") }],
        "assertions": [{ "label": CONSENT_LABEL, "kind": "Json", "created": false, "data": { "credentials": credentials } }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contract(id: &str) -> Contract {
        Contract::load(Path::new(env!("CARGO_MANIFEST_DIR")), id).unwrap()
    }
    fn terms(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }
    fn make(id: &str, party: Party, t: Value) -> Result<Value> {
        contract(id).credential(&Consent {
            sender_did: "did:key:z6MkSender",
            party,
            terms: &terms(t),
            asset_hash_b64: "aGFzaA==",
            record_url: "https://registry.example/m/1",
            valid_from: "2026-12-24T00:00:00Z",
        })
    }
    const RECEIVER: Party = Party::Receiver("https://registry.example/p/1");

    #[test]
    fn who_consents_to_what() {
        assert!(make("be-in-media", Party::Sender, json!({})).is_err(), "the sender only asks");
        assert_eq!(make("be-in-media", RECEIVER, json!({})).unwrap()["credentialSubject"]["consentDomain"], "identity");
        let site = json!({ "website": "https://example.com" });
        assert_eq!(make("on-website", Party::Sender, site.clone()).unwrap()["credentialSubject"]["consentDomain"], "asset");
        assert_eq!(make("on-website", RECEIVER, site).unwrap()["credentialSubject"]["consentDomain"], "identity");
        assert!(make("be-in-media", Party::Receiver("mailto:a@example.com"), json!({})).is_err());
        assert!(make("be-in-media", Party::Receiver("https://registry.example/a@example.com"), json!({})).is_err());
    }

    #[test]
    fn terms_are_checked() {
        assert!(make("on-website", RECEIVER, json!({})).is_err());
        assert!(make("on-website", RECEIVER, json!({ "website": "http://example.com" })).is_err());
        assert!(make("creative-commons", Party::Sender, json!({ "license": "MIT", "rightsHolders": "sole" })).is_err());
        assert!(make("be-in-media", RECEIVER, json!({ "statement": "anything" })).is_err());
        let cc = make("creative-commons", Party::Sender, json!({ "license": "CC-BY-4.0", "rightsHolders": "sole" })).unwrap();
        assert!(cc["credentialSubject"].get("consentRecord").is_none(), "a license can't be withdrawn");
    }

    #[test]
    fn when_the_file_can_be_finished() {
        assert!(contract("be-in-media").missing(&Map::new(), 0).is_some());
        assert!(contract("be-in-media").missing(&Map::new(), 1).is_none());
        assert!(contract("be-in-media").missing(&Map::new(), 5).is_none());
        assert!(contract("on-website").missing(&Map::new(), 0).is_none());
        let cc = contract("creative-commons");
        assert!(cc.missing(&terms(json!({ "rightsHolders": "sole" })), 0).is_none());
        assert!(cc.missing(&terms(json!({ "rightsHolders": "sole" })), 1).is_some());
        assert!(cc.missing(&terms(json!({ "rightsHolders": "joint" })), 0).is_some());
        assert!(cc.missing(&terms(json!({ "rightsHolders": "joint" })), 1).is_none());
    }
}
