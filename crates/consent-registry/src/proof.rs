//! The did:key signature that CAWG Sign-off's `consent` carries in its `proof` attachment: it covers the message's
//! addressing, body and other attachments, so the certificate's key is bound to this conversation.
//! (As in did-com-o-tron's `didcomm_agent::proof`.)

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use cawg_consent_test::{did_of_vm, resolve_did_key};
use ed25519_dalek::{Signature, Verifier as _};
use owt_didcomm::Message;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const ATTACHMENT_ID: &str = "proof";
const STATEMENT_TYPE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/proof";

/// The did:key that signed `message`.
pub fn signer(message: &Message) -> Result<String> {
    let proof = message.attachment(ATTACHMENT_ID).ok_or_else(|| anyhow!("the message has no proof"))?;
    let (Some(claimed), Some(jws)) = (proof.data.get("json"), proof.data.get("jws").and_then(Value::as_str)) else {
        bail!("the proof needs `json` and `jws`");
    };
    if *claimed != statement(message)? {
        bail!("the proof doesn't match this message");
    }
    let (header, rest) = jws.split_once('.').ok_or_else(|| anyhow!("malformed JWS"))?;
    let signature = rest.strip_prefix('.').ok_or_else(|| anyhow!("the JWS payload must be detached"))?;
    let read: Value = serde_json::from_slice(&B64URL.decode(header).context("JWS header")?).context("JWS header")?;
    if read["alg"] != "EdDSA" {
        bail!("the proof must be EdDSA");
    }
    let kid = read["kid"].as_str().filter(|k| k.starts_with("did:key:")).ok_or_else(|| anyhow!("the proof's kid must be a did:key"))?;
    let signature = Signature::from_slice(&B64URL.decode(signature).context("JWS signature")?).context("JWS signature")?;
    let input = format!("{header}.{}", B64URL.encode(jcs(claimed)?));
    resolve_did_key(kid)?.verify(input.as_bytes(), &signature).map_err(|_| anyhow!("the proof's signature doesn't verify"))?;
    Ok(did_of_vm(kid).to_string())
}

fn statement(message: &Message) -> Result<Value> {
    let mut attachments = Map::new();
    for (n, a) in message.attachments.iter().flatten().filter(|a| a.id.as_deref() != Some(ATTACHMENT_ID)).enumerate() {
        let id = a.id.clone().unwrap_or_else(|| format!("#{n}"));
        // Else the proof would cover only one of them
        if attachments.insert(id, json!(digest(&a.data)?)).is_some() {
            bail!("two attachments have one id");
        }
    }
    Ok(json!({
        "type": STATEMENT_TYPE,
        "message": { "id": message.id, "type": message.type_, "thid": message.thid, "from": message.from, "to": message.to },
        "body_sha256": digest(&message.body)?,
        "attachments_sha256": attachments,
    }))
}

fn digest(v: &Value) -> Result<String> {
    Ok(B64URL.encode(Sha256::digest(jcs(v)?)))
}

fn jcs(v: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| anyhow!("JCS: {e}"))
}
