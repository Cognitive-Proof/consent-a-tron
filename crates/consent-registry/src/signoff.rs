//! CAWG Sign-off 1.0 as the requester (did-com-o-tron's docs/protocols/cawg-signoff-1.0.md): a wallet that scanned one of
//! our invitations is asked for one thing, and what it answers is checked before anyone relies on it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{anyhow, bail, Context as _, Result};
use async_trait::async_trait;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use cawg_consent_test::{
    did_of_vm,
    identity::{card_identity, check_signer, CardIssuer, Signer},
    now, resolve_did_key, unsecured, verify_proofs,
};
use ed25519_dalek::{Signature, Verifier as _};
use owt_agent::{Agent, AgentEvent, Inbound, Outcome, Protocol};
use owt_didcomm::{
    message::{now_seconds, Attachment},
    Message,
};
use rand::RngCore;
use serde_json::{json, Value};
use tokio::sync::mpsc;

const PIURI: &str = "https://cawg.io/protocols/cawg-signoff/1.0";
const PROBLEMS: &str = "https://didcomm.org/report-problem/2.0";
const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";
const GOAL_CODE: &str = "cawg.signoff";
/// How long someone has to read a request and answer it, and to sign what they agreed to.
const ANSWER_TIME: Duration = Duration::from_secs(10 * 60);
const SIGN_TIME: Duration = Duration::from_secs(2 * 60);
/// How far a wallet's clock may be off.
const CLOCK_SKEW: i64 = 5 * 60;

fn kind(name: &str) -> String {
    format!("{PIURI}/{name}")
}

/// Something wrong with an answer, with the protocol's code for it.
#[derive(Debug)]
pub struct Refusal {
    code: &'static str,
    why: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}
impl std::error::Error for Refusal {}

fn refuse(code: &'static str, why: impl std::fmt::Display) -> anyhow::Error {
    Refusal { code, why: why.to_string() }.into()
}

const CHALLENGE: &str = "e.p.msg.cawg-signoff.invalid-challenge";
const KEY_BINDING: &str = "e.p.msg.cawg-signoff.key-binding";
const UNTRUSTED: &str = "e.p.msg.cawg-signoff.untrusted-cert";
const TAMPERED: &str = "e.p.msg.cawg-signoff.consent-tampered";
const FAILED: &str = "e.p.msg.cawg-signoff.signing-failed";

/// The wallet ended the exchange: nothing to tell it.
#[derive(Debug)]
struct Ended(String);

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Ended {}

/// Gives the messages of each wallet to the conversation with it.
#[derive(Clone, Default)]
struct Inboxes(Arc<Mutex<HashMap<String, mpsc::UnboundedSender<Message>>>>);

#[async_trait]
impl Protocol for Inboxes {
    fn protocols(&self) -> &[&str] {
        &[PIURI, PROBLEMS]
    }
    async fn handle(&self, _: &Agent, inbound: &Inbound) -> owt_agent::Result<Outcome> {
        let inbox = self.0.lock().unwrap().get(&inbound.connection_id).cloned();
        Ok(Outcome::taken(inbox.is_some_and(|i| i.send(inbound.message.clone()).is_ok())))
    }
}

#[derive(Clone)]
pub struct Requester {
    agent: Agent,
    inboxes: Inboxes,
    /// SHA-256 of the CAWG root that signers' certificates must lead to, as the protocol writes it.
    root_sha256: String,
    root_pem: String,
    name: String,
}

/// An invitation nobody has taken yet.
pub struct Invited {
    requester: Requester,
    id: String,
    pub url: String,
    events: tokio::sync::broadcast::Receiver<AgentEvent>,
}

/// What to ask a wallet for.
#[derive(Default)]
pub struct Ask {
    /// `identify`, `cosign` or `direct`.
    pub mode: &'static str,
    pub purpose: String,
    /// The did:key that must answer.
    pub signer_key: Option<String>,
    /// Issuers of identity cards that may answer instead of a certificate, and the type of their cards.
    pub cards: Vec<CardIssuer>,
    pub card_type: String,
    pub asset: Option<Asset>,
    /// `cosign`: the consent credentials to sign.
    pub credentials: Vec<Value>,
    /// `direct`: the assertions that the file's signature will cover.
    pub assertions: Vec<Value>,
}

pub struct Asset {
    pub title: String,
    pub sha256: String,
    pub thumbnail: Option<Vec<u8>>,
}

/// Who answered, and what they signed.
pub struct Answer {
    /// The did:key of their certificate or card.
    pub did: String,
    pub signer: Signer,
    /// Their certificate chain (DER, leaf first), if they used one.
    pub chain: Vec<Vec<u8>>,
    pub credentials: Vec<Value>,
}

impl Requester {
    pub fn new(agent: Agent, root_pem: String, name: &str) -> Result<Self> {
        let root = cawg_consent_test::pem_chain_to_der(&root_pem)?.remove(0);
        use sha2::Digest;
        let root_sha256 = URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(root));
        let inboxes = Inboxes::default();
        agent.register(Arc::new(inboxes.clone()));
        Ok(Self { agent, inboxes, root_sha256, root_pem, name: name.into() })
    }

    pub async fn invite(&self, goal: &str) -> Result<Invited> {
        // Before the invitation, so that nobody can take it unheard
        let events = self.agent.subscribe();
        let invitation = self.agent.create_invitation(Some(goal), Some(GOAL_CODE), false).await?;
        Ok(Invited { requester: self.clone(), id: invitation.id, url: invitation.url, events })
    }
}

impl Invited {
    /// Waits for a wallet to take the invitation.
    pub async fn taken(mut self) -> Result<Conversation> {
        let agent = self.requester.agent.clone();
        loop {
            // Any event, or having missed some, is a reason to look
            if let Err(tokio::sync::broadcast::error::RecvError::Closed) = self.events.recv().await {
                bail!("the registry is stopping");
            }
            let found = agent.connections().await?.into_iter().find(|c| c.invitation_id.as_deref() == Some(&self.id));
            if let Some(connection) = found.filter(|c| agent.has_peer_socket(&c.id)) {
                let (tx, inbox) = mpsc::unbounded_channel();
                self.requester.inboxes.0.lock().unwrap().insert(connection.id.clone(), tx);
                return Ok(Conversation { requester: self.requester.clone(), connection_id: connection.id, invitation_id: self.id.clone(), thread: None, inbox });
            }
        }
    }

    /// The id to clean up by when nobody took it.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// One exchange with one wallet.
pub struct Conversation {
    requester: Requester,
    connection_id: String,
    invitation_id: String,
    /// The id of our request.
    thread: Option<String>,
    inbox: mpsc::UnboundedReceiver<Message>,
}

impl Drop for Conversation {
    fn drop(&mut self) {
        self.requester.inboxes.0.lock().unwrap().remove(&self.connection_id);
    }
}

impl Conversation {
    async fn send(&self, message: Message) -> Result<()> {
        self.requester.agent.send(&self.connection_id, message).await.map_err(|e| anyhow!("the wallet is not reachable: {e}"))
    }

    /// The wallet's next message of this exchange, if it isn't the end of it.
    async fn next(&mut self, wanted: &str, within: Duration) -> Result<Message> {
        let deadline = tokio::time::Instant::now() + within;
        let thread = self.thread.clone().unwrap_or_default();
        loop {
            let message = tokio::time::timeout_at(deadline, self.inbox.recv())
                .await
                .map_err(|_| anyhow!("the wallet did not answer in time"))?
                .ok_or_else(|| anyhow!("the connection to the wallet closed"))?;
            let ours = message.thid.as_deref() == Some(&thread) || message.pthid.as_deref() == Some(&thread);
            if !ours {
                continue;
            }
            if message.type_ == PROBLEM_REPORT {
                let comment: String = message.body_str("comment").unwrap_or("no reason given").chars().take(300).collect();
                return Err(Ended(format!("the wallet stopped: {comment}")).into());
            }
            if message.type_ == kind("decline") {
                return Err(Ended("declined in the wallet".into()).into());
            }
            if message.type_ == kind(wanted) && message.thid.as_deref() == Some(&thread) {
                return Ok(message);
            }
        }
    }

    /// Sends the request, and checks the consent that comes back.
    pub async fn ask(&mut self, ask: &Ask) -> Result<Answer> {
        let mut challenge = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge);
        let challenge = URL_SAFE_NO_PAD.encode(challenge);
        let mut body = json!({
            "mode": ask.mode,
            "purpose": ask.purpose,
            "requester": { "name": self.requester.name },
            "challenge": challenge,
            "x509": { "accepted_roots": [self.requester.root_sha256], "alg": ["Ed25519"] },
        });
        if let Some(key) = &ask.signer_key {
            body["signer_key"] = json!(key);
        }
        if !ask.cards.is_empty() {
            body["cards"] = ask.cards.iter().map(|c| json!({ "issuer": c.did_document["id"], "type": ask.card_type })).collect();
        }
        if !ask.assertions.is_empty() {
            body["assertions"] = json!(ask.assertions);
        }
        let mut request = Message::new(kind("request"), Value::Null).pthid(self.invitation_id.clone()).expires_time(now_seconds() + ANSWER_TIME.as_secs());
        if let Some(asset) = &ask.asset {
            body["asset"] = json!({ "title": asset.title, "format": "image/jpeg", "sha256": asset.sha256 });
            if let Some(thumbnail) = &asset.thumbnail {
                body["asset"]["thumbnail"] = json!("#thumb");
                request = request.attach(Attachment::base64("thumb", thumbnail).media_type("image/jpeg"));
            }
        }
        for (n, credential) in ask.credentials.iter().enumerate() {
            request = request.attach(Attachment::json(credential_attachment(n), credential.clone()).media_type("application/vc"));
        }
        request.body = body;
        self.thread = Some(request.id.clone());
        self.send(request).await?;
        let consent = self.next("consent", ANSWER_TIME).await?;
        self.check(ask, &challenge, &consent)
    }

    fn check(&self, ask: &Ask, challenge: &str, consent: &Message) -> Result<Answer> {
        if consent.body["challenge"] != challenge {
            return Err(refuse(CHALLENGE, "the challenge does not match the request"));
        }
        let did = consent.body_str("signer_key").unwrap_or_default().to_string();
        let signed_by = crate::proof::signer(consent).map_err(|e| refuse(KEY_BINDING, e))?;
        if signed_by != did {
            return Err(refuse(KEY_BINDING, format!("the message is signed by {signed_by}, not the signer_key {did}")));
        }
        if ask.signer_key.as_ref().is_some_and(|wanted| *wanted != did) {
            return Err(refuse(UNTRUSTED, "this must be signed with the same certificate or card as before"));
        }
        let json = |id: &str| consent.attachment(id).and_then(|a| a.data.get("json")).cloned();

        let gives = ask.credentials.first().is_some_and(|c| c.get("proof").is_some());
        let mut credentials = Vec::new();
        for (n, asked) in ask.credentials.iter().enumerate() {
            let returned = json(&credential_attachment(n)).ok_or_else(|| refuse(TAMPERED, "a consent credential was not returned"))?;
            check_signed(asked, &returned, &did).map_err(|e| refuse(TAMPERED, e))?;
            credentials.push(returned);
        }
        // Who gives consent says who they are in their proof. For anyone else the message says it.
        let identity = if gives {
            let own = |c: &Value| own_proof(c, &did).map(|p| p["signerIdentity"].clone()).unwrap_or_default();
            let identity = own(&credentials[0]);
            if credentials.iter().any(|c| own(c) != identity) {
                return Err(refuse(TAMPERED, "the credentials name different signers"));
            }
            identity
        } else if let Some(chain) = json("x5c") {
            json!({ "type": "x509", "x5c": chain })
        } else {
            json!({ "type": "credential", "credential": json("card") })
        };
        if identity["type"] == "credential" {
            card_identity(&identity["credential"]).map_err(|e| refuse(UNTRUSTED, e))?;
        }
        let method = resolve_did_key(&did).map(|k| cawg_consent_test::did_key_vm(&k)).map_err(|e| refuse(KEY_BINDING, e))?;
        let signer = check_signer(&identity, &method, &now(), &self.requester.root_pem, &ask.cards).map_err(|e| refuse(UNTRUSTED, format!("{e:#}")))?;
        let chain = identity["x5c"].as_array().into_iter().flatten().map(|c| Ok(STANDARD.decode(c.as_str().unwrap_or_default())?)).collect::<Result<_>>()?;
        Ok(Answer { did, signer, chain, credentials })
    }

    /// Has the wallet sign the bytes of the file's identity assertion. `checked`: the bytes of each assertion that was
    /// announced with its content, by label.
    pub async fn sign(&mut self, to_be_signed: &[u8], checked: &[(String, Vec<u8>)], did: &str) -> Result<Vec<u8>> {
        let body = json!({ "alg": "Ed25519", "to_be_signed": URL_SAFE_NO_PAD.encode(to_be_signed) });
        let mut message = Message::new(kind("sign-request"), body).thid(self.thread.clone().unwrap_or_default()).expires_time(now_seconds() + SIGN_TIME.as_secs());
        for (label, bytes) in checked {
            message = message.attach(Attachment::base64(label.clone(), bytes).media_type("application/x-jumbf-payload"));
        }
        self.send(message).await?;
        let reply = self.next("signature", SIGN_TIME).await?;
        let signature = URL_SAFE_NO_PAD.decode(reply.body_str("signature").unwrap_or_default().trim_end_matches('=')).context("the signature")?;
        let parsed = Signature::from_slice(&signature).map_err(|_| refuse(KEY_BINDING, "the wallet returned a malformed signature"))?;
        resolve_did_key(did)?.verify(to_be_signed, &parsed).map_err(|_| refuse(KEY_BINDING, "the wallet's signature is not by its certificate's key"))?;
        Ok(signature)
    }

    /// Tells the wallet that all went well. `identity`: the finished identity assertion, for it to compare.
    pub async fn ack(&self, identity: Option<&[u8]>) -> Result<()> {
        let mut message = Message::new(kind("ack"), json!({ "status": "signed" })).thid(self.thread.clone().unwrap_or_default());
        if let Some(cbor) = identity {
            message.body["identity_label"] = json!("cawg.identity");
            message = message.attach(Attachment::base64("identity", cbor).media_type("application/cbor"));
        }
        self.send(message).await
    }

    /// Tells the wallet why this failed, unless it was the wallet that stopped.
    pub async fn fail(&self, error: &anyhow::Error) {
        let Some(thread) = self.thread.clone().filter(|_| !error.is::<Ended>()) else { return };
        let code = error.downcast_ref::<Refusal>().map_or(FAILED, |r| r.code);
        let report = Message::new(PROBLEM_REPORT, json!({ "code": code, "comment": error.to_string() })).pthid(thread);
        if let Err(error) = self.send(report).await {
            tracing::debug!(%error, "could not tell the wallet of a problem");
        }
    }
}

fn credential_attachment(n: usize) -> String {
    format!("credential-{n}")
}

fn proofs(credential: &Value) -> Vec<Value> {
    credential["proof"].as_array().cloned().unwrap_or_default()
}

fn own_proof(credential: &Value, did: &str) -> Option<Value> {
    proofs(credential).into_iter().rev().find(|p| p["verificationMethod"].as_str().is_some_and(|m| did_of_vm(m) == did))
}

/// `returned` must be `asked` with one more proof, made now by `did`.
fn check_signed(asked: &Value, returned: &Value, did: &str) -> Result<()> {
    if unsecured(asked)? != unsecured(returned)? {
        bail!("the wallet changed the consent");
    }
    let (before, after) = (proofs(asked), proofs(returned));
    if after.len() != before.len() + 1 || !before.iter().all(|p| after.contains(p)) {
        bail!("the wallet must add its own signature to the consent, and nothing else");
    }
    let results = verify_proofs(returned)?;
    if !results.iter().all(|p| p.valid) {
        bail!("a signature on the consent does not verify");
    }
    let new = after.iter().zip(&results).find(|(p, _)| !before.contains(p)).map(|(_, r)| r).ok_or_else(|| anyhow!("the consent has the same signature twice"))?;
    if did_of_vm(&new.verification_method) != did {
        bail!("the consent is signed by another key than the message");
    }
    let time = |t: &str| chrono::DateTime::parse_from_rfc3339(t).map(|t| t.timestamp()).map_err(|_| anyhow!("`{t}` is not a time"));
    let (made, asked_at) = (time(&new.created)?, time(asked["validFrom"].as_str().unwrap_or_default())?);
    let now = now_seconds() as i64;
    if made < asked_at || made > now + CLOCK_SKEW || made < now - ANSWER_TIME.as_secs() as i64 - CLOCK_SKEW {
        bail!("the consent is not signed now, by the wallet's clock");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cawg_consent_test::{add_proof, did_key};
    use ed25519_dalek::SigningKey;

    fn asked() -> Value {
        json!({ "@context": ["https://www.w3.org/ns/credentials/v2"], "id": "urn:uuid:1", "issuer": "x", "validFrom": "2026-12-01T00:00:00Z", "credentialSubject": { "id": "https://r.example/p/1" } })
    }

    #[test]
    fn what_a_wallet_may_change() {
        let (sender, dana) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        let did = did_key(&dana.verifying_key());
        let mut asked = asked();
        add_proof(&mut asked, &sender, "2026-12-01T00:00:00Z").unwrap();
        let mut signed = asked.clone();
        add_proof(&mut signed, &dana, &now()).unwrap();
        check_signed(&asked, &signed, &did).unwrap();

        assert!(check_signed(&asked, &asked, &did).is_err(), "not signed");
        assert!(check_signed(&asked, &signed, &did_key(&sender.verifying_key())).is_err(), "by another key");
        let mut changed = signed.clone();
        changed["credentialSubject"]["id"] = json!("https://r.example/p/2");
        assert!(check_signed(&asked, &changed, &did).is_err());
        let mut alone = signed.clone();
        alone["proof"].as_array_mut().unwrap().remove(0);
        assert!(check_signed(&asked, &alone, &did).is_err(), "without the sender's proof");
        let mut twice = signed.clone();
        add_proof(&mut twice, &dana, &now()).unwrap();
        assert!(check_signed(&asked, &twice, &did).is_err());
        let mut old = asked.clone();
        add_proof(&mut old, &dana, "2026-12-01T00:00:01Z").unwrap();
        assert!(check_signed(&asked, &old, &did).is_err(), "signed long ago");
    }
}
