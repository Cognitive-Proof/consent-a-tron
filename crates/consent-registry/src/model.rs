//! What the registry keeps: files, who was asked to consent to what, and what became of it.

use anyhow::{anyhow, bail, Result};
use cawg_consent_test::{
    contract::{Consent, Contract, Party},
    identity::Signer,
};
use demo_common::mongodb::{
    bson::{doc, Document},
    Collection, Database,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const MAX_RECEIVERS: usize = 20;

/// Someone who showed a certificate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sender {
    /// The did:key of the certificate's key.
    pub did: String,
    pub name: String,
    pub vouched_by: String,
}

/// A file, and the consents for it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Media {
    /// Names the public record, and so is in the file. It gives access to nothing else.
    pub id: String,
    pub sender: Sender,
    /// Where to tell the sender about answers.
    pub sender_email: Option<String>,
    pub contract: Contract,
    pub terms: Map<String, Value>,
    pub file_name: String,
    /// What the file's C2PA data hash will be (base64 SHA-256).
    pub asset_hash: String,
    pub created_at: String,
    /// The sender's own consent, if the contract has one.
    pub own: Option<Given>,
    pub receivers: Vec<Receiver>,
    /// When the signed file was made. Its consents are those with `in_file`.
    pub finished_at: Option<String>,
    /// Where the signed file is kept.
    pub signed_file: Option<String>,
    pub updated_at: String,
}

/// A consent credential, from before anyone signed it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Given {
    pub credential: Value,
    pub state: State,
    pub in_file: bool,
    /// When `state` came to be.
    pub since: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// The sender hasn't signed it, so nobody was asked.
    Draft,
    /// The sender signed; the receiver has the link.
    Asked,
    /// The receiver signed.
    Signed,
    /// The sender says that the name it was signed with is that of who they asked. The sender's own consent is this
    /// at once.
    Confirmed,
    Declined,
    Withdrawn,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receiver {
    /// Names them in the credential: `<registry>/p/<id>`.
    pub id: String,
    /// SHA-256 of the secret in their link.
    pub token_hash: String,
    /// Known to the sender and the registry only.
    pub email: String,
    pub consent: Given,
    pub signer: Option<Signed>,
}

/// How a receiver signed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signed {
    pub with: With,
    pub name: String,
    pub vouched_by: String,
    /// In their certificate, and so in the file.
    pub emails: Vec<String>,
    /// The key that signed, a did:key: only it can withdraw.
    pub key: String,
    pub at: String,
    /// What was shown and agreed to with an mdoc. It stays here.
    pub evidence: Option<Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum With {
    Certificate,
    IdentityCard,
    /// A mobile document. The registry signs for them, and only it and the sender know the name.
    Mdoc,
}

impl Signed {
    pub fn by(signer: Signer, key: String, at: String) -> Self {
        let with = if signer.kind == "x509" { With::Certificate } else { With::IdentityCard };
        Self { with, name: signer.name, vouched_by: signer.vouched_by, emails: signer.emails, key, at, evidence: None }
    }
}

impl Given {
    pub fn draft(credential: Value, at: &str) -> Self {
        Self { credential, state: State::Draft, in_file: false, since: at.into() }
    }
    pub fn turn(&mut self, state: State, at: &str) {
        self.state = state;
        self.since = at.into();
    }
    pub fn id(&self) -> &str {
        self.credential["id"].as_str().unwrap_or_default()
    }
}

/// What a new request is made of.
pub struct New {
    pub sender: Sender,
    pub sender_email: Option<String>,
    pub contract: Contract,
    pub terms: Map<String, Value>,
    pub file_name: String,
    pub asset_hash: String,
    pub emails: Vec<String>,
}

impl Media {
    /// `base`: where the registry's https URLs start.
    pub fn new(new: New, base: &str, now: &str) -> Result<Self> {
        let New { sender, sender_email, contract, terms, file_name, asset_hash, emails } = new;
        let id = random_id();
        let mut media = Self {
            id,
            sender,
            sender_email,
            contract,
            terms,
            file_name,
            asset_hash,
            created_at: now.into(),
            own: None,
            receivers: vec![],
            finished_at: None,
            signed_file: None,
            updated_at: now.into(),
        };
        if media.contract.sender.is_some() {
            media.own = Some(Given::draft(media.credential(Party::Sender, base, now)?, now));
        }
        for email in emails {
            media.add_receiver(&email, base, now)?;
        }
        let (contract, asked) = (&media.contract, media.receivers.len());
        if media.own.is_none() && asked < contract.min_receivers {
            bail!("name at least {} to ask", if contract.min_receivers == 1 { "one person".to_string() } else { format!("{} people", contract.min_receivers) });
        }
        // What can never be finished isn't worth asking for
        if let Some(why) = contract.missing(&media.terms, asked) {
            if asked == 0 {
                bail!("the other rights holders have to consent too: name at least one");
            }
            bail!("{why}");
        }
        Ok(media)
    }

    fn credential(&self, party: Party, base: &str, now: &str) -> Result<Value> {
        let record_url = format!("{base}/m/{}", self.id);
        self.contract.credential(&Consent { sender_did: &self.sender.did, party, terms: &self.terms, asset_hash_b64: &self.asset_hash, record_url: &record_url, valid_from: now })
    }

    /// Adds someone to ask. They get their link when the sender has signed.
    pub fn add_receiver(&mut self, email: &str, base: &str, now: &str) -> Result<()> {
        check_email(email)?;
        if self.finished_at.is_some() {
            bail!("the file is finished");
        }
        if self.receivers.len() >= MAX_RECEIVERS {
            bail!("at most {MAX_RECEIVERS} people can be asked for one file");
        }
        if self.receivers.iter().any(|r| r.email.eq_ignore_ascii_case(email)) {
            bail!("{email} was already asked");
        }
        if self.terms.get("rightsHolders").and_then(Value::as_str) == Some("sole") {
            bail!("you said you are the only rights holder, so there is nobody else to ask");
        }
        let id = random_id();
        let credential = self.credential(Party::Receiver(&format!("{base}/p/{id}")), base, now)?;
        // No link yet: nobody has the secret of this hash
        self.receivers.push(Receiver { id, token_hash: hash(&random_id()), email: email.into(), consent: Given::draft(credential, now), signer: None });
        Ok(())
    }

    /// Asks someone again, with a new link in place of the old: it went astray, or another person signed.
    pub fn ask_again(&mut self, receiver: &str, email: &str, token: &str, now: &str) -> Result<()> {
        check_email(email)?;
        if self.finished_at.is_some() {
            bail!("the file is finished");
        }
        if self.receivers.iter().any(|r| r.id != receiver && r.email.eq_ignore_ascii_case(email)) {
            bail!("{email} was already asked");
        }
        let r = self.receiver_mut(receiver)?;
        if !matches!(r.consent.state, State::Asked | State::Signed | State::Declined) {
            bail!("this person can't be asked again");
        }
        // Only the sender's signature stays
        r.consent.credential["proof"].as_array_mut().ok_or_else(|| anyhow!("the consent was not signed by its sender"))?.truncate(1);
        r.consent.turn(State::Asked, now);
        r.signer = None;
        r.email = email.into();
        r.token_hash = hash(token);
        Ok(())
    }

    /// Every consent for the file, the sender's first.
    pub fn consents(&self) -> impl Iterator<Item = &Given> {
        self.own.iter().chain(self.receivers.iter().map(|r| &r.consent))
    }

    pub fn consents_mut(&mut self) -> impl Iterator<Item = &mut Given> {
        self.own.iter_mut().chain(self.receivers.iter_mut().map(|r| &mut r.consent))
    }

    pub fn drafts(&self) -> Vec<Value> {
        self.consents().filter(|c| c.state == State::Draft).map(|c| c.credential.clone()).collect()
    }

    /// The consents that go into the file.
    pub fn standing(&self) -> Vec<Value> {
        self.consents().filter(|c| c.state == State::Confirmed).map(|c| c.credential.clone()).collect()
    }

    /// Why the file can't be finished yet, if it can't.
    pub fn missing(&self) -> Option<String> {
        match self.own.as_ref().map(|o| o.state) {
            Some(State::Draft) => return Some("you have not signed your own consent".into()),
            Some(State::Withdrawn) => return Some("you withdrew your own consent".into()),
            _ => {}
        }
        let confirmed = self.receivers.iter().filter(|r| r.consent.state == State::Confirmed).count();
        self.contract.missing(&self.terms, confirmed).or_else(|| self.standing().is_empty().then(|| "nobody has consented yet".into()))
    }

    pub fn receiver(&self, id: &str) -> Result<&Receiver> {
        self.receivers.iter().find(|r| r.id == id).ok_or_else(|| anyhow!("nobody by that id was asked"))
    }

    pub fn receiver_mut(&mut self, id: &str) -> Result<&mut Receiver> {
        self.receivers.iter_mut().find(|r| r.id == id).ok_or_else(|| anyhow!("nobody by that id was asked"))
    }

    /// The terms with their labels, to show.
    pub fn terms_shown(&self) -> Vec<(String, String)> {
        let value = |t: &str| self.terms.get(t).and_then(Value::as_str).filter(|v| !v.trim().is_empty());
        self.contract.terms.iter().filter_map(|t| Some((t.label.clone(), value(&t.name)?.to_string()))).collect()
    }
}

pub fn check_email(email: &str) -> Result<()> {
    let ok = email.len() <= 254
        && email.split_once('@').is_some_and(|(user, host)| !user.is_empty() && host.contains('.') && !host.contains('@') && !host.starts_with('.') && !host.ends_with('.'))
        && !email.chars().any(|c| c.is_whitespace() || c.is_control() || "<>()[],;:\\\"".contains(c));
    if !ok {
        bail!("`{email}` is not an email address");
    }
    Ok(())
}

/// 144 random bits, for a URL.
pub fn random_id() -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let mut bytes = [0u8; 18];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn hash(secret: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode(Sha256::digest(secret))
}

/// The media in MongoDB. Each is a JSON text, so credentials stay exactly as signed, beside what it is looked up by.
#[derive(Clone)]
pub struct Store {
    media: Collection<Document>,
}

impl Store {
    pub fn new(db: &Database) -> Self {
        Self { media: db.collection("consent_registry_media") }
    }

    fn document(media: &Media, version: i64) -> Result<Document> {
        let tokens: Vec<&str> = media.receivers.iter().map(|r| r.token_hash.as_str()).collect();
        Ok(doc! { "_id": &media.id, "version": version, "sender": &media.sender.did, "created_at": &media.created_at, "tokens": tokens, "json": serde_json::to_string(media)? })
    }

    fn read(found: &Document) -> Result<(Media, i64)> {
        Ok((serde_json::from_str(found.get_str("json")?)?, found.get_i64("version")?))
    }

    pub async fn insert(&self, media: &Media) -> Result<()> {
        self.media.insert_one(Self::document(media, 1)?).await?;
        Ok(())
    }

    pub async fn get(&self, id: &str) -> Result<Option<Media>> {
        self.media.find_one(doc! { "_id": id }).await?.map(|d| Ok(Self::read(&d)?.0)).transpose()
    }

    /// The media a receiver's link is for, and which receiver.
    pub async fn by_token(&self, token: &str) -> Result<Option<(Media, String)>> {
        let hash = hash(token);
        let Some(found) = self.media.find_one(doc! { "tokens": &hash }).await? else { return Ok(None) };
        let media = Self::read(&found)?.0;
        let receiver = media.receivers.iter().find(|r| r.token_hash == hash).map(|r| r.id.clone());
        Ok(receiver.map(|r| (media, r)))
    }

    pub async fn of_sender(&self, did: &str) -> Result<Vec<Media>> {
        let mut found = self.media.find(doc! { "sender": did }).await?;
        let mut all = Vec::new();
        while found.advance().await? {
            all.push(Self::read(&found.deserialize_current()?)?.0);
        }
        all.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(all)
    }

    /// Change a media. `change` runs again if someone else changed it meanwhile, so it must check what it relies on.
    pub async fn update<T>(&self, id: &str, now: &str, change: impl Fn(&mut Media) -> Result<T>) -> Result<(Media, T)> {
        for _ in 0..20 {
            let found = self.media.find_one(doc! { "_id": id }).await?.ok_or_else(|| anyhow!("there is no such request"))?;
            let (mut media, version) = Self::read(&found)?;
            let out = change(&mut media)?;
            media.updated_at = now.into();
            let written = self.media.replace_one(doc! { "_id": id, "version": version }, Self::document(&media, version + 1)?).await?;
            if written.matched_count == 1 {
                return Ok((media, out));
            }
        }
        bail!("too many changes at once; try again")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: &str = "2026-12-24T00:00:00Z";

    fn new(contract: &str, terms: Value, emails: &[&str]) -> Result<Media> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        Media::new(
            New {
                sender: Sender { did: "did:key:z6MkSender".into(), name: "Sam".into(), vouched_by: "Root".into() },
                sender_email: None,
                contract: Contract::load(&root, contract)?,
                terms: terms.as_object().unwrap().clone(),
                file_name: "a.jpg".into(),
                asset_hash: "aGFzaA==".into(),
                emails: emails.iter().map(|e| e.to_string()).collect(),
            },
            "https://registry.example",
            NOW,
        )
    }

    #[test]
    fn who_has_to_be_asked() {
        assert!(new("be-in-media", json!({}), &[]).is_err(), "the sender can't consent for others");
        assert!(new("be-in-media", json!({}), &["a@example.com", "A@example.com"]).is_err(), "twice");
        assert!(new("be-in-media", json!({}), &["not an email"]).is_err());
        let cc = |holders: &str, emails: &[&str]| new("creative-commons", json!({ "license": "CC-BY-4.0", "rightsHolders": holders }), emails);
        assert!(cc("sole", &[]).is_ok());
        assert!(cc("sole", &["a@example.com"]).is_err());
        assert!(cc("joint", &[]).is_err());
        assert!(cc("joint", &["a@example.com"]).is_ok());
    }

    #[test]
    fn when_a_file_can_be_finished() {
        let mut m = new("be-in-media", json!({}), &["a@example.com", "b@example.com"]).unwrap();
        assert_eq!(m.drafts().len(), 2);
        m.receivers[0].consent.turn(State::Signed, NOW);
        assert!(m.missing().is_some(), "the sender hasn't confirmed the name");
        m.receivers[0].consent.turn(State::Confirmed, NOW);
        assert!(m.missing().is_none(), "one is enough, and the other is left out");
        assert_eq!(m.standing().len(), 1);
        m.receivers[0].consent.turn(State::Withdrawn, NOW);
        assert!(m.missing().is_some());
    }

    #[test]
    fn asking_again_drops_what_another_signed() {
        let mut m = new("be-in-media", json!({}), &["a@example.com", "b@example.com"]).unwrap();
        let id = m.receivers[0].id.clone();
        assert!(m.ask_again(&id, "c@example.com", "t", NOW).is_err(), "the sender hasn't signed");
        m.receivers[0].consent.credential["proof"] = json!(["sender's", "stranger's"]);
        m.receivers[0].consent.turn(State::Signed, NOW);
        assert!(m.ask_again(&id, "b@example.com", "t", NOW).is_err(), "someone else's address");
        m.ask_again(&id, "c@example.com", "t", NOW).unwrap();
        let r = m.receiver(&id).unwrap();
        assert_eq!((r.consent.state, &r.consent.credential["proof"], r.token_hash.as_str()), (State::Asked, &json!(["sender's"]), hash("t").as_str()));
    }

    #[test]
    fn no_email_is_in_a_credential() {
        let m = new("be-in-media", json!({}), &["dana@example.com"]).unwrap();
        assert!(!m.drafts()[0].to_string().contains("dana"));
    }
}
