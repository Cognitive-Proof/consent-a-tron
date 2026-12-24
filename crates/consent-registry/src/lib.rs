//! A consent registry. Someone uploads a file, picks a contract and names the people to ask; each signs a W3C consent
//! credential of their own; the sender's wallet then signs the file with all of them in it. The registry keeps which
//! consents still stand, at a link that is in the file.
//!
//! Wallets connect by a QR code: over DIDComm (CAWG Sign-off) for a CAWG certificate or an identity card, or over
//! OpenID4VP for a mobile document.

mod exchange;
mod flows;
mod mdoc;
mod model;
mod pages;
mod proof;
mod signing;
mod signoff;

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context as _, Result};
use axum::Router;
use cawg_consent_test::{identity::CardIssuer, load_ed25519_pem, pki};
use demo_common::{mongodb::Database, Blobs, Mailer};
use owt_agent::{Agent, AgentConfig, Hosts, PeerMethod};
use serde_json::Value;

use exchange::Exchange;
use model::{Sender, Store};

pub use mdoc::MdocConfig;

const NAME: &str = "Consent Registry";
const CARD_CONTEXT: &str = "https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld";
const SESSION_TIME: Duration = Duration::from_secs(8 * 60 * 60);
/// How long an identity card issuer's keys are used before they are fetched again.
const ISSUER_TIME: Duration = Duration::from_secs(60 * 60);

pub struct Config {
    /// Has `schemas/`, `contracts/`, `contexts/` and, unless given as `PKI_…` variables, `pki/`.
    pub root: PathBuf,
    /// Where people and wallets reach us.
    pub url: String,
    /// Where the links in credentials and files start. Always https.
    pub records_url: String,
    /// DIDs of issuers whose identity cards name people, and the type of those cards.
    pub card_issuers: Vec<String>,
    pub card_type: String,
    /// None: no mobile documents.
    pub mdoc: Option<MdocConfig>,
    /// Published hosts served on this machine instead, for local runs.
    pub hosts: Hosts,
}

impl Config {
    /// `CONSENT_REGISTRY_URL`, `CONSENT_REGISTRY_RECORDS_URL`, `CARD_ISSUERS`, `CARD_TYPE`, `MDOC_ISSUER_CA`, `MDOC_TYPE`,
    /// `MDOC_NAMESPACE` and `OWT_HOSTS`: see README.md.
    pub fn from_env(root: PathBuf, local_port: u16) -> Result<Self> {
        let var = |name: &str| std::env::var(name).ok().map(|v| v.trim().trim_end_matches('/').to_string()).filter(|v| !v.is_empty());
        let url = var("CONSENT_REGISTRY_URL").unwrap_or_else(|| format!("http://localhost:{local_port}"));
        let records_url = var("CONSENT_REGISTRY_RECORDS_URL").unwrap_or_else(|| url.replacen("http://", "https://", 1));
        let card_issuers = var("CARD_ISSUERS").unwrap_or_else(|| "did:web:citizens.utopia-world.dev".into());
        Ok(Self {
            root,
            url,
            records_url,
            card_issuers: card_issuers.split(',').map(|d| d.trim().to_string()).filter(|d| !d.is_empty()).collect(),
            card_type: var("CARD_TYPE").unwrap_or_else(|| "https://citizens.utopia-world.dev/credentials/CitizenCard/v1".into()),
            mdoc: MdocConfig::from_env()?,
            hosts: Hosts::from_env(),
        })
    }
}

/// The registry's own CAWG certificate, for people whose mobile document stays here.
pub(crate) struct Own {
    pub key: ed25519_dalek::SigningKey,
    pub chain_pem: String,
}

pub(crate) struct App {
    pub config: Config,
    pub store: Store,
    pub blobs: Blobs,
    pub mailer: Mailer,
    pub requester: signoff::Requester,
    pub agent: Agent,
    pub own: Option<Own>,
    pub mdoc: Option<mdoc::Mdocs>,
    pub exchanges: Mutex<HashMap<String, Exchange>>,
    sessions: Mutex<HashMap<String, (Sender, Instant)>>,
    cards: Mutex<HashMap<String, (CardIssuer, Instant)>>,
}

pub(crate) type Shared = Arc<App>;

impl App {
    /// Signs someone in. Returns the cookie's value.
    pub fn sign_in(&self, sender: Sender) -> String {
        let token = model::random_id();
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, (_, since)| since.elapsed() < SESSION_TIME);
        sessions.insert(model::hash(&token), (sender, Instant::now()));
        token
    }

    pub fn session(&self, token: &str) -> Option<Sender> {
        let sessions = self.sessions.lock().unwrap();
        sessions.get(&model::hash(token)).filter(|(_, since)| since.elapsed() < SESSION_TIME).map(|(s, _)| s.clone())
    }

    pub fn sign_out(&self, token: &str) {
        self.sessions.lock().unwrap().remove(&model::hash(token));
    }

    /// The issuers of identity cards whose keys can be had. One that can't be reached is left out: cards of its can't be
    /// used then.
    pub async fn card_issuers(&self) -> Vec<CardIssuer> {
        let mut out = Vec::new();
        for did in &self.config.card_issuers {
            let known = self.cards.lock().unwrap().get(did).filter(|(_, since)| since.elapsed() < ISSUER_TIME).map(|(i, _)| i.clone());
            let issuer = match known {
                Some(issuer) => Ok(issuer),
                None => self.fetch_issuer(did).await,
            };
            match issuer {
                Ok(issuer) => out.push(issuer),
                Err(error) => tracing::warn!(%did, "identity cards of this issuer can't be used now: {error:#}"),
            }
        }
        out
    }

    async fn fetch_issuer(&self, did: &str) -> Result<CardIssuer> {
        let fetched = tokio::time::timeout(Duration::from_secs(5), self.agent.web().users_did_web_document(did)).await;
        let did_document = fetched.map_err(|_| anyhow!("it takes too long to answer"))??;
        if did_document["id"] != did {
            return Err(anyhow!("its DID document is for {}", did_document["id"]));
        }
        let context: Value = serde_json::from_str(&std::fs::read_to_string(self.config.root.join("contexts/CitizenCard-v1.jsonld"))?)?;
        let issuer = CardIssuer { did_document, contexts: HashMap::from([(CARD_CONTEXT.to_string(), context)]) };
        self.cards.lock().unwrap().insert(did.to_string(), (issuer.clone(), Instant::now()));
        Ok(issuer)
    }

    /// The public record's link, as credentials and files have it.
    pub fn record_url(&self, id: &str) -> String {
        format!("{}/m/{id}", self.config.records_url)
    }
}

/// The whole site.
pub fn app(config: Config, db: &Database) -> Result<Router> {
    let agent = Agent::new(AgentConfig {
        invitation_base_url: format!("{}/invitation", config.url),
        hosts: config.hosts.clone(),
        // Its DIDs are half as long, which the QR codes need
        peer_method: PeerMethod::Peer2,
        ..AgentConfig::service(&format!("{}/didcomm", config.url))
    })?;
    let requester = signoff::Requester::new(agent.clone(), pki(&config.root, "cawg-root.pem")?, NAME)?;
    // Only mobile documents need these, so the rest works without
    let own = match (pki(&config.root, "consent-registry.key"), pki(&config.root, "consent-registry.chain.pem")) {
        (Ok(key), Ok(chain_pem)) => Some(Own { key: load_ed25519_pem(&key).context("consent-registry.key")?, chain_pem }),
        _ => None,
    };
    let mdoc = match (&config.mdoc, &own) {
        (Some(mdoc), Some(_)) => Some(mdoc::Mdocs::new(&agent, mdoc.clone(), &config.url)?),
        (Some(_), None) => return Err(anyhow!("mobile documents need the registry's own certificate: run scripts/make-registry-cert.sh")),
        _ => None,
    };
    let openid = mdoc.as_ref().map(|m| m.router());
    let didcomm = agent.router();
    let app = Arc::new(App {
        store: Store::new(db),
        blobs: Blobs::from_env(&config.root)?,
        mailer: Mailer::new("consent-registry", db),
        config,
        requester,
        agent,
        own,
        mdoc,
        exchanges: Default::default(),
        sessions: Default::default(),
        cards: Default::default(),
    });
    let mut router = pages::router(app).nest("/didcomm", didcomm);
    if let Some(openid) = openid {
        router = router.nest("/openid4vp", openid);
    }
    Ok(router)
}
