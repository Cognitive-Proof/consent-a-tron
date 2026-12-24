//! The registry with real wallets: people with CAWG certificates (from ca-example-cawg), an identity card (issued by
//! Utopia World's own kit) and a mobile document. Run it with scripts/test-registry.sh, which starts what it needs;
//! without `CA_EXAMPLE_BIN` and `MONGODB_URI` these tests are skipped.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use cawg_consent_test::{
    identity::CardIssuer,
    verify::{verify_asset, Inputs, Report},
    verify_proofs,
};
use consent_registry::{Config, MdocConfig};
use owt_didcomm::P256KeyPair;
use owt_holder::{oid4vp::TrustUse, Agent, AgentConfig, EnrollmentState, Hosts, SignoffState};
use owt_vc::{transaction::*, x509::Certificate};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ED25519};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
};

const PHOTO: &[u8] = include_bytes!("../../../fixtures/sample.jpg");
const MDL: &str = "org.iso.18013.5.1.mDL";
const NS: &str = "org.iso.18013.5.1";
const RECORDS: &str = "https://registry.example";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn wallet_repo() -> PathBuf {
    repo().join("../Open_Wallet_Tauri-consent")
}

struct World {
    root: tempfile::TempDir,
    url: String,
    ca: String,
    ca_root: String,
    hosts: Hosts,
    cards: Program,
    mdocs: owt_issuer::Issuer,
    db: demo_common::mongodb::Database,
    http: reqwest::Client,
    _ca: Child,
}

/// Utopia World's kit as a service that issues citizen cards.
struct Program {
    _child: Child,
    ready: Value,
}

async fn wait<T>(what: &str, mut look: impl AsyncFnMut() -> Option<T>) -> T {
    for _ in 0..600 {
        if let Some(found) = look().await {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out: {what}");
}

fn ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.not_before = rcgen::date_time_ymd(2026, 1, 1);
    p.not_after = rcgen::date_time_ymd(2036, 1, 1);
    CertifiedIssuer::self_signed(p, KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()).unwrap()
}

/// A directory like the repository, with keys made for this run.
fn root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for dir in ["contracts", "schemas", "contexts"] {
        std::fs::create_dir(root.path().join(dir)).unwrap();
        for file in std::fs::read_dir(repo().join(dir)).unwrap().flatten() {
            std::fs::copy(file.path(), root.path().join(dir).join(file.file_name())).unwrap();
        }
    }
    std::fs::create_dir(root.path().join("pki")).unwrap();
    let write = |name: &str, text: String| std::fs::write(root.path().join("pki").join(name), text).unwrap();
    let leaf = |name: &str, key: &KeyPair, purposes: Vec<ExtendedKeyUsagePurpose>, ca: &CertifiedIssuer<'static, KeyPair>| {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, name);
        p.distinguished_name.push(DnType::OrganizationName, "Consent Test");
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = purposes;
        p.use_authority_key_identifier_extension = true;
        p.not_before = rcgen::date_time_ymd(2026, 1, 1);
        p.not_after = rcgen::date_time_ymd(2036, 1, 1);
        p.signed_by(key, ca).unwrap().pem() + &ca.pem()
    };
    let document_signing = || ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 5, 5, 7, 3, 36]);
    let (c2pa, cawg) = (ca("Test C2PA Root"), ca("Test CAWG Root"));
    let claim = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let own = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    write("c2pa-root.pem", c2pa.pem());
    write("cawg-root.pem", cawg.pem());
    write("cawg-root.key", cawg.key().serialize_pem());
    write("claim-signer.key", claim.serialize_pem());
    write("claim-signer.chain.pem", leaf("Test Claim Signer", &claim, vec![document_signing()], &c2pa));
    write("consent-registry.key", own.serialize_pem());
    write("consent-registry.chain.pem", leaf("Consent Registry", &own, vec![ExtendedKeyUsagePurpose::EmailProtection, document_signing()], &cawg));
    root
}

async fn listener() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    (listener, url)
}

fn mdoc_file(name: &str) -> String {
    std::fs::read_to_string(wallet_repo().join("crates/owt-issuer/tests/x509").join(name)).unwrap()
}

/// Issues mobile documents that may agree to our transactions.
async fn mdoc_issuer() -> owt_issuer::Issuer {
    use owt_issuer::*;
    let (listener, url) = listener().await;
    let agent = owt_agent::Agent::new(Default::default()).unwrap();
    let keys = LocalKeys::new().with("doc", P256KeyPair::from_pem(&mdoc_file("signer.key")).unwrap());
    let format = Format::Mdoc { doc_type: MDL.into(), types: Default::default(), transaction_types: vec![CONSENT_TRANSACTION.into(), WITHDRAWAL_TRANSACTION.into()] };
    let chain = vec![Certificate::parse(&mdoc_file("signer.pem")).unwrap()];
    let mut config = IssuerConfig::new(keys, vec![CredentialKind::new("mdl", format, Signer::certificate(chain, "doc"))]);
    config.openid = Some(OpenIdConfig::new(&url).unwrap());
    let issuer = Issuer::new(&agent, config).await.unwrap();
    let app = issuer.openid_router().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    issuer
}

impl Program {
    async fn cards(mongo: &str) -> Self {
        let mut command = Command::new("node");
        command.arg("src/service.mjs").current_dir(wallet_repo().join("interop/utopia")).env("MONGODB_URI", mongo);
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).kill_on_drop(true).spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = tokio::time::timeout(Duration::from_secs(60), async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(v) = serde_json::from_str::<Value>(&line).ok().filter(|v| v["ready"] == true) {
                    return v;
                }
            }
            panic!("the card service did not start");
        });
        let ready = ready.await.unwrap();
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        Self { _child: child, ready }
    }
}

impl World {
    /// None: what the tests need isn't there.
    async fn new() -> Option<Self> {
        let (Ok(bin), Ok(mongo)) = (std::env::var("CA_EXAMPLE_BIN"), std::env::var("MONGODB_URI")) else {
            eprintln!("SKIPPED: run scripts/test-registry.sh");
            return None;
        };
        // These would send real emails, or write to a real bucket
        for var in ["RESEND_API_KEY", "GCS_BUCKET"] {
            assert!(std::env::var(var).is_ok_and(|v| v.is_empty()), "{var} must be set, and empty");
        }
        let root = root();
        let (port, ca) = {
            let (l, url) = listener().await;
            (l.local_addr().unwrap().port(), url)
        };
        let pki = root.path().join("pki");
        let ca_process = Command::new(bin)
            .current_dir(root.path())
            .env("PORT", port.to_string())
            .env("CA_CERT", pki.join("cawg-root.pem"))
            .env("CA_KEY", pki.join("cawg-root.key"))
            .env("RUST_LOG", "warn")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let http = reqwest::Client::new();
        let ca_root = wait("the CA", async || http.get(format!("{ca}/ca.pem")).send().await.ok()?.text().await.ok()).await;

        let cards = Program::cards(&mongo).await;
        let card_url = cards.ready["url"].as_str().unwrap();
        let hosts = Hosts::parse(&format!("citizens.utopia-world.dev={card_url}")).unwrap();
        let mdocs = mdoc_issuer().await;

        let name = format!("consent_registry_test_{}", &cawg_consent_test::uuid_v4()[..8]);
        let db = demo_common::mongodb::Client::with_uri_str(&mongo).await.unwrap().database(&name);
        let (listener, url) = listener().await;
        let config = Config {
            root: root.path().into(),
            url: url.clone(),
            records_url: RECORDS.into(),
            card_issuers: vec!["did:web:citizens.utopia-world.dev".into()],
            card_type: "https://citizens.utopia-world.dev/credentials/CitizenCard/v1".into(),
            mdoc: Some(MdocConfig { doc_type: MDL.into(), namespace: NS.into(), issuers: vec![Certificate::parse(&mdoc_file("ca.pem")).unwrap()] }),
            hosts: hosts.clone(),
        };
        let app = consent_registry::app(config, &db).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Some(Self { root, url, ca, ca_root, hosts, cards, mdocs, db, http, _ca: ca_process })
    }

    async fn done(self) {
        self.db.drop().await.unwrap();
    }

    fn wallet(&self) -> Agent {
        let agent = Agent::open(AgentConfig { hosts: self.hosts.clone(), transaction_types: TransactionType::known(), ..Default::default() }).unwrap();
        agent.trust_certificate_for(&self.ca_root, &[TrustUse::Signing]).unwrap();
        agent.trust_certificate_for(&mdoc_file("ca.pem"), &[TrustUse::Issuers]).unwrap();
        agent
    }

    async fn post(&self, url: String, body: Value) -> Value {
        let response = self.http.post(&url).json(&body).send().await.unwrap();
        let (status, text) = (response.status(), response.text().await.unwrap());
        assert!(status.is_success(), "{url}: {status} {text}");
        serde_json::from_str(&text).unwrap_or_default()
    }

    /// A wallet with a certificate for `email`.
    async fn certified(&self, email: &str) -> Agent {
        let agent = self.wallet();
        self.enroll(&agent, email).await;
        agent
    }

    async fn enroll(&self, agent: &Agent, email: &str) {
        let invitation = self.post(format!("{}/api/invitations", self.ca), json!({})).await["url"].as_str().unwrap().to_string();
        let id = agent.enroll_certificate(&invitation, email, None).await.unwrap().id;
        let state = |wanted| async move || (agent.enrollment(&id_of(agent)).unwrap().state == wanted).then_some(());
        fn id_of(agent: &Agent) -> String {
            agent.enrollments().last().unwrap().id.clone()
        }
        wait("a code", state(EnrollmentState::CodeNeeded)).await;
        let code = wait("the emailed code", async || {
            let outbox: Value = self.http.get(format!("{}/api/outbox", self.ca)).send().await.ok()?.json().await.ok()?;
            outbox.as_array()?.iter().filter(|m| m["to"] == email).find_map(|m| {
                let text = m["body"].as_str()?.replace(email, "");
                text.split(|c: char| !c.is_ascii_digit()).find(|r| r.len() == 6).map(str::to_string)
            })
        })
        .await;
        agent.submit_enrollment_code(&id, &code).await.unwrap();
        wait("a certificate", state(EnrollmentState::Issued)).await;
    }

    /// A wallet with Ada Štarling's citizen card, and nothing else.
    async fn with_card(&self) -> (Agent, String) {
        let agent = self.wallet();
        agent.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let offer = self.post(format!("{}/offer", self.cards.ready["control"].as_str().unwrap()), json!({})).await;
        agent.accept_invitation(offer["invitationUrl"].as_str().unwrap()).await.unwrap();
        let exchange = wait("a card", async || agent.credential_exchanges().first().cloned()).await;
        agent.accept_credential_offer(&exchange.id).await.unwrap();
        let card = wait("the card", async || agent.credentials().first().map(|c| c.id.clone())).await;
        (agent, card)
    }

    /// A wallet with a driver's license of `given` Holder.
    async fn with_mdoc(&self, given: &str) -> Agent {
        let agent = self.wallet();
        let claims = json!({ (NS): { "given_name": given, "family_name": "Holder", "birth_date": "1990-02-03" } });
        let offered = self.mdocs.offer_by_openid(vec![owt_issuer::Order::new("mdl", claims)], Default::default()).await.unwrap();
        let offer = agent.receive_openid_offer(&offered.link).await.unwrap();
        agent.accept_openid_offer(&offer.id, None).await.unwrap();
        agent
    }

    fn browser(&self) -> Browser {
        Browser { url: self.url.clone(), http: reqwest::Client::builder().cookie_store(true).build().unwrap() }
    }

    async fn sign_in(&self, wallet: &Agent) -> Browser {
        let browser = self.browser();
        browser.sign("/sign-in", wallet, None).await.unwrap();
        browser
    }

    /// The newest private link emailed to `email`.
    async fn link(&self, email: &str) -> String {
        let outbox = self.db.collection::<demo_common::Email>("outbox");
        let mut found = outbox.find(demo_common::mongodb::bson::doc! { "to": email }).await.unwrap();
        let mut link = None;
        while found.advance().await.unwrap() {
            let mail = found.deserialize_current().unwrap();
            assert_eq!(mail.delivery, "outbox-only");
            link = Some(mail.link);
        }
        link.unwrap_or_else(|| panic!("no email to {email}")).strip_prefix(&self.url).unwrap().to_string()
    }

    /// The finished file as anyone who trusts the same roots and card issuer sees it.
    async fn verify(&self, file: Vec<u8>) -> Report {
        let card_url = self.cards.ready["url"].as_str().unwrap();
        let did_document: Value = self.http.get(format!("{card_url}/.well-known/did.json")).send().await.unwrap().json().await.unwrap();
        let context = serde_json::from_str(include_str!("../../../contexts/CitizenCard-v1.jsonld")).unwrap();
        let contexts = HashMap::from([("https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld".to_string(), context)]);
        let root = self.root.path().to_path_buf();
        let inputs = Inputs { card_issuers: vec![CardIssuer { did_document, contexts }], ..Default::default() };
        tokio::task::spawn_blocking(move || verify_asset(&root, "image/jpeg", &file, &inputs).unwrap()).await.unwrap()
    }

    /// The public record, by the state of each credential.
    async fn record(&self, id: &str) -> BTreeMap<String, String> {
        let response = self.http.get(format!("{}/m/{id}", self.url)).header("accept", "application/json").send().await.unwrap();
        let record: Value = response.json().await.unwrap();
        assert_eq!(record["id"], format!("{RECORDS}/m/{id}"));
        assert!(verify_proofs(&record).unwrap().iter().all(|p| p.valid) && record["proof"].is_array(), "signed by the registry");
        record["consents"].as_array().unwrap().iter().map(|c| (c["credential"].as_str().unwrap().into(), c["status"].as_str().unwrap().into())).collect()
    }
}

/// Someone's browser: the pages, and the codes they show to a wallet.
struct Browser {
    url: String,
    http: reqwest::Client,
}

impl Browser {
    async fn get(&self, path: &str) -> (u16, String) {
        let response = self.http.get(format!("{}{path}", self.url)).header("accept", "text/html").send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    async fn page(&self, path: &str) -> String {
        let (status, text) = self.get(path).await;
        assert_eq!(status, 200, "{path}: {text}");
        text
    }

    async fn submit(&self, path: &str, form: &[(&str, &str)]) -> (u16, String) {
        let response = self.http.post(format!("{}{path}", self.url)).form(form).send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    /// Uploads the photo. Returns the request's path.
    async fn create(&self, fields: &[(&str, &str)]) -> Result<String, String> {
        let part = reqwest::multipart::Part::bytes(PHOTO.to_vec()).file_name("beach.jpg").mime_str("image/jpeg").unwrap();
        let mut form = reqwest::multipart::Form::new().part("file", part);
        for (k, v) in fields {
            form = form.text(k.to_string(), v.to_string());
        }
        let response = self.http.post(format!("{}/new", self.url)).multipart(form).send().await.unwrap();
        let path = response.url().path().to_string();
        if response.status().is_success() { Ok(path) } else { Err(response.text().await.unwrap()) }
    }

    /// Presses a button that shows a code. Returns the exchange's id and the code's link.
    async fn code(&self, path: &str) -> Result<(String, String), String> {
        let response = self.http.post(format!("{}{path}", self.url)).send().await.unwrap();
        if !response.status().is_success() {
            return Err(response.headers()["x-problem"].to_str().unwrap().into());
        }
        let offered: Value = response.json().await.unwrap();
        assert!(offered["qr"].as_str().unwrap().contains("<svg"));
        Ok((offered["id"].as_str().unwrap().into(), offered["link"].as_str().unwrap().into()))
    }

    async fn outcome(&self, id: &str) -> Result<(), String> {
        wait("the registry", async || {
            let state: Value = self.http.get(format!("{}/exchanges/{id}", self.url)).send().await.unwrap().json().await.unwrap();
            match state["state"].as_str().unwrap() {
                "done" => Some(Ok(())),
                "failed" => Some(Err(state["text"].as_str().unwrap().to_string())),
                _ => None,
            }
        })
        .await
    }

    /// Presses a button, and answers with a wallet: with its certificate, or this card. Err: why it failed.
    async fn sign(&self, path: &str, wallet: &Agent, card: Option<&str>) -> Result<(), String> {
        let (id, link) = self.code(path).await?;
        let signoff = wallet.accept_signoff_invitation(&link).await.unwrap().id;
        let asked = wait("the request", async || Some(wallet.signoff(&signoff).unwrap()).filter(|s| s.state != SignoffState::Connecting)).await;
        assert_eq!(asked.state, SignoffState::RequestReceived, "{:?}", asked.error);
        match card {
            Some(card) => {
                assert!(wallet.signoff_cards(&signoff).unwrap().iter().any(|c| c.id == card), "the card fits");
                wallet.approve_signoff_with_card(&signoff, card).await.map_err(|e| e.to_string())?;
            }
            None => {
                if let Err(error) = wallet.approve_signoff(&signoff, None).await {
                    wallet.decline_signoff(&signoff, None).await.unwrap();
                    assert!(self.outcome(&id).await.is_err());
                    return Err(error.to_string());
                }
            }
        }
        self.outcome(&id).await?;
        let s = wait("the wallet's end", async || Some(wallet.signoff(&signoff).unwrap()).filter(|s| !matches!(s.state, SignoffState::Approved | SignoffState::SignatureSent))).await;
        assert_eq!(s.state, SignoffState::Signed, "{:?}", s.error);
        Ok(())
    }

    /// The same with a mobile document.
    async fn agree(&self, path: &str, wallet: &Agent) -> Result<(), String> {
        let (id, link) = self.code(path).await?;
        let request = wallet.receive_openid_request(&link).await.unwrap().id;
        let preview = wallet.openid_request_preview(&request, &Default::default()).map_err(|e| e.to_string())?;
        let shown = preview.into_iter().map(|(query, shared)| (query, shared.credential_id)).collect();
        wallet.accept_openid_request(&request, &shown).await.map_err(|e| e.to_string())?;
        self.outcome(&id).await
    }

    async fn download(&self, path: &str) -> Vec<u8> {
        let response = self.http.get(format!("{}{path}", self.url)).send().await.unwrap();
        assert_eq!(response.status(), 200);
        response.bytes().await.unwrap().to_vec()
    }
}

/// The path of the form that acts on `email`'s answer.
fn place(page: &str, email: &str, action: &str) -> String {
    let card = &page[page.find(&format!("<strong>{email}</strong>")).unwrap_or_else(|| panic!("no {email}"))..];
    let end = card.find("</article>").unwrap();
    let action = format!("/{action}\"");
    let found = card[..end].find(&action).unwrap_or_else(|| panic!("no {action} for {email}: {}", &card[..end]));
    let start = card[..found].rfind("action=\"").unwrap() + 8;
    card[start..found + action.len() - 1].to_string()
}

fn names(report: &Report) -> Vec<String> {
    report.credentials.iter().filter_map(|c| c.signer.as_ref().map(|s| s.name.clone())).collect()
}

#[tokio::test]
async fn people_in_a_photo_consent_each_in_their_own_way() {
    let Some(world) = World::new().await else { return };
    let (sam, dana, (ada, card), max) = tokio::join!(world.certified("sam@example.com"), world.certified("dana@example.com"), world.with_card(), world.with_mdoc("Max"));
    let sender = world.sign_in(&sam).await;

    assert!(sender.create(&[("contract", "be-in-media")]).await.unwrap_err().contains("at least one person"));
    let people = "dana@example.com ada@example.com\nmax@example.com, no@example.com";
    let request = sender.create(&[("contract", "be-in-media"), ("receivers", people), ("sender_email", "sam@example.com")]).await.unwrap();
    let id = request.rsplit('/').next().unwrap().to_string();
    assert!(sender.code(&format!("{request}/finish")).await.is_err(), "nobody signed");
    sender.sign(&format!("{request}/send"), &sam, None).await.unwrap();

    // Each at their own link, without signing in
    let anyone = world.browser();
    let links = [world.link("dana@example.com").await, world.link("ada@example.com").await, world.link("max@example.com").await, world.link("no@example.com").await];
    let page = anyone.page(&links[0]).await;
    assert!(page.contains("I consent to be in this media.") && !page.contains("ada@example.com"));
    assert!(!anyone.download(&format!("{}/media", links[0])).await.is_empty());
    assert!(anyone.sign(&format!("{}/sign", links[0]), &sam, None).await.is_err(), "the sender for someone else");
    let (first, second, third) = (links[0].clone() + "/sign", links[1].clone() + "/sign", links[2].clone() + "/document");
    let (a, b, c) = tokio::join!(anyone.sign(&first, &dana, None), anyone.sign(&second, &ada, Some(&card)), anyone.agree(&third, &max));
    for answer in [a, b, c] {
        answer.unwrap();
    }
    assert!(anyone.code(&format!("{}/sign", links[0])).await.unwrap_err().contains("already answered"));
    assert_eq!(anyone.submit(&format!("{}/decline", links[3]), &[]).await.0, 200);

    // Nothing goes in until the sender says that it is them
    assert!(sender.code(&format!("{request}/finish")).await.is_err());
    let page = sender.page(&request).await;
    assert!(["Ada Štarling", "Max Holder", "declined"].iter().all(|t| page.contains(t)), "{page}");
    for email in ["dana@example.com", "ada@example.com", "max@example.com"] {
        assert_eq!(sender.submit(&place(&page, email, "confirm"), &[]).await.0, 200);
    }
    assert_eq!(anyone.get(&format!("/m/{id}")).await.0, 404, "no record before there is a file");
    sender.sign(&format!("{request}/finish"), &sam, None).await.unwrap();

    let file = sender.download(&format!("{request}/signed")).await;
    let report = world.verify(file.clone()).await;
    assert!(report.valid, "{}", serde_json::to_string_pretty(&report.credentials).unwrap());
    let names = names(&report);
    assert_eq!(names.len(), 3);
    assert!(names.contains(&"Ada Štarling".to_string()) && names.contains(&"Consent Registry".to_string()), "{names:?}");
    // The one with a mobile document isn't in it, nor are addresses that nobody signed with
    let store = report.manifest_store.to_string();
    assert!(store.contains(&format!("{RECORDS}/m/{id}")));
    assert!(["Max", "Holder", "ada@example.com", "max@example.com", "no@example.com"].iter().all(|private| !store.contains(private)));

    let record = world.record(&id).await;
    assert!(record.len() == 3 && record.values().all(|s| s == "active"), "{record:?}");
    let public = anyone.page(&format!("/m/{id}")).await;
    assert!(["Dana", "dana@", "Ada", "Max", "sam@"].iter().all(|name| !public.contains(name)));

    // Each withdraws with what they signed with, and nobody else can
    let stranger = world.with_mdoc("Mallory").await;
    assert!(anyone.sign(&format!("{}/withdraw", links[0]), &sam, None).await.is_err());
    assert!(anyone.agree(&format!("{}/withdraw", links[2]), &stranger).await.unwrap_err().contains("same document"));
    assert!(world.record(&id).await.values().all(|s| s == "active"));
    anyone.sign(&format!("{}/withdraw", links[0]), &dana, None).await.unwrap();
    anyone.sign(&format!("{}/withdraw", links[1]), &ada, Some(&card)).await.unwrap();
    assert_eq!(world.record(&id).await.values().filter(|s| *s == "active").count(), 1);
    anyone.agree(&format!("{}/withdraw", links[2]), &max).await.unwrap();
    assert!(world.record(&id).await.values().all(|s| s == "withdrawn"));
    assert!(anyone.page(&links[0]).await.contains("You withdrew your consent"));
    world.done().await;
}

#[tokio::test]
async fn one_person_licenses_their_own_work() {
    let Some(world) = World::new().await else { return };
    let sam = world.certified("sam@example.com").await;
    let sender = world.sign_in(&sam).await;
    let terms = |holders| [("contract", "creative-commons"), ("creative-commons.license", "CC-BY-4.0"), ("creative-commons.rightsHolders", holders)];
    assert!(sender.create(&terms("joint")).await.is_err(), "the others have to be named");
    let request = sender.create(&terms("sole")).await.unwrap();
    sender.sign(&format!("{request}/send"), &sam, None).await.unwrap();
    sender.sign(&format!("{request}/finish"), &sam, None).await.unwrap();
    let report = world.verify(sender.download(&format!("{request}/signed")).await).await;
    assert!(report.valid && report.credentials.len() == 1);
    assert_eq!(report.credentials[0].public_terms["license"], "CC-BY-4.0");
    assert!(sender.code(&format!("{request}/withdraw")).await.unwrap_err().contains("can't be withdrawn"));
    world.done().await;
}

#[tokio::test]
async fn a_request_is_its_senders_and_a_link_is_its_receivers() {
    let Some(world) = World::new().await else { return };
    let (sam, eve, dana) = tokio::join!(world.certified("sam@example.com"), world.certified("eve@example.com"), world.certified("dana@example.com"));
    let (sender, other, anyone) = (world.sign_in(&sam).await, world.sign_in(&eve).await, world.browser());
    let request = sender.create(&[("contract", "on-website"), ("on-website.website", "https://shop.example"), ("receivers", "dana@exmple.com")]).await.unwrap();
    let id = request.rsplit('/').next().unwrap();
    for path in ["", "/media", "/signed"] {
        assert_eq!(other.get(&format!("{request}{path}")).await.0, 404);
        assert_eq!(anyone.get(&format!("{request}{path}")).await.0, 401);
    }
    assert!(other.code(&format!("{request}/send")).await.is_err());
    // The sender's session doesn't make another wallet the sender
    assert!(sender.sign(&format!("{request}/send"), &eve, None).await.is_err());
    sender.sign(&format!("{request}/send"), &sam, None).await.unwrap();

    // Eve got the link by a mistyped address, and signed. The sender sees who it was, and asks again
    let astray = world.link("dana@exmple.com").await;
    anyone.sign(&format!("{astray}/sign"), &eve, None).await.unwrap();
    let page = sender.page(&request).await;
    assert!(page.contains("eve@example.com"), "the name on Eve's certificate is shown");
    assert_eq!(sender.submit(&place(&page, "dana@exmple.com", "again"), &[("email", "dana@example.com")]).await.0, 200);
    assert_eq!(anyone.get(&astray).await.0, 404);
    let link = world.link("dana@example.com").await;
    anyone.sign(&format!("{link}/sign"), &dana, None).await.unwrap();
    let page = sender.page(&request).await;
    assert!(!page.contains("eve@example.com"));
    sender.submit(&place(&page, "dana@example.com", "confirm"), &[]).await;

    // Someone added later is asked by one more signature
    sender.submit(&format!("{request}/receivers"), &[("email", "late@example.com")]).await;
    sender.sign(&format!("{request}/send"), &sam, None).await.unwrap();
    assert!(anyone.page(&world.link("late@example.com").await).await.contains("https://shop.example"));

    // Withdrawn before the file is finished: it doesn't go in
    anyone.sign(&format!("{link}/withdraw"), &dana, None).await.unwrap();
    sender.sign(&format!("{request}/finish"), &sam, None).await.unwrap();
    let report = world.verify(sender.download(&format!("{request}/signed")).await).await;
    assert!(report.valid && report.credentials.len() == 1);
    assert!(anyone.code(&format!("{}/sign", world.link("late@example.com").await)).await.unwrap_err().contains("finished"));

    // A certificate made since then doesn't get in the way of the one that signed
    world.enroll(&sam, "sam-new@example.com").await;
    sender.sign(&format!("{request}/withdraw"), &sam, None).await.unwrap();
    assert!(world.record(id).await.values().all(|s| s == "withdrawn"));

    // Another site can't make someone's browser do things here
    let forged = sender.http.post(format!("{}/sign-out", world.url)).header("sec-fetch-site", "cross-site").send().await.unwrap();
    assert_eq!(forged.status(), 403);
    world.done().await;
}

