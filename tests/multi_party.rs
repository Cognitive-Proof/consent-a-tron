//! One photo, a sender and several receivers, end to end: the consents are
//! signed, go into a C2PA manifest that the sender's CAWG identity assertion
//! covers, and `verify_asset` reads them back. Then everything that must be
//! refused. The PKI is made here; the identity cards were issued by Utopia
//! World's own kit (scripts/make-card-vector.mjs).

use std::{collections::HashMap, io::Cursor, path::Path};

use c2pa::{
    identity::{
        builder::{IdentityAssertionBuilder, IdentityAssertionSigner},
        x509::X509CredentialHolder,
    },
    settings::Settings,
    Builder, BuilderIntent, Context, SigningAlg,
};
use cawg_consent_test::{
    contract::{manifest_definition, Consent, Contract, Party},
    identity::{card_identity, x509_identity, CardIssuer},
    verify::{verify_asset, CredentialReport, Inputs, Report},
    *,
};
use ed25519_dalek::{pkcs8::EncodePrivateKey, SigningKey};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use serde_json::{json, Value};

const PHOTO: &[u8] = include_bytes!("../fixtures/sample.jpg");
const RECORD: &str = "https://registry.example/m/8Qw3";
const SENT: &str = "2026-12-01T10:00:00Z";
const SIGNED: &str = "2026-12-02T09:30:00Z";

struct Person {
    key: SigningKey,
    chain_pem: String,
}

struct World {
    root: tempfile::TempDir,
    sender: Person,
    /// A receiver with a CAWG certificate.
    dana: Person,
    cards: Value,
}

type Ca = CertifiedIssuer<'static, KeyPair>;

fn ca(name: &str) -> Ca {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.distinguished_name.push(DnType::OrganizationName, "Consent Test");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(p, KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()).unwrap()
}

fn leaf_params(name: &str, email: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.distinguished_name.push(DnType::OrganizationName, "Consent Test");
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection, ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 5, 5, 7, 3, 36])];
    p.subject_alt_names = vec![SanType::Rfc822Name(email.try_into().unwrap())];
    p.use_authority_key_identifier_extension = true;
    p.not_before = rcgen::date_time_ymd(2026, 1, 1);
    p.not_after = rcgen::date_time_ymd(2036, 1, 1);
    p
}

fn person(seed: u8, params: CertificateParams, ca: &Ca) -> Person {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let pair = KeyPair::try_from(key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    let cert = params.signed_by(&pair, ca).unwrap();
    Person { key, chain_pem: cert.pem() + &ca.pem() }
}

/// The CA is returned too, to make bad certificates with.
fn world() -> (World, Ca) {
    let root = tempfile::tempdir().unwrap();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    for dir in ["pki", "schemas"] {
        std::fs::create_dir(root.path().join(dir)).unwrap();
    }
    for schema in std::fs::read_dir(repo.join("schemas")).unwrap().flatten() {
        std::fs::copy(schema.path(), root.path().join("schemas").join(schema.file_name())).unwrap();
    }
    let (c2pa_ca, cawg_ca) = (ca("Test C2PA Root"), ca("Test CAWG Root"));
    let claim_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut claim = leaf_params("Test Claim Signer", "claims@example.com");
    claim.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 5, 5, 7, 3, 36])];
    let claim = claim.signed_by(&claim_key, &c2pa_ca).unwrap();
    let write = |name: &str, text: String| std::fs::write(root.path().join("pki").join(name), text).unwrap();
    write("c2pa-root.pem", c2pa_ca.pem());
    write("cawg-root.pem", cawg_ca.pem());
    write("claim-signer.key", claim_key.serialize_pem());
    write("claim-signer.chain.pem", claim.pem() + &c2pa_ca.pem());
    let cards = serde_json::from_str(include_str!("vectors/citizen-cards.json")).unwrap();
    let sender = person(1, leaf_params("Sam Sender", "sam@example.com"), &cawg_ca);
    let dana = person(2, leaf_params("Dana Receiver", "dana@example.com"), &cawg_ca);
    (World { root, sender, dana, cards }, cawg_ca)
}

impl World {
    /// An unsigned consent under `contract`, with the sender's proof.
    fn asked(&self, contract: &str, party: Party, terms: Value) -> Value {
        let mut credential = self.unsigned(contract, party, terms, PHOTO);
        add_proof(&mut credential, &self.sender.key, SENT).unwrap();
        credential
    }

    fn unsigned(&self, contract: &str, party: Party, terms: Value, photo: &[u8]) -> Value {
        Contract::load(Path::new(env!("CARGO_MANIFEST_DIR")), contract)
            .unwrap()
            .credential(&Consent {
                sender_did: &did_key(&self.sender.key.verifying_key()),
                party,
                terms: terms.as_object().unwrap(),
                asset_hash_b64: &hard_binding_sha256(photo, "jpg").unwrap(),
                record_url: RECORD,
                valid_from: SENT,
            })
            .unwrap()
    }

    /// Dana's consent, signed with a CAWG certificate.
    fn dana_consents(&self) -> Value {
        let mut c = self.asked("be-in-media", Party::Receiver("https://registry.example/p/dana1"), json!({}));
        add_proof_as(&mut c, &self.dana.key, SIGNED, Some(x509_identity(&self.dana.chain_pem).unwrap())).unwrap();
        c
    }

    fn card(&self, name: &str) -> (SigningKey, Value) {
        let card = &self.cards["cards"][name];
        (SigningKey::from_bytes(&[card["holderSeed"].as_u64().unwrap() as u8; 32]), card["credential"].clone())
    }

    /// Robin's consent, signed with an identity card's key.
    fn robin_consents(&self) -> Value {
        let (key, card) = self.card("robin");
        self.card_consent(&key, card_identity(&card).unwrap(), SIGNED)
    }

    fn card_consent(&self, key: &SigningKey, identity: Value, created: &str) -> Value {
        let mut c = self.asked("be-in-media", Party::Receiver("https://registry.example/p/robin1"), json!({}));
        add_proof_as(&mut c, key, created, Some(identity)).unwrap();
        c
    }

    /// The finished file; `by` signs the CAWG identity assertion.
    fn sign_as(&self, by: &Person, photo: &[u8], consents: &[Value]) -> Vec<u8> {
        let settings = Settings::new().with_toml(&c2pa_settings_toml(self.root.path(), false).unwrap()).unwrap();
        let context = Context::new().with_settings(settings).unwrap().into_shared();
        let definition = manifest_definition(consents, "multi-party-test").to_string();
        let mut builder = Builder::from_shared_context(&context).with_definition(definition.as_str()).unwrap();
        builder.set_intent(BuilderIntent::Edit);
        let claim_key = pki(self.root.path(), "claim-signer.key").unwrap();
        let claim_chain = pem_chain_to_der(&pki(self.root.path(), "claim-signer.chain.pem").unwrap()).unwrap();
        let claim = c2pa_raw_crypto::signer_from_private_key(claim_key.as_bytes(), SigningAlg::Es256).unwrap();
        let mut signer = IdentityAssertionSigner::new(claim, claim_chain);
        let key = by.key.to_pkcs8_pem(Default::default()).unwrap();
        let raw = c2pa_raw_crypto::signer_from_private_key(key.as_bytes(), SigningAlg::Ed25519).unwrap();
        let mut identity = IdentityAssertionBuilder::for_credential_holder(X509CredentialHolder::from_raw_signer(raw, pem_chain_to_der(&by.chain_pem).unwrap()));
        identity.add_referenced_assertions(&[CONSENT_LABEL]);
        signer.add_identity_assertion(identity);
        let mut out = Cursor::new(Vec::new());
        builder.sign(&signer, "image/jpeg", &mut Cursor::new(photo), &mut out).unwrap();
        out.into_inner()
    }

    fn verify(&self, file: &[u8]) -> Report {
        let context: Value = serde_json::from_str(include_str!("../contexts/CitizenCard-v1.jsonld")).unwrap();
        let contexts = HashMap::from([("https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld".to_string(), context)]);
        let card_issuers =
            self.cards["issuers"].as_array().unwrap().iter().map(|d| CardIssuer { did_document: d.clone(), contexts: contexts.clone() }).collect();
        verify_asset(self.root.path(), "image/jpeg", file, &Inputs { card_issuers, ..Default::default() }).unwrap()
    }

    fn check(&self, consents: &[Value]) -> Report {
        self.verify(&self.sign_as(&self.sender, PHOTO, consents))
    }

    /// Signs `consent` into a file and requires it to fail with `code` and
    /// nothing else, for a reason that says `why`.
    fn refuse(&self, consent: Value, code: &str, why: &str) {
        let report = self.check(&[consent]);
        assert!(!report.valid);
        let failed = failures(&report.credentials[0]);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(failed[0].0.ends_with(code) && failed[0].1.contains(why), "wanted {code} ({why}), got {failed:?}");
    }
}

fn failures(c: &CredentialReport) -> Vec<(String, String)> {
    c.outcomes.iter().filter(|o| !o.pass).map(|o| (o.code.clone(), o.explanation.clone())).collect()
}

fn signer(c: &CredentialReport) -> (&str, &str) {
    let s = c.signer.as_ref().expect("a signer");
    (&s.name, &s.vouched_by)
}

#[test]
fn a_certificate_and_an_identity_card_in_one_photo() {
    let (w, _) = world();
    let file = w.sign_as(&w.sender, PHOTO, &[w.dana_consents(), w.robin_consents()]);
    let report = w.verify(&file);
    for c in &report.credentials {
        assert!(c.valid, "{:?}", failures(c));
    }
    assert!(report.valid, "{} {:?}", report.c2pa_state, report.c2pa_failures.iter().map(|f| &f.code).collect::<Vec<_>>());
    assert_eq!(report.c2pa_state, "Trusted");
    assert_eq!(signer(&report.credentials[0]), ("Dana Receiver", "Test CAWG Root"));
    assert_eq!(signer(&report.credentials[1]), ("Robin Receiver", "did:web:citizens.utopia-world.dev"));

    // Robin's birth date and citizen number stay out of the file.
    let text = String::from_utf8_lossy(&file);
    assert!(text.contains("Robin") && !text.contains("1990-05-17") && !text.contains("UT-TEST"));

    if let Some(dir) = std::env::var_os("MULTI_PARTY_OUT") {
        std::fs::write(Path::new(&dir).join("multi-party.jpg"), &file).unwrap();
    }
}

#[test]
fn a_license_needs_only_the_sender() {
    let (w, _) = world();
    let terms = json!({ "license": "CC-BY-4.0", "rightsHolders": "sole" });
    let report = w.check(&[w.asked("creative-commons", Party::Sender, terms)]);
    assert!(report.valid, "{:?}", failures(&report.credentials[0]));
}

#[test]
fn the_owner_and_a_person_in_it_agree_to_a_website() {
    let (w, _) = world();
    let terms = json!({ "website": "https://example.com" });
    let owner = w.asked("on-website", Party::Sender, terms.clone());
    let mut person = w.asked("on-website", Party::Receiver("https://registry.example/p/dana2"), terms);
    add_proof_as(&mut person, &w.dana.key, SIGNED, Some(x509_identity(&w.dana.chain_pem).unwrap())).unwrap();
    let report = w.check(&[owner, person]);
    assert!(report.valid, "{:?}", report.credentials.iter().map(failures).collect::<Vec<_>>());
    assert_eq!((report.credentials[0].consent_domain.as_str(), report.credentials[1].consent_domain.as_str()), ("asset", "identity"));
}

#[test]
fn a_receiver_who_has_not_signed() {
    let (w, _) = world();
    let report = w.check(&[w.dana_consents(), w.asked("be-in-media", Party::Receiver("https://registry.example/p/x"), json!({}))]);
    assert!(!report.valid);
    assert!(report.credentials[0].valid, "the others' consent still stands");
    assert!(failures(&report.credentials[1]).iter().any(|f| f.0.ends_with("participant_proof_missing")));
}

#[test]
fn a_changed_contract() {
    let (w, _) = world();
    let mut c = w.dana_consents();
    c["credentialSubject"]["consent"]["statement"] = json!("I consent to anything.");
    let failed = failures(&w.check(&[c]).credentials[0]);
    assert!(failed.iter().any(|f| f.0.ends_with("signature_invalid")), "{failed:?}");
}

#[test]
fn another_photo() {
    let (w, _) = world();
    let other = [PHOTO, b"trailing bytes after the image"].concat();
    let report = w.verify(&w.sign_as(&w.sender, &other, &[w.dana_consents()]));
    let failed = failures(&report.credentials[0]);
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert!(failed[0].0.ends_with("binding_mismatch"));
}

#[test]
fn a_swapped_card() {
    let (w, _) = world();
    // Put in place after signing: the proof covers the card.
    let mut c = w.robin_consents();
    let casey = card_identity(&w.card("casey").1).unwrap();
    c["proof"][1]["signerIdentity"] = casey.clone();
    let failed = failures(&w.check(&[c]).credentials[0]);
    assert!(failed.iter().any(|f| f.0.ends_with("signature_invalid")), "{failed:?}");
    // Signed for by Robin's key, but it is Casey's card.
    w.refuse(w.card_consent(&w.card("robin").0, casey, SIGNED), "participant_untrusted", "belongs to another key");
}

#[test]
fn a_card_that_does_not_hold() {
    let (w, _) = world();
    let (key, card) = w.card("robin");
    let mut renamed = card.clone();
    renamed["credentialSubject"]["given_name"] = json!("Famous");
    w.refuse(w.card_consent(&key, card_identity(&renamed).unwrap(), SIGNED), "participant_untrusted", "does not verify");

    let mut context = card.clone();
    context["@context"][1] = json!("https://attacker.example/context");
    w.refuse(w.card_consent(&key, card_identity(&context).unwrap(), SIGNED), "participant_untrusted", "unknown context");

    let expired = card_identity(&w.card("expired").1).unwrap();
    w.refuse(w.card_consent(&key, expired, SIGNED), "participant_untrusted", "was not valid when");

    let stranger = card_identity(&w.card("untrustedIssuer").1).unwrap();
    w.refuse(w.card_consent(&key, stranger, SIGNED), "participant_untrusted", "not trusted to issue");

    let nameless = json!({ "type": "credential", "credential": w.card("nameless").1 });
    w.refuse(w.card_consent(&key, nameless, SIGNED), "participant_untrusted", "holder's name");
}

#[test]
fn a_card_that_shows_too_much_is_not_put_in_a_file() {
    let (w, _) = world();
    let error = card_identity(&w.card("birthDate").1).unwrap_err().to_string();
    assert!(error.contains("birth_date"), "{error}");
    assert!(card_identity(&w.card("nameless").1).is_err());
}

#[test]
fn a_certificate_that_does_not_hold() {
    let (w, cawg_ca) = world();
    let consent = |key: &SigningKey, chain_pem: &str| {
        let mut c = w.asked("be-in-media", Party::Receiver("https://registry.example/p/dana1"), json!({}));
        add_proof_as(&mut c, key, SIGNED, Some(x509_identity(chain_pem).unwrap())).unwrap();
        c
    };
    let dana = || leaf_params("Dana Receiver", "dana@example.com");
    let refuse = |p: &Person, why: &str| w.refuse(consent(&p.key, &p.chain_pem), "participant_untrusted", why);

    w.refuse(consent(&w.dana.key, &w.sender.chain_pem), "participant_untrusted", "for another key");
    refuse(&person(2, dana(), &ca("Test CAWG Root")), "does not lead to the trusted CAWG root");

    let mut p = dana();
    p.not_after = rcgen::date_time_ymd(2026, 6, 1);
    refuse(&person(2, p, &cawg_ca), "was not valid when");

    let mut p = dana();
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    refuse(&person(2, p, &cawg_ca), "is for neither");

    // A person's certificate can't be used to certify somebody else.
    let mallory = person(3, leaf_params("Mallory", "mallory@example.com"), &cawg_ca);
    let pair = KeyPair::try_from(mallory.key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    let as_ca = rcgen::Issuer::new(leaf_params("Mallory", "mallory@example.com"), pair);
    let key = SigningKey::from_bytes(&[2; 32]);
    let forged = dana().signed_by(&KeyPair::try_from(key.to_pkcs8_der().unwrap().as_bytes()).unwrap(), &as_ca).unwrap();
    refuse(&Person { key, chain_pem: forged.pem() + &mallory.chain_pem }, "may not issue");
}

#[test]
fn a_proof_that_does_not_say_who_or_when() {
    let (w, _) = world();
    let ask = || w.asked("be-in-media", Party::Receiver("https://registry.example/p/dana1"), json!({}));
    let dana = || Some(x509_identity(&w.dana.chain_pem).unwrap());

    let mut c = ask();
    add_proof(&mut c, &w.dana.key, SIGNED).unwrap();
    w.refuse(c, "participant_unidentified", "does not say who");

    for created in ["2026-11-01T00:00:00Z", "2099-01-01T00:00:00Z"] {
        let mut c = ask();
        add_proof_as(&mut c, &w.dana.key, created, dana()).unwrap();
        w.refuse(c, "participant_untrusted", "can't be right");
    }

    // Two people on one person's consent.
    let mut c = w.dana_consents();
    let (key, card) = w.card("robin");
    add_proof_as(&mut c, &key, SIGNED, Some(card_identity(&card).unwrap())).unwrap();
    w.refuse(c, "participant_ambiguous", "2 proofs");
}

#[test]
fn a_file_the_sender_did_not_sign() {
    let (w, cawg_ca) = world();
    let mallory = person(3, leaf_params("Mallory", "mallory@example.com"), &cawg_ca);
    let report = w.verify(&w.sign_as(&mallory, PHOTO, &[w.dana_consents()]));
    let failed = failures(&report.credentials[0]);
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert!(failed[0].0.ends_with("sender_mismatch"));
}

#[test]
fn a_named_participant_must_be_the_signer() {
    let (w, _) = world();
    for (id, fits) in [("mailto:dana@example.com", true), ("mailto:someone@example.com", false)] {
        let mut c = w.unsigned("be-in-media", Party::Receiver("https://registry.example/p/x"), json!({}), PHOTO);
        c["credentialSubject"]["id"] = json!(id);
        add_proof(&mut c, &w.sender.key, SENT).unwrap();
        add_proof_as(&mut c, &w.dana.key, SIGNED, Some(x509_identity(&w.dana.chain_pem).unwrap())).unwrap();
        if fits {
            let report = w.check(&[c]);
            assert!(report.valid, "{:?}", failures(&report.credentials[0]));
        } else {
            w.refuse(c, "participant_mismatch", "who is not");
        }
    }
}

#[test]
fn certificates_need_no_email() {
    let (mut w, cawg_ca) = world();
    let without_email = |name: &str| {
        let mut p = leaf_params(name, "unused@example.com");
        p.subject_alt_names = vec![];
        p
    };
    w.sender = person(1, without_email("Sam Sender"), &cawg_ca);
    w.dana = person(2, without_email("Dana Receiver"), &cawg_ca);
    let report = w.check(&[w.dana_consents()]);
    assert!(report.valid, "{} {:?}", report.c2pa_state, failures(&report.credentials[0]));
    assert_eq!(report.c2pa_state, "Trusted");
    assert_eq!(signer(&report.credentials[0]).0, "Dana Receiver");
    assert!(report.credentials[0].signer.as_ref().unwrap().emails.is_empty());
}
