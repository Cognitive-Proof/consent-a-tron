//! What people do here with their wallets: sign in, sign and send, consent, finish the file, withdraw.

use std::sync::Arc;

use anyhow::{anyhow, bail, Result};
use cawg_consent_test::{
    add_proof_as,
    identity::{check_signer, x509_identity},
    now, pki, validate_schema,
    verify::{verify_asset, Inputs},
};
use serde_json::{json, Value};

use crate::{
    exchange::{with_link, with_wallet, Done},
    mdoc,
    model::{hash, random_id, Given, Media, Sender, Signed, State, With},
    signing::{self, registry_assertion, REGISTRY_LABEL},
    signoff::{Answer, Ask, Asset, Conversation},
    Shared,
};

pub fn original(id: &str) -> String {
    format!("consent-registry/{id}/original.jpg")
}

/// The file as a wallet shows it.
async fn asset(app: &Shared, media: &Media) -> Result<Asset> {
    let bytes = app.blobs.get(&original(&media.id)).await?;
    let thumbnail = tokio::task::spawn_blocking(move || thumbnail(&bytes)).await?;
    Ok(Asset { title: media.file_name.clone(), sha256: media.asset_hash.clone(), thumbnail })
}

/// A JPEG of at most 320 pixels and 256 KB.
fn thumbnail(file: &[u8]) -> Option<Vec<u8>> {
    let small = image::load_from_memory_with_format(file, image::ImageFormat::Jpeg).ok()?.thumbnail(320, 320).to_rgb8();
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 80).encode_image(&small).ok()?;
    (out.len() <= 256 * 1024).then_some(out)
}

pub async fn sign_in(app: &Shared) -> Result<Value> {
    let shared = app.clone();
    with_wallet(app, "Sign in to the Consent Registry", |mut wallet, _| async move {
        let ask = Ask { mode: "identify", purpose: "Sign in to the Consent Registry, to ask people for their consent".into(), ..Default::default() };
        let result = async {
            let Answer { did, signer, .. } = wallet.ask(&ask).await?;
            wallet.ack(None).await?;
            let session = shared.sign_in(Sender { did, name: signer.name, vouched_by: signer.vouched_by });
            Ok(Done { next: Some("/".into()), session: Some(session) })
        }
        .await;
        (wallet, result)
    })
    .await
}

/// The sender signs every consent that nobody has seen, and those asked get their link.
pub async fn send(app: &Shared, media: &Media) -> Result<Value> {
    let drafts = media.drafts();
    if drafts.is_empty() {
        bail!("there is nothing left to sign");
    }
    let schemas = app.config.root.join("schemas");
    for draft in &drafts {
        let wrong = validate_schema(&schemas, draft)?;
        if !wrong.is_empty() {
            bail!("the consent is not as its schema says: {}", wrong.join("; "));
        }
    }
    let ask = Ask {
        mode: "cosign",
        purpose: format!("Ask for consent: “{}”", media.contract.statement),
        signer_key: Some(media.sender.did.clone()),
        asset: Some(asset(app, media).await?),
        credentials: drafts,
        ..Default::default()
    };
    let (shared, id) = (app.clone(), media.id.clone());
    with_wallet(app, "Sign your request for consent", |mut wallet, going| async move {
        let result = async {
            let answer = wallet.ask(&ask).await?;
            going.now("Signed. Sending the emails.");
            let links: Vec<(String, String)> = answer.credentials.iter().map(|c| (c["id"].as_str().unwrap_or_default().to_string(), random_id())).collect();
            let at = now();
            let (media, sent) = shared
                .store
                .update(&id, &at, |media| {
                    if media.finished_at.is_some() {
                        bail!("the file is finished");
                    }
                    let mut sent = Vec::new();
                    for (signed, (id, token)) in answer.credentials.iter().zip(&links) {
                        if let Some(own) = media.own.as_mut().filter(|o| o.id() == id && o.state == State::Draft) {
                            own.credential = signed.clone();
                            own.turn(State::Confirmed, &at);
                        }
                        if let Some(r) = media.receivers.iter_mut().find(|r| r.consent.id() == id && r.consent.state == State::Draft) {
                            r.consent.credential = signed.clone();
                            r.consent.turn(State::Asked, &at);
                            r.token_hash = hash(token);
                            sent.push((r.email.clone(), token.clone()));
                        }
                    }
                    Ok(sent)
                })
                .await?;
            wallet.ack(None).await?;
            for (email, token) in sent {
                invite(&shared, &media, &email, &token).await?;
            }
            Ok(Done { next: Some(format!("/requests/{id}")), session: None })
        }
        .await;
        (wallet, result)
    })
    .await
}

pub async fn invite(app: &Shared, media: &Media, email: &str, token: &str) -> Result<()> {
    let body = format!(
        "Someone who calls themselves {} asks for your consent about the file {}: “{}” See the file and decide at the link below. It is only for you.",
        media.sender.name, media.file_name, media.contract.statement
    );
    app.mailer.send(email, "You are asked for your consent", &body, &format!("{}/c/{token}", app.config.url)).await
}

async fn tell_sender(app: &Shared, media: &Media, subject: &str, body: &str) {
    let Some(email) = &media.sender_email else { return };
    if let Err(error) = app.mailer.send(email, subject, body, &format!("{}/requests/{}", app.config.url, media.id)).await {
        tracing::warn!("could not email a sender: {error:#}");
    }
}

/// Keeps a receiver's signature, if they are still asked.
async fn keep(app: &Shared, media_id: &str, receiver: &str, asked: &Value, credential: Value, signed: Signed) -> Result<()> {
    let wrong = validate_schema(&app.config.root.join("schemas"), &credential)?;
    if !wrong.is_empty() {
        bail!("the signed consent is not as its schema says: {}", wrong.join("; "));
    }
    let at = signed.at.clone();
    let (media, ()) = app
        .store
        .update(media_id, &at, |media| {
            if media.finished_at.is_some() {
                bail!("the file was finished without this consent");
            }
            if media.receivers.iter().any(|r| r.id != receiver && r.signer.as_ref().is_some_and(|s| s.key == signed.key)) {
                bail!("this certificate or card already signed for someone else who was asked");
            }
            let r = media.receiver_mut(receiver)?;
            if r.consent.state != State::Asked || r.consent.credential != *asked {
                bail!("this consent was already answered");
            }
            r.consent.credential = credential.clone();
            r.consent.turn(State::Signed, &at);
            r.signer = Some(signed.clone());
            Ok(())
        })
        .await?;
    let email = &media.receiver(receiver)?.email;
    tell_sender(app, &media, "A consent was signed", &format!("The person you asked at {email} signed, as {}. Confirm that this is who you meant.", signed.name)).await;
    Ok(())
}

/// A receiver signs with their certificate or identity card.
pub async fn consent(app: &Shared, media: &Media, receiver: &str, next: String) -> Result<Value> {
    let asked = open(media, receiver)?.clone();
    let ask = Ask {
        mode: "cosign",
        purpose: format!("{} asks: “{}”", media.sender.name, media.contract.statement),
        cards: app.card_issuers().await,
        card_type: app.config.card_type.clone(),
        asset: Some(asset(app, media).await?),
        credentials: vec![asked.clone()],
        ..Default::default()
    };
    let (shared, id, receiver, sender) = (app.clone(), media.id.clone(), receiver.to_string(), media.sender.did.clone());
    with_wallet(app, "Give your consent", |mut wallet, _| async move {
        let result = async {
            let mut answer = wallet.ask(&ask).await?;
            if answer.did == sender {
                bail!("the sender can't sign for the person they asked");
            }
            let credential = answer.credentials.remove(0);
            keep(&shared, &id, &receiver, &asked, credential, Signed::by(answer.signer, answer.did, now())).await?;
            wallet.ack(None).await?;
            Ok(Done { next: Some(next), session: None })
        }
        .await;
        (wallet, result)
    })
    .await
}

/// The credential a receiver is asked to sign.
fn open<'a>(media: &'a Media, receiver: &str) -> Result<&'a Value> {
    let consent = &media.receiver(receiver)?.consent;
    if media.finished_at.is_some() {
        bail!("the file was finished without this consent");
    }
    if consent.state != State::Asked {
        bail!("this consent was already answered");
    }
    Ok(&consent.credential)
}

/// A receiver agrees with a mobile document, and the registry signs for them.
pub async fn consent_with_mdoc(app: &Shared, media: &Media, receiver: &str, next: String) -> Result<Value> {
    let asked = open(media, receiver)?.clone();
    let mdocs = app.mdoc.as_ref().ok_or_else(|| anyhow!("this registry takes no mobile documents"))?;
    let transaction = mdoc::consent(media, &asked)?;
    let (link, session) = mdocs.ask(transaction.clone()).await?;
    let (shared, id, receiver) = (app.clone(), media.id.clone(), receiver.to_string());
    with_link(app, &link, async move {
        let (Some(mdocs), Some(own)) = (&shared.mdoc, &shared.own) else { bail!("this registry takes no mobile documents") };
        let agreed = mdocs.agreed(&session, &transaction).await?;
        let at = now();
        let mut credential = asked.clone();
        let identity = x509_identity(&own.chain_pem)?;
        // Our certificate may have expired
        check_signer(&identity, &cawg_consent_test::did_key_vm(&own.key.verifying_key()), &at, &pki(&shared.config.root, "cawg-root.pem")?, &[])?;
        add_proof_as(&mut credential, &own.key, &at, Some(identity))?;
        let signed = Signed { with: With::Mdoc, name: agreed.name, vouched_by: agreed.vouched_by, emails: vec![], key: agreed.key, at, evidence: Some(agreed.evidence) };
        keep(&shared, &id, &receiver, &asked, credential, signed).await?;
        Ok(Done { next: Some(next), session: None })
    })
}

/// The sender's wallet signs the file with all consents that they confirmed.
pub async fn finish(app: &Shared, media: &Media) -> Result<Value> {
    if media.finished_at.is_some() {
        bail!("the file is finished");
    }
    if let Some(missing) = media.missing() {
        bail!("{missing}");
    }
    let consents = media.standing();
    let record_url = app.record_url(&media.id);
    let count = consents.len();
    let ask = Ask {
        mode: "direct",
        purpose: format!("Sign the file with {count} consent{} in it, and a link to their record", if count == 1 { "" } else { "s" }),
        signer_key: Some(media.sender.did.clone()),
        asset: Some(asset(app, media).await?),
        assertions: vec![
            json!({ "label": cawg_consent_test::CONSENT_LABEL, "summary": format!("{count} × “{}”", media.contract.statement) }),
            json!({ "label": REGISTRY_LABEL, "summary": "Where to see which consents still stand", "content": registry_assertion(&record_url) }),
        ],
        ..Default::default()
    };
    let (shared, id) = (app.clone(), media.id.clone());
    with_wallet(app, "Sign the finished file", |mut wallet, going| async move {
        let answer = match wallet.ask(&ask).await {
            Ok(answer) => answer,
            Err(error) => return (wallet, Err(error)),
        };
        going.now("Making the file. Your wallet signs it.");
        let wallet = Arc::new(tokio::sync::Mutex::new(wallet));
        let result = make(&shared, &id, consents, record_url, answer, wallet.clone()).await;
        // Nobody else has it any more: the closure that signed is gone with its thread
        let wallet = Arc::try_unwrap(wallet).ok().expect("one owner").into_inner();
        if let Ok(identity) = &result {
            if let Err(error) = wallet.ack(Some(identity)).await {
                tracing::info!("the wallet didn't hear that the file is finished: {error:#}");
            }
        }
        (wallet, result.map(|_| Done { next: Some(format!("/requests/{id}")), session: None }))
    })
    .await
}

/// Returns the file's identity assertion.
async fn make(app: &Shared, id: &str, consents: Vec<Value>, record_url: String, answer: Answer, wallet: Arc<tokio::sync::Mutex<Conversation>>) -> Result<Vec<u8>> {
    let upload = app.blobs.get(&original(id)).await?;
    let inputs = Inputs { card_issuers: app.card_issuers().await, ..Default::default() };
    let (root, handle, in_file) = (app.config.root.clone(), tokio::runtime::Handle::current(), consents.clone());
    let (file, identity) = tokio::task::spawn_blocking(move || {
        let Answer { did, chain, .. } = answer;
        let sign = Box::new(move |bytes: &[u8], checked: &[(String, Vec<u8>)]| handle.block_on(async { wallet.lock().await.sign(bytes, checked, &did).await }));
        let file = signing::finish(&root, &upload, &consents, &record_url, chain, sign)?;
        // As anyone who gets the file will
        let report = verify_asset(&root, "image/jpeg", &file, &inputs)?;
        if !report.valid {
            let failed = report.credentials.iter().flat_map(|c| &c.outcomes).filter(|o| !o.pass).map(|o| format!("{}: {}", o.code, o.explanation));
            let failed: Vec<String> = report.c2pa_failures.iter().map(|f| f.code.clone()).chain(failed).collect();
            bail!("the finished file does not verify: {}", failed.join("; "));
        }
        let identity = signing::identity_assertion(&root, &file)?;
        anyhow::Ok((file, identity))
    })
    .await??;
    // Named anew each time: another try must not replace a file that is finished
    let kept = format!("consent-registry/{id}/signed-{}.jpg", random_id());
    app.blobs.put(&kept, file).await?;
    let at = now();
    let (media, ()) = app
        .store
        .update(id, &at, |media| {
            // Someone may have withdrawn, or another been confirmed, while the wallet signed
            if media.finished_at.is_some() || media.standing() != in_file {
                bail!("the consents changed while the file was being signed; sign it again");
            }
            media.finished_at = Some(at.clone());
            media.signed_file = Some(kept.clone());
            for c in media.consents_mut().filter(|c| c.state == State::Confirmed) {
                c.in_file = true;
            }
            Ok(())
        })
        .await?;
    tell_sender(app, &media, "Your file is finished", "All consents you confirmed are in it. Download it at the link below.").await;
    Ok(identity)
}

/// Whose consent to withdraw.
#[derive(Clone)]
pub enum Whose {
    Sender,
    Receiver(String),
}

fn given<'a>(media: &'a Media, whose: &Whose) -> Result<&'a Given> {
    match whose {
        Whose::Sender => media.own.as_ref().ok_or_else(|| anyhow!("you gave no consent of your own")),
        Whose::Receiver(id) => Ok(&media.receiver(id)?.consent),
    }
}

/// Why this consent can't be withdrawn, if it can't.
pub fn withdrawable(media: &Media, given: &Given) -> Result<()> {
    if !media.contract.withdrawable {
        bail!("this consent can't be withdrawn: a license, once given, stays");
    }
    if !matches!(given.state, State::Signed | State::Confirmed) {
        bail!("there is no consent to withdraw");
    }
    Ok(())
}

async fn withdrawn(app: &Shared, id: &str, whose: &Whose) -> Result<()> {
    let at = now();
    let (media, ()) = app
        .store
        .update(id, &at, |media| {
            withdrawable(media, given(media, whose)?)?;
            let consent = match whose {
                Whose::Sender => media.own.as_mut().expect("checked above"),
                Whose::Receiver(id) => &mut media.receiver_mut(id)?.consent,
            };
            consent.turn(State::Withdrawn, &at);
            Ok(())
        })
        .await?;
    if let Whose::Receiver(id) = whose {
        let email = &media.receiver(id)?.email;
        tell_sender(app, &media, "A consent was withdrawn", &format!("The person you asked at {email} withdrew their consent. The registry's public record says so now.")).await;
    }
    Ok(())
}

/// Withdraws a consent: the key that gave it has to answer again.
pub async fn withdraw(app: &Shared, media: &Media, whose: Whose, next: String) -> Result<Value> {
    withdrawable(media, given(media, &whose)?)?;
    let signed = match &whose {
        Whose::Sender => None,
        Whose::Receiver(id) => media.receiver(id)?.signer.clone(),
    };
    let (shared, id) = (app.clone(), media.id.clone());
    if let Some(signed) = signed.as_ref().filter(|s| s.with == With::Mdoc) {
        let mdocs = app.mdoc.as_ref().ok_or_else(|| anyhow!("this registry takes no mobile documents"))?;
        let transaction = mdoc::withdrawal(media, &given(media, &whose)?.credential);
        let (link, session) = mdocs.ask(transaction.clone()).await?;
        let key = signed.key.clone();
        return with_link(app, &link, async move {
            let mdocs = shared.mdoc.as_ref().ok_or_else(|| anyhow!("this registry takes no mobile documents"))?;
            if mdocs.agreed(&session, &transaction).await?.key != key {
                bail!("this must be done with the same document that gave the consent");
            }
            withdrawn(&shared, &id, &whose).await?;
            Ok(Done { next: Some(next), session: None })
        });
    }
    let with_card = signed.as_ref().is_some_and(|s| s.with == With::IdentityCard);
    let ask = Ask {
        mode: "identify",
        purpose: format!("Withdraw your consent for {}: “{}”", media.file_name, media.contract.statement),
        signer_key: Some(signed.map_or_else(|| media.sender.did.clone(), |s| s.key)),
        cards: if with_card { app.card_issuers().await } else { vec![] },
        card_type: app.config.card_type.clone(),
        ..Default::default()
    };
    with_wallet(app, "Withdraw your consent", |mut wallet, _| async move {
        let result = async {
            wallet.ask(&ask).await?;
            withdrawn(&shared, &id, &whose).await?;
            wallet.ack(None).await?;
            Ok(Done { next: Some(next), session: None })
        }
        .await;
        (wallet, result)
    })
    .await
}

/// The registry's statement of which consents in the file still stand. Signed by the registry, if it has a key.
pub fn record(app: &Shared, media: &Media) -> Result<Value> {
    let state = |c: &Given| if c.state == State::Withdrawn { "withdrawn" } else { "active" };
    let consents: Vec<Value> = media.consents().filter(|c| c.in_file).map(|c| json!({ "credential": c.id(), "status": state(c), "since": c.since })).collect();
    let mut record = json!({
        "id": app.record_url(&media.id),
        "type": "ConsentRecord",
        "statement": media.contract.statement,
        "contract": format!("urn:consent-o-tron:contract:{}:{}", media.contract.id, media.contract.version),
        "assetBinding": { "bindingType": "c2pa.hash.data", "alg": "sha256", "hash": media.asset_hash },
        "finishedAt": media.finished_at,
        "consents": consents,
        "asOf": now(),
    });
    if let Some(own) = &app.own {
        add_proof_as(&mut record, &own.key, &now(), Some(x509_identity(&own.chain_pem)?))?;
    }
    Ok(record)
}

/// Whose word a name is, and what it is worth.
pub fn vouched(signer: &Signed) -> String {
    match signer.with {
        With::Certificate => format!("a name on a certificate from {}", signer.vouched_by),
        With::IdentityCard => format!("checked by {}", signer.vouched_by),
        With::Mdoc => format!("on a document from {}", signer.vouched_by),
    }
}


pub async fn decline(app: &Shared, media_id: &str, receiver: &str) -> Result<()> {
    let at = now();
    let (media, ()) = app
        .store
        .update(media_id, &at, |media| {
            open(media, receiver)?;
            media.receiver_mut(receiver)?.consent.turn(State::Declined, &at);
            Ok(())
        })
        .await?;
    let email = &media.receiver(receiver)?.email;
    tell_sender(app, &media, "Someone declined", &format!("The person you asked at {email} does not consent.")).await;
    Ok(())
}
