//! The site: the sender's pages, the page behind a receiver's link, and the public record.

use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, Request, State as Shown},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use cawg_consent_test::{contract::{Contract, TermKind}, hard_binding_sha256, now};
use demo_common::esc;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::{
    exchange::Progress,
    flows::{self, Whose},
    model::{check_email, random_id, Given, Media, New, Receiver, Sender, State, With, MAX_RECEIVERS},
    Shared, NAME,
};

const CONTRACTS: [&str; 3] = ["be-in-media", "creative-commons", "on-website"];
const MAX_FILE: usize = 20 * 1024 * 1024;
const COOKIE: &str = "consent_registry";
const APP_JS: &str = include_str!("../static/app.js");

pub fn router(app: Shared) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/sign-in", post(sign_in))
        .route("/sign-out", post(sign_out))
        .route("/new", get(new_form).post(create).layer(DefaultBodyLimit::max(MAX_FILE + 64 * 1024)))
        .route("/requests/{id}", get(request))
        .route("/requests/{id}/media", get(request_media))
        .route("/requests/{id}/signed", get(signed_file))
        .route("/requests/{id}/send", post(send))
        .route("/requests/{id}/finish", post(finish))
        .route("/requests/{id}/withdraw", post(withdraw_own))
        .route("/requests/{id}/receivers", post(add_receiver))
        .route("/requests/{id}/receivers/{receiver}/confirm", post(confirm))
        .route("/requests/{id}/receivers/{receiver}/again", post(ask_again))
        .route("/c/{token}", get(consent_page))
        .route("/c/{token}/media", get(consent_media))
        .route("/c/{token}/sign", post(consent))
        .route("/c/{token}/document", post(consent_with_document))
        .route("/c/{token}/decline", post(decline))
        .route("/c/{token}/withdraw", post(withdraw))
        .route("/m/{id}", get(record))
        .route("/p/{id}", get(person))
        .route("/invitation", get(invitation))
        .route("/exchanges/{id}", get(exchange))
        .route("/outbox", get(outbox))
        .route("/static/style.css", get(demo_common::style_css))
        .route("/static/app.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript")], APP_JS) }))
        .fallback(|| async { Oops::missing() })
        .layer(middleware::from_fn(guard))
        .with_state(app)
}

/// Keeps other sites from posting for someone, and pages with secret links from leaking.
async fn guard(request: Request, next: Next) -> Response {
    let site = request.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok());
    if request.method() == Method::POST && !matches!(site, None | Some("same-origin" | "none")) {
        return Oops(StatusCode::FORBIDDEN, "this must be done on the registry's own page".into()).into_response();
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        ("content-security-policy", "default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("cache-control", "no-store"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

// ---------------------------------------------------------------- errors

struct Oops(StatusCode, String);

impl Oops {
    fn missing() -> Self {
        Self(StatusCode::NOT_FOUND, "There is nothing at this address. A link may have been replaced by a newer one.".into())
    }
}

/// What went wrong by what someone did is told to them. What is wrong here isn't: it goes to the log.
impl From<anyhow::Error> for Oops {
    fn from(e: anyhow::Error) -> Self {
        let ours = e.is::<demo_common::mongodb::error::Error>() || e.is::<std::io::Error>();
        if ours {
            tracing::error!("{e:#}");
            return Self(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong here. Try again in a while.".into());
        }
        Self(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

impl IntoResponse for Oops {
    fn into_response(self) -> Response {
        let body = format!(r#"<p class="notice">{}</p><p><a class="button secondary" href="/">To the start</a></p>"#, esc(&self.1));
        let mut response = page("That didn't work", None, &body).into_response();
        *response.status_mut() = self.0;
        // For the script, which shows it on the page
        if let Ok(text) = HeaderValue::from_str(&self.1.chars().map(|c| if c.is_ascii() && !c.is_control() { c } else { '?' }).collect::<String>()) {
            response.headers_mut().insert("x-problem", text);
        }
        response
    }
}

type Page = Result<Html<String>, Oops>;
type Offered = Result<Json<Value>, Oops>;

// ---------------------------------------------------------------- layout

fn page(title: &str, who: Option<&Sender>, body: &str) -> Html<String> {
    let who = who.map(|s| format!(r#"<form method="post" action="/sign-out" class="row"><span class="muted">{}</span><button class="link">Sign out</button></form>"#, esc(&s.name))).unwrap_or_default();
    Html(format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · {NAME}</title><link rel="stylesheet" href="/static/style.css"><script src="/static/app.js" defer></script></head>
<body class="registry"><main>
<header><div class="row"><div class="site"><a href="/" style="color:inherit;text-decoration:none">{NAME}</a></div>{who}</div><h1>{title}</h1></header>
{body}
<p class="muted" style="margin-top:48px;font-size:13px">Test environment</p>
</main></body></html>"#,
        title = esc(title),
    ))
}

/// A button that shows a QR code from `url` in place of itself.
fn code_button(url: &str, label: &str, class: &str) -> String {
    format!(r#"<button type="button" class="{class}" data-exchange="{}">{}</button>"#, esc(url), esc(label))
}

/// Where the code appears.
const CODE: &str = r#"<div class="card center" data-code hidden role="status" aria-live="polite">
<div data-qr style="max-width:360px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden"></div><p data-text></p>
<p data-link-row><button type="button" class="link" data-copy>Copy as a link, for a wallet on this device</button></p></div>"#;

fn badge(state: State, finished: bool, in_file: bool) -> String {
    let (class, text) = match state {
        State::Draft => ("", "not sent yet"),
        State::Asked if finished => ("", "not in the file"),
        State::Asked => ("", "waiting for an answer"),
        State::Signed if finished => ("", "not in the file"),
        State::Signed => ("", "signed: confirm the name"),
        State::Confirmed if in_file => ("ok", "in the file"),
        State::Confirmed => ("ok", "confirmed"),
        State::Declined => ("fail", "declined"),
        State::Withdrawn => ("fail", "withdrawn"),
    };
    format!(r#"<span class="badge {class}">{text}</span>"#)
}

fn terms(media: &Media) -> String {
    let rows: String = media.terms_shown().iter().map(|(l, v)| format!("<dt>{}</dt><dd>{}</dd>", esc(l), esc(v))).collect();
    if rows.is_empty() { rows } else { format!(r#"<dl class="terms">{rows}</dl>"#) }
}

// ---------------------------------------------------------------- the sender

fn token(headers: &HeaderMap) -> Option<&str> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

fn session(app: &Shared, headers: &HeaderMap) -> Option<Sender> {
    app.session(token(headers)?)
}

fn signed_in(app: &Shared, headers: &HeaderMap) -> Result<Sender, Oops> {
    session(app, headers).ok_or_else(|| Oops(StatusCode::UNAUTHORIZED, "Sign in first.".into()))
}

/// A request of whoever is signed in. Others' are as if they weren't there.
async fn own(app: &Shared, headers: &HeaderMap, id: &str) -> Result<Media, Oops> {
    let sender = signed_in(app, headers)?;
    app.store.get(id).await?.filter(|m| m.sender.did == sender.did).ok_or_else(Oops::missing)
}

async fn home(Shown(app): Shown<Shared>, headers: HeaderMap) -> Page {
    let Some(sender) = session(&app, &headers) else {
        let body = format!(
            r#"<p>Ask the people in a photo for their consent, or license your own work. Each person signs with their own wallet. The signed file carries every consent, and this registry keeps which of them still stand.</p>
<ol><li>Upload a photo and choose what to ask.</li><li>Sign with the CAWG certificate in your wallet. The people you name get an email.</li><li>Each of them signs, or declines.</li><li>You confirm who signed, and sign the finished file.</li></ol>
<p>{}</p>{CODE}"#,
            code_button("/sign-in", "Sign in with your wallet", "")
        );
        return Ok(page("Consent for photos", None, &body));
    };
    let list: String = app
        .store
        .of_sender(&sender.did)
        .await?
        .iter()
        .map(|m| {
            let answered = m.receivers.iter().filter(|r| !matches!(r.consent.state, State::Draft | State::Asked)).count();
            let progress = if m.finished_at.is_some() { "finished".into() } else if m.receivers.is_empty() { "to sign".into() } else { format!("{answered} of {} answered", m.receivers.len()) };
            format!(
                r#"<article class="card row"><div><a href="/requests/{}"><strong>{}</strong></a><div class="muted">“{}”</div></div><span class="badge">{progress}</span></article>"#,
                m.id,
                esc(&m.file_name),
                esc(&m.contract.statement)
            )
        })
        .collect();
    let list = if list.is_empty() { r#"<p class="muted">You have not asked for any consent yet.</p>"#.into() } else { list };
    Ok(page("Your requests", Some(&sender), &format!(r#"<p><a class="button" href="/new">New request</a></p>{list}"#)))
}

async fn sign_in(Shown(app): Shown<Shared>) -> Offered {
    Ok(Json(flows::sign_in(&app).await?))
}

async fn sign_out(Shown(app): Shown<Shared>, headers: HeaderMap) -> Response {
    if let Some(token) = token(&headers) {
        app.sign_out(token);
    }
    ([(header::SET_COOKIE, format!("{COOKIE}=; Path=/; Max-Age=0"))], Redirect::to("/")).into_response()
}

async fn new_form(Shown(app): Shown<Shared>, headers: HeaderMap) -> Page {
    let sender = signed_in(&app, &headers)?;
    let mut choices = String::new();
    for (n, id) in CONTRACTS.iter().enumerate() {
        let c = Contract::load(&app.config.root, id)?;
        let mut fields = String::new();
        for t in &c.terms {
            let name = format!("{id}.{}", t.name);
            let input = match t.kind {
                TermKind::Select => {
                    let options: String = t.options.iter().map(|o| format!(r#"<option value="{0}">{1}</option>"#, esc(o), esc(option_label(o)))).collect();
                    format!(r#"<select name="{name}">{options}</select>"#)
                }
                TermKind::Url => format!(r#"<input type="url" name="{name}" placeholder="https://" pattern="https://.*">"#),
                TermKind::Text => format!(r#"<input name="{name}" maxlength="300">"#),
            };
            fields += &format!("<label>{}{}{input}</label>", esc(&t.label), if t.required { "" } else { " (optional)" });
        }
        choices += &format!(
            r#"<label class="identity"><input type="radio" name="contract" value="{id}"{}><span>{}<span class="muted">{}</span></span></label><div data-terms="{id}">{fields}</div>"#,
            if n == 0 { " checked" } else { "" },
            esc(&c.statement),
            match *id {
                "be-in-media" => "For the people in the photo. At least one other person signs.",
                "creative-commons" => "For your own work. You sign, and so do any other rights holders. A license can't be withdrawn.",
                _ => "You sign, and so do the people you name, if any.",
            }
        );
    }
    let body = format!(
        r#"<form method="post" enctype="multipart/form-data">
<label>Photo (JPEG, up to 20 MB)<input type="file" name="file" accept="image/jpeg" required></label>
<fieldset class="identities"><legend>What to consent to</legend>{choices}</fieldset>
<label>Who to ask: one email address a line, at most {MAX_RECEIVERS}<textarea name="receivers" rows="4" spellcheck="false" autocapitalize="off"></textarea></label>
<p class="muted">Their addresses stay here. The file names them only as they sign.</p>
<label>Your email (optional), to hear of answers<input type="email" name="sender_email"></label>
<div class="row actions"><button>Continue</button></div></form>"#
    );
    Ok(page("New request", Some(&sender), &body))
}

fn option_label(option: &str) -> &str {
    match option {
        "sole" => "Yes, I am the only one",
        "joint" => "No, others have rights in it too",
        other => other,
    }
}

async fn create(Shown(app): Shown<Shared>, headers: HeaderMap, mut form: Multipart) -> Result<Redirect, Oops> {
    let sender = signed_in(&app, &headers)?;
    let unreadable = |_| Oops(StatusCode::BAD_REQUEST, "The upload is not complete, or over 20 MB.".into());
    let (mut file, mut fields) = (None, Map::new());
    while let Some(field) = form.next_field().await.map_err(unreadable)? {
        let name = field.name().unwrap_or_default().to_string();
        if name == "file" {
            let file_name = field.file_name().unwrap_or_default().to_string();
            file = Some((clean_name(&file_name), field.bytes().await.map_err(unreadable)?.to_vec()));
        } else {
            fields.insert(name, json!(field.text().await.map_err(unreadable)?));
        }
    }
    let text = |name: &str| fields.get(name).and_then(Value::as_str).unwrap_or_default().trim().to_string();
    let (file_name, bytes) = file.filter(|(_, b)| !b.is_empty()).ok_or_else(|| Oops(StatusCode::BAD_REQUEST, "Choose a photo.".into()))?;
    let contract = text("contract");
    if !CONTRACTS.contains(&contract.as_str()) {
        return Err(Oops(StatusCode::BAD_REQUEST, "Choose what to consent to.".into()));
    }
    let contract = Contract::load(&app.config.root, &contract)?;
    let terms = contract.terms.iter().map(|t| (t.name.clone(), json!(text(&format!("{}.{}", contract.id, t.name))))).collect();
    let emails: Vec<String> = text("receivers").split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|e| !e.is_empty()).map(str::to_string).collect();
    let sender_email = Some(text("sender_email")).filter(|e| !e.is_empty());
    if let Some(email) = &sender_email {
        check_email(email)?;
    }
    let (bytes, asset_hash) = tokio::task::spawn_blocking(move || {
        let not_jpeg = || anyhow::anyhow!("this is not a JPEG photo");
        let mut reader = image::ImageReader::with_format(std::io::Cursor::new(&bytes), image::ImageFormat::Jpeg);
        // A small file can say that it is a huge picture
        reader.limits(image::Limits::default());
        reader.decode().map_err(|_| not_jpeg())?;
        let hash = hard_binding_sha256(&bytes, "jpg")?;
        anyhow::Ok((bytes, hash))
    })
    .await
    .map_err(anyhow::Error::from)??;
    let media = Media::new(New { sender, sender_email, contract, terms, file_name, asset_hash, emails }, &app.config.records_url, &now())?;
    app.blobs.put(&flows::original(&media.id), bytes).await?;
    app.store.insert(&media).await?;
    Ok(Redirect::to(&format!("/requests/{}", media.id)))
}

/// The upload's name, for showing and for a download.
fn clean_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = base.chars().filter(|c| !c.is_control() && !"\"<>:|?*".contains(*c)).take(100).collect();
    if clean.trim().is_empty() { "photo.jpg".into() } else { clean.trim().into() }
}

async fn request(Shown(app): Shown<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Page {
    let m = own(&app, &headers, &id).await?;
    let finished = m.finished_at.is_some();
    let mut body = format!(
        r#"<div class="asset large"><img src="/requests/{id}/media" alt="The photo"></div><p>“{}”</p>{}"#,
        esc(&m.contract.statement),
        terms(&m)
    );
    if finished {
        let url = app.record_url(&id);
        body += &format!(
            r#"<div class="notice"><strong>The file is finished.</strong> Every consent below that is marked “in the file” is in it.</div>
<p class="row"><a class="button" href="/requests/{id}/signed">Download the signed photo</a><a href="/m/{id}">Public record</a></p>
<p class="muted">The file has this link to the record: <span class="mono">{}</span></p>"#,
            esc(url)
        );
    }
    if let Some(own) = &m.own {
        let withdraw = if flows::withdrawable(&m, own).is_ok() && own.in_file { code_button(&format!("/requests/{id}/withdraw"), "Withdraw my consent", "secondary danger") } else { String::new() };
        body += &format!(r#"<h2>You</h2><article class="card"><div class="row"><strong>{}</strong>{}</div>{withdraw}</article>"#, esc(&m.sender.name), badge(own.state, finished, own.in_file));
    }
    if !m.receivers.is_empty() {
        body += "<h2>Who you ask</h2>";
        for r in &m.receivers {
            body += &receiver_card(&m, r);
        }
    }
    if !finished {
        let drafts = m.drafts().len();
        if m.terms.get("rightsHolders").and_then(Value::as_str) != Some("sole") && m.receivers.len() < MAX_RECEIVERS {
            body += &format!(r#"<form method="post" action="/requests/{id}/receivers"><label>Ask someone else</label><div class="row"><input type="email" name="email" required placeholder="name@example.com" aria-label="Email"><button class="secondary">Add</button></div></form>"#);
        }
        body += "<h2>Next</h2>";
        if drafts > 0 {
            let emails = m.receivers.iter().filter(|r| r.consent.state == State::Draft).count();
            let what = match (emails, m.own.as_ref().is_some_and(|o| o.state == State::Draft)) {
                (0, _) => "Sign your consent",
                (_, true) => "Sign, and send the emails",
                (_, false) => "Sign and send the emails",
            };
            body += &format!("<p>{}</p>", code_button(&format!("/requests/{id}/send"), what, ""));
        } else if let Some(missing) = m.missing() {
            body += &format!(r#"<p class="muted">You can sign the file later: {}.</p>"#, esc(missing));
        }
        if drafts == 0 && m.missing().is_none() {
            let left = m.receivers.iter().filter(|r| r.consent.state != State::Confirmed).count();
            let left = if left > 0 { format!(r#"<p class="warn">{left} of those you asked will not be in the file. Nobody can be added once it is signed.</p>"#) } else { String::new() };
            body += &format!("{left}<p>{}</p>", code_button(&format!("/requests/{id}/finish"), "Sign the finished file", ""));
        }
    }
    body += CODE;
    Ok(page(&m.file_name, Some(&m.sender), &body))
}

fn receiver_card(m: &Media, r: &Receiver) -> String {
    let finished = m.finished_at.is_some();
    let place = format!("/requests/{}/receivers/{}", m.id, r.id);
    let mut out = format!(r#"<article class="card"><div class="row"><strong>{}</strong>{}</div>"#, esc(&r.email), badge(r.consent.state, finished, r.consent.in_file));
    if let Some(s) = &r.signer {
        out += &format!("<p>Signed as <strong>{}</strong>, {}.</p>", esc(&s.name), esc(flows::vouched(s)));
        if s.with == With::Mdoc {
            out += r#"<p class="muted">Only you and the registry see this name. The file says that the registry checked it.</p>"#;
        }
    }
    if !finished && r.consent.state == State::Signed {
        out += &format!(r#"<form method="post" action="{place}/confirm" class="row actions"><span class="muted">Is this the person you asked?</span><button>Yes, confirm</button></form>"#);
    }
    if !finished && matches!(r.consent.state, State::Asked | State::Signed | State::Declined) {
        let label = match r.consent.state {
            State::Signed => "Someone else signed",
            _ => "Send a new link",
        };
        out += &format!(
            r#"<details><summary class="muted">{label}</summary><form method="post" action="{place}/again"><p class="muted">The old link stops working{}.</p><div class="row"><input type="email" name="email" value="{}" required aria-label="Email"><button class="secondary">Send</button></div></form></details>"#,
            if r.consent.state == State::Signed { ", and what was signed is dropped" } else { "" },
            esc(&r.email)
        );
    }
    out + "</article>"
}

fn jpeg(bytes: Vec<u8>, download: Option<&str>) -> Response {
    let mut response = ([(header::CONTENT_TYPE, "image/jpeg")], Body::from(bytes)).into_response();
    if let Some(name) = download {
        let ascii: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || " .-_()".contains(c) { c } else { '_' }).collect();
        if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{ascii}\"")) {
            response.headers_mut().insert(header::CONTENT_DISPOSITION, value);
        }
    }
    response
}

async fn request_media(Shown(app): Shown<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Result<Response, Oops> {
    let m = own(&app, &headers, &id).await?;
    Ok(jpeg(app.blobs.get(&flows::original(&m.id)).await?, None))
}

async fn signed_file(Shown(app): Shown<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Result<Response, Oops> {
    let m = own(&app, &headers, &id).await?;
    let place = m.signed_file.as_ref().ok_or_else(Oops::missing)?;
    Ok(jpeg(app.blobs.get(place).await?, Some(&format!("signed-{}", m.file_name))))
}

async fn send(Shown(app): Shown<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Offered {
    Ok(Json(flows::send(&app, &own(&app, &headers, &id).await?).await?))
}

async fn finish(Shown(app): Shown<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Offered {
    Ok(Json(flows::finish(&app, &own(&app, &headers, &id).await?).await?))
}

async fn withdraw_own(Shown(app): Shown<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Offered {
    let m = own(&app, &headers, &id).await?;
    Ok(Json(flows::withdraw(&app, &m, Whose::Sender, format!("/requests/{id}")).await?))
}

#[derive(Deserialize)]
struct Address {
    email: String,
}

async fn add_receiver(Shown(app): Shown<Shared>, headers: HeaderMap, Path(id): Path<String>, Form(form): Form<Address>) -> Result<Redirect, Oops> {
    own(&app, &headers, &id).await?;
    let at = now();
    app.store.update(&id, &at, |m| m.add_receiver(form.email.trim(), &app.config.records_url, &at)).await?;
    Ok(Redirect::to(&format!("/requests/{id}")))
}

async fn confirm(Shown(app): Shown<Shared>, headers: HeaderMap, Path((id, receiver)): Path<(String, String)>) -> Result<Redirect, Oops> {
    own(&app, &headers, &id).await?;
    let at = now();
    let change = |m: &mut Media| {
        let finished = m.finished_at.is_some();
        let consent = &mut m.receiver_mut(&receiver)?.consent;
        if finished || consent.state != State::Signed {
            anyhow::bail!("there is no new signature to confirm");
        }
        consent.turn(State::Confirmed, &at);
        Ok(())
    };
    app.store.update(&id, &at, change).await?;
    Ok(Redirect::to(&format!("/requests/{id}")))
}

async fn ask_again(Shown(app): Shown<Shared>, headers: HeaderMap, Path((id, receiver)): Path<(String, String)>, Form(form): Form<Address>) -> Result<Redirect, Oops> {
    own(&app, &headers, &id).await?;
    let (at, token, email) = (now(), random_id(), form.email.trim().to_string());
    let (media, ()) = app.store.update(&id, &at, |m| m.ask_again(&receiver, &email, &token, &at)).await?;
    flows::invite(&app, &media, &email, &token).await?;
    Ok(Redirect::to(&format!("/requests/{id}")))
}

// ---------------------------------------------------------------- the receiver

async fn asked(app: &Shared, token: &str) -> Result<(Media, Receiver), Oops> {
    let (media, id) = app.store.by_token(token).await?.ok_or_else(Oops::missing)?;
    let receiver = media.receiver(&id)?.clone();
    Ok((media, receiver))
}

async fn consent_page(Shown(app): Shown<Shared>, Path(token): Path<String>) -> Page {
    let (m, r) = asked(&app, &token).await?;
    let t = esc(&token);
    let mut body = format!(r#"<div class="asset large"><img src="/c/{t}/media" alt="The photo you are asked about"></div>"#);
    let statement = format!("<h2>“{}”</h2>{}", esc(&m.contract.statement), terms(&m));
    let finished = m.finished_at.is_some();
    let title = match r.consent.state {
        State::Asked if !finished => {
            body += &format!(r#"<p>Someone who calls themselves <strong>{}</strong> asks you to say:</p>{statement}"#, esc(&m.sender.name));
            body += if m.contract.withdrawable {
                r#"<p class="muted">You can withdraw this later, at this same link. Copies of the photo that are already out there keep your consent in them, but the registry's record will say that you withdrew it.</p>"#
            } else {
                r#"<p class="warn">This can't be withdrawn. Once you license the work, everyone who gets it keeps the license.</p>"#
            };
            body += &format!(
                r#"<article class="card"><h3>With a CAWG certificate or an identity card</h3>
<p>Your signature goes into the photo, for anyone who has it to read, for good: the name on your certificate, and its email address if it has one. Of an identity card, only your name.</p>
{}</article>"#,
                code_button(&format!("/c/{token}/sign"), "Sign with my wallet", "")
            );
            if app.mdoc.is_some() {
                body += &format!(
                    r#"<article class="card"><h3>With a mobile document, such as a driver's license</h3>
<p>Your name stays here. The registry and {} see it. The photo only says that the registry checked who you are.</p>
{}</article>"#,
                    esc(&m.sender.name),
                    code_button(&format!("/c/{token}/document"), "Agree with my document", "secondary")
                );
            }
            body += &format!(r#"{CODE}<form method="post" action="/c/{t}/decline" class="row actions"><button class="secondary danger">No, I don't consent</button></form>"#);
            "You are asked for your consent"
        }
        State::Asked | State::Draft => {
            body += &format!(r#"<p class="notice">The sender finished the photo without your consent. Nothing about you is in it.</p>{statement}"#);
            "No longer needed"
        }
        State::Declined => {
            body += &format!(r#"<p class="notice">You said no. The sender was told, and nothing about you is in the photo.</p>{statement}"#);
            "You declined"
        }
        State::Withdrawn => {
            let note = if r.consent.in_file {
                format!(r#"The <a href="/m/{}">public record</a> says that this consent no longer stands."#, m.id)
            } else {
                "It never went into the photo.".into()
            };
            body += &format!(r#"<p class="notice">You withdrew your consent. {note}</p>{statement}"#);
            "You withdrew your consent"
        }
        State::Signed | State::Confirmed => {
            let name = r.signer.as_ref().map(|s| format!(" as <strong>{}</strong>", esc(&s.name))).unwrap_or_default();
            let where_ = match (finished, r.consent.in_file) {
                (true, true) => format!(r#"It is in the photo. The <a href="/m/{}">public record</a> says whether it still stands."#, m.id),
                (true, false) => "The sender finished the photo without it.".into(),
                _ => "It goes into the photo when the sender finishes it.".into(),
            };
            body += &format!(r#"<p class="notice">You signed{name}. {where_}</p>{statement}"#);
            if flows::withdrawable(&m, &r.consent).is_ok() && (!finished || r.consent.in_file) {
                body += &format!(
                    r#"<h2>Changed your mind?</h2><p class="muted">Sign once more with what you signed with, to show that it is you.</p>{}{CODE}"#,
                    code_button(&format!("/c/{token}/withdraw"), "Withdraw my consent", "secondary danger")
                );
            }
            "You gave your consent"
        }
    };
    Ok(page(title, None, &body))
}

async fn consent_media(Shown(app): Shown<Shared>, Path(token): Path<String>) -> Result<Response, Oops> {
    let (m, _) = asked(&app, &token).await?;
    Ok(jpeg(app.blobs.get(&flows::original(&m.id)).await?, None))
}

async fn consent(Shown(app): Shown<Shared>, Path(token): Path<String>) -> Offered {
    let (m, r) = asked(&app, &token).await?;
    Ok(Json(flows::consent(&app, &m, &r.id, format!("/c/{token}")).await?))
}

async fn consent_with_document(Shown(app): Shown<Shared>, Path(token): Path<String>) -> Offered {
    let (m, r) = asked(&app, &token).await?;
    Ok(Json(flows::consent_with_mdoc(&app, &m, &r.id, format!("/c/{token}")).await?))
}

async fn decline(Shown(app): Shown<Shared>, Path(token): Path<String>) -> Result<Redirect, Oops> {
    let (m, r) = asked(&app, &token).await?;
    flows::decline(&app, &m.id, &r.id).await?;
    Ok(Redirect::to(&format!("/c/{token}")))
}

async fn withdraw(Shown(app): Shown<Shared>, Path(token): Path<String>) -> Offered {
    let (m, r) = asked(&app, &token).await?;
    Ok(Json(flows::withdraw(&app, &m, Whose::Receiver(r.id), format!("/c/{token}")).await?))
}

// ---------------------------------------------------------------- the public

/// What the link in a file leads to: for people, or as signed JSON for programs. Nobody is named here.
async fn record(Shown(app): Shown<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Result<Response, Oops> {
    // Until the file is finished no one has its link but the sender
    let m = app.store.get(&id).await?.filter(|m| m.finished_at.is_some()).ok_or_else(Oops::missing)?;
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or_default();
    if accept.contains("application/json") && !accept.contains("text/html") {
        let mut response = Json(flows::record(&app, &m)?).into_response();
        response.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        return Ok(response);
    }
    let row = |who: String, c: &Given| {
        let badge = if c.state == State::Withdrawn { format!(r#"<span class="badge fail">withdrawn {}</span>"#, esc(&c.since)) } else { r#"<span class="badge ok">stands</span>"#.into() };
        format!(r#"<article class="card"><div class="row"><strong>{who}</strong>{badge}</div><div class="mono muted">{}</div></article>"#, esc(c.id()))
    };
    let mut rows: String = m.own.iter().filter(|c| c.in_file).map(|c| row("The sender".into(), c)).collect();
    for (n, r) in m.receivers.iter().filter(|r| r.consent.in_file).enumerate() {
        rows += &row(format!("Person {}", n + 1), &r.consent);
    }
    let body = format!(
        r#"<p>These consents went into one photo, finished {}. Who signed with a certificate or an identity card is in the photo itself.</p><h2>“{}”</h2>{}{rows}
<h2>The photo</h2><p class="muted">SHA-256 of its content: <span class="mono">{}</span></p>"#,
        esc(m.finished_at.as_deref().unwrap_or_default()),
        esc(&m.contract.statement),
        terms(&m),
        esc(&m.asset_hash)
    );
    Ok(page("Record of consents", None, &body).into_response())
}

/// What a person's id in a credential leads to. The same for every id, so that it says nothing about who was asked.
async fn person() -> Html<String> {
    page("A person", None, "<p>This address stands for one person in one consent. Who they are is in their signature on it. The registry doesn't say more.</p>")
}

async fn invitation() -> Html<String> {
    page("Open this in your wallet", None, "<p>This link is for a wallet that signs with CAWG certificates or identity cards. Paste it there, or scan the code it came from.</p>")
}

async fn exchange(Shown(app): Shown<Shared>, Path(id): Path<String>) -> Result<Response, Oops> {
    let (shown, session) = {
        let mut all = app.exchanges.lock().unwrap();
        let e = all.get_mut(&id).ok_or_else(Oops::missing)?;
        let session = match &mut e.progress {
            Progress::Done(done) => done.session.take(),
            _ => None,
        };
        (e.shown(), session)
    };
    let mut response = Json(shown).into_response();
    if let Some(session) = session {
        let secure = if app.config.url.starts_with("https://") { "; Secure" } else { "" };
        let cookie = format!("{COOKIE}={session}; Path=/; HttpOnly; SameSite=Lax; Max-Age=28800{secure}");
        response.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).expect("ASCII"));
    }
    Ok(response)
}

/// The emails that were not really sent, for local runs. They have people's private links.
async fn outbox(Shown(app): Shown<Shared>) -> Page {
    if app.mailer.uses_resend() || app.config.url.starts_with("https://") {
        return Err(Oops::missing());
    }
    Ok(page("Emails", None, &app.mailer.outbox_body().await?))
}
