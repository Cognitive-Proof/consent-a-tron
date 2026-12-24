//! One thing a wallet is asked to do, from the QR code on a page until it is done. The page asks how far it is.

use std::{
    future::Future,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use crate::{model::random_id, signoff::Conversation, Shared};

/// How long a QR code can be scanned.
const SCAN_TIME: Duration = Duration::from_secs(10 * 60);
/// How long the page can ask for the result.
const KEEP: Duration = Duration::from_secs(60 * 60);
const MOST: usize = 2000;

pub enum Progress {
    /// Nobody scanned the code.
    Waiting,
    /// Someone is looking at the request, or we work on what they sent.
    Going(&'static str),
    Done(Done),
    Failed(String),
}

#[derive(Clone, Default)]
pub struct Done {
    /// The page to go to. None: the same again.
    pub next: Option<String>,
    /// A session for whoever has the page, given once.
    pub session: Option<String>,
}

pub struct Exchange {
    pub progress: Progress,
    since: Instant,
}

impl Exchange {
    pub fn shown(&self) -> Value {
        match &self.progress {
            Progress::Waiting => json!({ "state": "waiting" }),
            Progress::Going(what) => json!({ "state": "going", "text": what }),
            Progress::Done(done) => json!({ "state": "done", "next": done.next }),
            Progress::Failed(why) => json!({ "state": "failed", "text": why }),
        }
    }
}

fn set(app: &Shared, id: &str, progress: Progress) {
    if let Some(e) = app.exchanges.lock().unwrap().get_mut(id) {
        e.progress = progress;
    }
}

fn new(app: &Shared) -> Result<String> {
    let id = random_id();
    let mut all = app.exchanges.lock().unwrap();
    all.retain(|_, e| e.since.elapsed() < KEEP);
    if all.len() >= MOST {
        return Err(anyhow!("too many people are signing right now; try again in a while"));
    }
    all.insert(id.clone(), Exchange { progress: Progress::Waiting, since: Instant::now() });
    Ok(id)
}

/// What the page shows: the code, and the same as a link.
fn offer(id: &str, link: &str) -> Result<Value> {
    let code = qrcode::QrCode::with_error_correction_level(link, qrcode::EcLevel::L).map_err(|e| anyhow!("QR code: {e}"))?;
    let svg = code.render::<qrcode::render::svg::Color>().min_dimensions(320, 320).build();
    Ok(json!({ "id": id, "qr": svg.split_once("?>").map_or(svg.as_str(), |(_, svg)| svg), "link": link }))
}

fn end(app: &Shared, id: &str, result: Result<Done>) {
    set(app, id, match result {
        Ok(done) => Progress::Done(done),
        Err(error) => {
            tracing::info!("an exchange failed: {error:#}");
            Progress::Failed(format!("{error:#}"))
        }
    });
}

/// Invites a wallet over DIDComm. `run` talks to it, and says what it did.
pub async fn with_wallet<F, Fut>(app: &Shared, goal: &str, run: F) -> Result<Value>
where
    F: FnOnce(Conversation, Going) -> Fut + Send + 'static,
    Fut: Future<Output = (Conversation, Result<Done>)> + Send + 'static,
{
    let id = new(app)?;
    let invited = app.requester.invite(goal).await?;
    let offered = offer(&id, &invited.url)?;
    let app = app.clone();
    tokio::spawn(async move {
        let invitation = invited.id().to_string();
        let result = match tokio::time::timeout(SCAN_TIME, invited.taken()).await {
            Err(_) => Err(anyhow!("nobody scanned the code in time")),
            Ok(Err(error)) => Err(error),
            Ok(Ok(conversation)) => {
                let going = Going { app: app.clone(), id: id.clone() };
                going.now("Your wallet has the request. Answer it there.");
                let (conversation, result) = run(conversation, going).await;
                if let Err(error) = &result {
                    conversation.fail(error).await;
                }
                result
            }
        };
        end(&app, &id, result);
        // The wallet gets our last message first
        tokio::time::sleep(Duration::from_secs(5)).await;
        let connections = app.agent.connections().await.unwrap_or_default();
        for c in connections.iter().filter(|c| c.invitation_id.as_deref() == Some(&invitation)) {
            let _ = app.agent.delete_connection(&c.id).await;
        }
        let _ = app.agent.delete_invitation(&invitation).await;
    });
    Ok(offered)
}

/// Shows `link`, and waits for `run`.
pub fn with_link<Fut>(app: &Shared, link: &str, run: Fut) -> Result<Value>
where
    Fut: Future<Output = Result<Done>> + Send + 'static,
{
    let id = new(app)?;
    let offered = offer(&id, link)?;
    let app = app.clone();
    tokio::spawn(async move {
        let result = run.await;
        end(&app, &id, result);
    });
    Ok(offered)
}

/// To tell the page how far it is.
#[derive(Clone)]
pub struct Going {
    app: Shared,
    id: String,
}

impl Going {
    pub fn now(&self, what: &'static str) {
        set(&self.app, &self.id, Progress::Going(what));
    }
}
