//! Verifies the consent credential(s) in a signed asset.
//!
//! cargo run --bin verify -- <signed.jpg> [--offline] [--status <file>]
//!     [--registry <file>] [--agreement <file>] [--card-issuers <file>]
//!
//! Defaults read status-list.json and trqp-registry.json from the asset's
//! directory. They stand in for fetching the credential's
//! statusListCredential URL and querying its governance framework's TRQP
//! registry. --offline skips both, as a disconnected reader would.
//!
//! --card-issuers is a JSON array of the DID documents of the identity card
//! issuers to trust. Their cards may use the JSON-LD contexts in contexts/.
//!
//! Prints one status code per check and exits non-zero unless every
//! credential is cawg.consent.credential.valid.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, Context as _, Result};
use cawg_consent_test::{
    identity::CardIssuer,
    trqp_authorized,
    verify::{verify_asset, Inputs, TrqpQuery, TrqpQuestion},
    GOVERNANCE_FRAMEWORK,
};
use serde_json::Value;

const CITIZEN_CARD_CONTEXT: &str = "https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld";

fn main() -> Result<()> {
    let mut it = std::env::args().skip(1);
    let asset = PathBuf::from(it.next().ok_or_else(|| anyhow!("usage: verify <signed.jpg> [options]"))?);
    let dir = asset.parent().unwrap_or(Path::new(".")).to_path_buf();
    let (mut offline, mut status, mut registry, mut agreement, mut card_issuers) =
        (false, dir.join("status-list.json"), dir.join("trqp-registry.json"), None, None);
    while let Some(flag) = it.next() {
        let mut value = || it.next().map(PathBuf::from).ok_or_else(|| anyhow!("{flag} needs a value"));
        match flag.as_str() {
            "--offline" => offline = true,
            "--status" => status = value()?,
            "--registry" => registry = value()?,
            "--agreement" => agreement = Some(value()?),
            "--card-issuers" => card_issuers = Some(value()?),
            _ => bail!("unknown option {flag}"),
        }
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    // The registry file stands in for the governance framework's TRQP
    // registry. It records no grant history, so `time` is not applied.
    let trqp: Option<TrqpQuery> = if offline {
        None
    } else {
        let registry = read_json(&registry)?;
        Some(Box::new(move |q: &TrqpQuestion| Ok(trqp_authorized(&registry, q.entity_id, q.authority_id, q.action, q.resource))))
    };
    let inputs = Inputs {
        trqp,
        trusted_authority: Some(GOVERNANCE_FRAMEWORK.to_string()),
        status_list: if offline { None } else { Some(read_json(&status)?) },
        agreement: agreement.as_deref().map(read_json).transpose()?,
        card_issuers: card_issuers.as_deref().map(|p| read_card_issuers(root, p)).transpose()?.unwrap_or_default(),
    };
    let format = c2pa::format_from_path(&asset).unwrap_or_else(|| "image/jpeg".into());
    let report = verify_asset(root, &format, &std::fs::read(&asset)?, &inputs)?;

    println!("C2PA manifest: {}", report.c2pa_state);
    for f in &report.c2pa_failures {
        println!("  failure  {}  {}", f.code, f.url);
    }
    for (i, c) in report.credentials.iter().enumerate() {
        println!("\nCredential {i}: {}", c.id);
        println!("  public terms: {}", c.public_terms);
        if let Some(s) = &c.signer {
            println!("  signed by: {} (vouched for by {})", s.name, s.vouched_by);
        }
        for o in &c.outcomes {
            println!("  {} {:<48} {}", if o.pass { "ok  " } else { "FAIL" }, o.code, o.explanation);
        }
        println!("  => cawg.consent.credential.{}", if c.valid { "valid" } else { "invalid" });
    }
    std::process::exit(if report.valid { 0 } else { 1 });
}

fn read_card_issuers(root: &Path, path: &Path) -> Result<Vec<CardIssuer>> {
    let context = read_json(&root.join("contexts/CitizenCard-v1.jsonld"))?;
    let contexts = HashMap::from([(CITIZEN_CARD_CONTEXT.to_string(), context)]);
    let documents = read_json(path)?;
    let documents = documents.as_array().ok_or_else(|| anyhow!("{} is not an array", path.display()))?;
    Ok(documents.iter().map(|d| CardIssuer { did_document: d.clone(), contexts: contexts.clone() }).collect())
}

fn read_json(path: &Path) -> Result<Value> {
    serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?)
        .with_context(|| format!("parsing {}", path.display()))
}
