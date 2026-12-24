# cawg-consent-test

A test implementation of a CAWG consent assertion (`cawg.consent`) that embeds a W3C Verifiable Credential. It is a proposed revision of the v0.22 pointer-only draft in [decentralized-identity/cawg-consent-assertion#5](https://github.com/decentralized-identity/cawg-consent-assertion/pull/5).

## Model

- **Consent is a VC (Data Model 2.0) embedded in `cawg.consent`.** The credential is immutable. Withdrawal is a Bitstring Status List entry, the only mutable part.
- **Layered schemas.** CAWG defines the minimum, in [schemas/cawg-consent-credential.schema.json](schemas/cawg-consent-credential.schema.json). An industry body extends it with `allOf` and decides which terms are public. The example is [schemas/example-actors-guild-consent-credential.schema.json](schemas/example-actors-guild-consent-credential.schema.json).
- **A bare CAWG credential is allowed too.** It uses only the base schema: no governance framework or trust registry, no public terms, and no status list, so its consent can't be withdrawn. It may carry `validUntil` so consent lapses on a fixed date. Consent-O-Tron's "Minimal consent" template makes one.
- **A license needs one signature.** With `consentDomain: asset`, a rights holder licenses their own file: they are issuer and subject, so one proof is enough, and their `cawg.identity` assertion is signed by the same key. Consent-O-Tron's "Creative Commons license" template makes a bare one, with the license and credit as public terms.
- **Public terms are readable; private terms are committed.** Pay and contract details stay off the file. The credential carries `privateTermsDigest` = SHA-256(salt ‖ JCS(agreement)), so either party can later prove the agreement.
- **Bound to the file** by the expected C2PA hard-binding hash. For JPEG this is computed before the manifest exists.
- **Signed by both parties**, as an `eddsa-jcs-2022` proof set:
  - the requester signs as issuer, and the participant cosigns;
  - the participant's key must also be the signer of a `cawg.identity` assertion that lists `cawg.consent` in its referenced assertions.
- **Issuer trust comes from TRQP.** The credential names a governance framework. The verifier asks that framework's trust registry whether the issuer was authorized to issue this credential type when the credential was signed. The verifier trusts only a configured framework, never the registry a credential points to.

## Several people, one file

The library can also make and check consents from a sender and any number of receivers ([src/contract.rs](src/contract.rs), [src/identity.rs](src/identity.rs)). The [Consent Registry](#consent-registry) does this with real wallets; the demo sites below it don't.

| Contract ([contracts](contracts)) | Who consents | The file can be finished when |
|---|---|---|
| `be-in-media` | each receiver, to the sender | at least one receiver has signed |
| `creative-commons` | the sender, and any other rights holders | the sender has signed, if they say they are the only rights holder; otherwise one more |
| `on-website` | the sender for their work, and any receivers who are in it | the sender has signed |

- **One credential per person**, issued by the sender, so one person declining or withdrawing leaves the others' consent standing.
- **Only the sender signs a `cawg.identity` assertion.** A receiver's own proof says who they are, in `signerIdentity`: the certificate chain for the proof's key (`x509`), or an identity card bound to that key (`credential`, a W3C credential with an `ecdsa-sd-2023` proof). It is one of the proof options, so the proof covers it.
- **Receivers are named by an opaque registry URL**, not by email. Today's CAWG certificates still contain their holder's email, so a receiver who signs with one publishes it. That is to change: see [docs/certificate-contents.md](docs/certificate-contents.md). A card shows the name only, but its key and status index are the same in every file it signs.
- **The verifier trusts** the CAWG root for certificates and only the card issuers it is given (`verify --card-issuers`). It checks each certificate and card as of the proof's `created` time, which is the signer's word. It doesn't check their revocation, and says so.

`cargo test --test multi_party` signs one photo with a certificate and an identity card, then tries what must be refused. The cards in [tests/vectors/citizen-cards.json](tests/vectors/citizen-cards.json) come from Utopia World's own kit ([scripts/make-card-vector.mjs](scripts/make-card-vector.mjs)).

## Consent Registry

[crates/consent-registry](crates/consent-registry/src/lib.rs) (port 4006) is a site for all of the above. The sender signs in with their wallet, uploads a JPEG, picks a contract and names people by email. Their wallet signs one consent per person, and each person gets a private link.

| They sign with | What goes into the file | Checked by |
|---|---|---|
| A CAWG certificate | their signature and certificate chain | anyone |
| A W3C identity card | their signature and the card, showing the name only | anyone who trusts the card's issuer |
| A mobile document (mDoc) | the registry's signature, and no name | the registry, whose word it is |

The sender confirms that each name is who they asked, or asks again with a new link. Then their wallet signs the file's `cawg.identity` assertion over `cawg.consent` (every confirmed consent) and `cawg.registry` (a link to the public record). The record at `/m/<id>` says which consents still stand, as a page or as JSON that the registry signs. It names nobody. Consents can be withdrawn with the key or document that gave them, except Creative Commons licenses.

Wallets are asked by QR code: over DIDComm with [CAWG Sign-off](https://github.com/Cognitive-Proof/did-com-o-tron/blob/main/docs/protocols/cawg-signoff-1.0.md) (modes `identify`, `cosign` and `direct`), and for a mobile document over OpenID4VP with `transaction_data`.

**It is a crate of its own**, outside the workspace, as it needs the checkout `../Open_Wallet_Tauri` ([didcomm-tauri-wallet](https://github.com/Cognitive-Proof/didcomm-tauri-wallet), branch `main`) beside this one. To run it, make the keys once with `scripts/make-pki.sh` and `scripts/make-registry-cert.sh`, then `cargo run` in its folder.

| Variable | For |
|---|---|
| `CONSENT_REGISTRY_URL` | its public address |
| `CONSENT_REGISTRY_RECORDS_URL` | the address that files point to, if another; always `https` |
| `CARD_ISSUERS`, `CARD_TYPE` | whose identity cards are accepted |
| `MDOC_ISSUER_CA`, `MDOC_TYPE`, `MDOC_NAMESPACE` | the mobile documents accepted; without `MDOC_ISSUER_CA`, none |

`scripts/test-registry.sh` tests it with real wallets, `ca-example-cawg` and Utopia World's card issuer. It sends no email.

**Not there yet:**
- Mobile documents: their issuer must allow the registry's two transaction types (consent and withdrawal), and the registry keeps the result of its check, not the document's signed answer.
- It doesn't check whether an identity card was revoked.
- Sign-ins and QR codes are in memory, so it runs as one instance. The number of open codes is limited for everyone together, so put a rate limit per visitor in front of it.
- JPEG only.

## Demo sites

Four sites show the flow with real people.

| Site | Port | What it does |
|---|---|---|
| Certificate site, "NotSSL" ([crates/cert-site](crates/cert-site/src/main.rs)) | 4001 | A React home page ([web](crates/cert-site/web/src/Home.tsx)); links with no content go to `/demo`. Enrollment at `/enroll`, modeled on NIST LOA2 / IAL2: email and a single-use 24-hour mailbox link; a Stripe test payment, where the card issuer checks the billing address; name, date of birth and ID number validated against a mock records bureau (`/records`), with ID and face photos discarded; a 6-digit enrollment code sent to the email of record; and finally an Ed25519 certificate from the CAWG test CA with the verified email. A certificate alone doesn't authorize issuing: that comes from the trust registry. |
| Wallet ([wallet](wallet/src/main.ts)) | 4002 | Static app. It creates non-exportable Ed25519 keys (WebCrypto, IndexedDB), holds certificates, and signs on request. |
| Consent-O-Tron ([crates/consent-o-tron](crates/consent-o-tron/src/main.rs)) | 4003 | A React app ([web](crates/consent-o-tron/web/src/Gallery.tsx)) over a JSON API. The home page is a searchable gallery of the agreement templates; links with no content go to `/demo`. Choosing a template asks for a wallet login, then opens a wizard: the producer uploads a JPEG, names the person consenting by email, sets the terms, and signs. The person consenting reviews, consents, and signs their CAWG identity assertion while the file is authored. Producers need permission to `issue` from the trust registry; without it they see a link to request access. Either party can withdraw consent by signing a withdrawal statement with the key they signed the credential with. Both set the same status list bit, and Consent-O-Tron keeps the signed statement. It also verifies any file. |
| Trust Registry ([registry](registry/src/server.ts)) | 4005 | The guild's TRQP 2.0 registry (`POST /authorization`), built on [`@cognitiveproof/cawg-trqp`](https://github.com/Cognitive-Proof/cawg-trqp-verifer) and its admin plugin. Producers sign in with their wallet (CAWG certificate required) and request permission to `issue`; administrators (`REGISTRY_ADMIN_EMAILS`) approve, reject and revoke. Its authority is `did:web` for its host, with a DID document naming the TRQP endpoint and governance framework. |

**How the pieces connect:**
- **Wallet dialog.** Sites open the wallet in a dialog (an iframe) and talk to it with `postMessage` ([wallet-client.js](crates/demo-common/src/wallet-client.js)). The wallet answers only allow-listed origins.
- **Same site required.** An embedded wallet can reach its keys only when the wallet and the sites are the same site. `localhost:*` is; in production, use subdomains of one domain, not separate `*.run.app` URLs.
- **Credential subject.** It is `mailto:<email>`: the producer signs before the person consenting has connected a wallet. The verifier requires the identity signer's certificate to carry that email, and the participant proof to use that certificate's key.
- **Trust registry.** Credentials name the registry's `did:web` authority. Consent-O-Tron's verifier asks it two TRQP questions: was the issuer authorized to `issue` at the credential's `validFrom` (`context.time`), and may the status list's signer `publish-status`. Answers are time-aware, so revoking a producer stops new credentials but consent given while they were authorized stays valid.
- **Issuing checks.** Consent-O-Tron asks the registry the same `issue` question before it issues, so a producer can't make a credential the verifier would reject:
  1. When creating an agreement, at the `validFrom` the credential will carry. Producers without permission see a link to request access instead of the agreement form.
  2. When the producer signs, both at `validFrom` and now, so access revoked after creating the agreement stops it being sent for consent.
  3. Before recording the cosigner's consent and writing the file, now. A producer revoked after signing can't finish the file, even though the verifier, asking about `validFrom`, would still accept it.

  A registry outage blocks these steps rather than skipping the check.
- **Identity signature.** Consent-O-Tron builds the manifest with c2pa-rs. The identity signature comes from a `RawSigner` that waits for the person's wallet ([authoring.rs](crates/consent-o-tron/src/authoring.rs)). The wallet signs only if the bytes reference `cawg.consent`. For the exact assertion hash it relies on Consent-O-Tron.

**Storage:**
- MongoDB holds enrollments, agreements, sessions, the registry's requests, grants and audit log, and sent emails.
- Files go to a Google Cloud Storage bucket (`GCS_BUCKET`), or to `data/blobs/` locally.
- Email goes through Resend (`RESEND_API_KEY`). Every email is also listed on each site's `/outbox`.

Run locally:

```bash
./scripts/make-pki.sh
```

```bash
docker compose up -d mongo
```

```bash
cp .env.example .env
```

Build the NotSSL home page with `npm install && npm run build` in `crates/cert-site/web/` (or `npm run dev` there for live editing on port 4004), and Consent-O-Tron's pages the same way in `crates/consent-o-tron/web/` (live editing on port 4006). Then start `cargo run -p cert-site`, `cargo run -p consent-o-tron`, and `npm run dev` in `wallet/` and in `registry/` (after `npm install` in each). Set `REGISTRY_ADMIN_EMAILS` to the certificate email of whoever approves requests. Without Stripe or Resend keys, payment is simulated and emails appear only on `/outbox`.

`npm run vector` in `wallet/` regenerates [tests/vectors/js-proof.json](tests/vectors/js-proof.json). [tests/interop.rs](tests/interop.rs) checks that a proof made by the wallet's TypeScript verifies in Rust.

## Deployment (Google Cloud)

Pushes to `main` deploy to the `consent-o-tron` project ([.github/workflows/deploy.yml](.github/workflows/deploy.yml)). GitHub authenticates through Workload Identity Federation, so no keys are stored in GitHub.

| Service | URL | Notes |
|---|---|---|
| `cert-site` | https://certs.cognitive-proof.com | |
| `wallet` | https://wallet.cognitive-proof.com | nginx; only the sites may frame it |
| `consent-o-tron` | https://consent.cognitive-proof.com | one instance, CPU always on, for the in-memory wallet hand-off |
| `trust-registry` | https://registry.cognitive-proof.com | admins: `REGISTRY_ADMIN_EMAILS` in the workflow |

- **Data:** Firestore (Enterprise, MongoDB compatible), database `consent-demo`. The connection string is in the `MONGODB_URI` secret. Queries avoid filter-plus-sort combinations, so no composite indexes are needed.
- **Files:** bucket `gs://consent-o-tron-files`.
- **PKI:** a separate deployment set of test CAs, in `PKI_*` secrets.
- **Optional secrets:** add `STRIPE_SECRET_KEY` (sk_test_ only), `RESEND_API_KEY` and `EMAIL_FROM`. The next deploy picks them up.

## Run the command-line test

Needs OpenSSL 3 (Homebrew `openssl@3`), Rust, and network access for the RFC 3161 timestamp.

```bash
./scripts/make-pki.sh
```

```bash
cargo run --bin mint -- fixtures/sample.jpg out
```

```bash
cargo run --bin sign -- fixtures/sample.jpg out/credential.json out/signed.jpg
```

```bash
cargo run --bin verify -- out/signed.jpg --agreement out/private-agreement.json
```

`verify --offline` skips the TRQP and status checks, as a disconnected reader would. `revoke` withdraws consent by updating only the status list.

```bash
./scripts/run-cases.sh
```

| Case | Expected |
|---|---|
| Signed asset, all checks | `cawg.consent.credential.valid` |
| Offline | valid, `status_unchecked` |
| Same credential on a different file | `binding_mismatch` |
| Participant proof removed | `participant_proof_missing` |
| Credential for someone other than the identity signer | `participant_mismatch` |
| Registry does not authorize issuer | `issuer_not_authorized` |
| Consent withdrawn | `revoked` (offline: valid, `status_unchecked`) |
| Public term edited after signing | `signature_invalid` |
| Wrong private agreement revealed | `private_terms_mismatch` |

## Findings for the spec and SDK

1. **The hard-binding hash is known in advance for JPEG.** The `c2pa.hash.data` value in the signed file equals the SHA-256 of the unsigned file, because the exclusion covers only the inserted manifest. BMFF/video (`c2pa.hash.bmff.v3`) is not tested yet.
2. **Offline readers see withdrawn consent as valid with status unchecked.** The spec has to say how a consumer treats `status_unchecked`. One option is to show the `validFrom` date and never present it as current.
3. **c2pa-rs (0.92.2) doesn't expose the CAWG identity signer's certificate publicly.** The verifier decodes the COSE_Sign1 `x5chain` from `Reader::detailed_json()`. A public accessor would be worth asking for upstream.
4. **Byte strings in `Reader::detailed_json()` are `b64'…'`,** while `c2patool --detailed` writes plain base64.

## Placeholders

- The `https://cawg.io/consent/v1` context and the schema `$id` URLs don't resolve. `eddsa-jcs-2022` signs JCS-canonical JSON, so no JSON-LD processing is needed.
- The command-line `verify` reads a local JSON file in place of a TRQP registry, without time-aware answers; the demo sites use the real registry.
- Everything in `pki/` and `out/` is test-only.
