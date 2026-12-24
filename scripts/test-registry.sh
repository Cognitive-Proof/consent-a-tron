#!/usr/bin/env bash
# Tests crates/consent-registry with real wallets, a real CA and Utopia World's card issuer. Needs
# Docker, Node, and beside this checkout: ca-example-cawg, Open_Wallet_Tauri-consent and Utopia World's
# repositories (utopia-didcomm-kit built). Sends no email, and uses a database of its own.
set -euo pipefail
cd "$(dirname "$0")/.."

port=${MONGO_PORT:-27119}
name=consent-registry-test-$$
docker run -d --rm --name "$name" -p "127.0.0.1:$port:27017" mongo:8.0 >/dev/null
trap 'docker stop "$name" >/dev/null' EXIT
until docker exec "$name" mongosh --quiet --eval 'db.runCommand({ping: 1}).ok' >/dev/null 2>&1; do sleep 0.5; done

target=$PWD/target/ca-example-cawg
CARGO_TARGET_DIR=$target cargo build --quiet --manifest-path ../ca-example-cawg/Cargo.toml
bin=$(find "$target/debug" -maxdepth 1 -type f -perm -u+x -name 'ca-example-cawg*' | head -1)

env RESEND_API_KEY= GCS_BUCKET= STRIPE_SECRET_KEY= \
  MONGODB_URI="mongodb://127.0.0.1:$port" CA_EXAMPLE_BIN="$bin" \
  cargo test --manifest-path crates/consent-registry/Cargo.toml "$@"
