#!/usr/bin/env bash
# Starts throwaway Vault, OpenBao, Infisical, LocalStack (AWS Secrets Manager) and Vaultwarden (Bitwarden) servers in Docker
# for the integration tests, then seeds them
# (scripts/integration/setup.sh). Stop and remove them with scripts/integration/stop.sh.
#
#   scripts/integration/start.sh && ./gradlew integrationTest
set -euo pipefail
cd "$(dirname "$0")/../.."

VAULT_IMAGE=${VAULT_IMAGE:-hashicorp/vault:2.2.3}
OPENBAO_IMAGE=${OPENBAO_IMAGE:-openbao/openbao:2.7.4}
# Pinned so a new Infisical release can't break CI unnoticed; bump it on purpose (and run the integration tests)
INFISICAL_IMAGE=${INFISICAL_IMAGE:-infisical/infisical:v0.167.31}
# The last community release of the 4.x line; later LocalStack images need an account's auth token
LOCALSTACK_IMAGE=${LOCALSTACK_IMAGE:-localstack/localstack:4.14.0}
# A Bitwarden-compatible server; the tests register their own user (sign-ups are open on this throwaway instance)
VAULTWARDEN_IMAGE=${VAULTWARDEN_IMAGE:-vaultwarden/server:1.38.0}

scripts/integration/stop.sh >/dev/null 2>&1 || true

docker run -d --name envbridge-it-vault -p 127.0.0.1:8200:8200 --cap-add=IPC_LOCK \
  -e VAULT_DEV_ROOT_TOKEN_ID=root-token "$VAULT_IMAGE" >/dev/null
docker run -d --name envbridge-it-openbao -p 127.0.0.1:8300:8200 \
  "$OPENBAO_IMAGE" server -dev -dev-root-token-id=root-token -dev-listen-address=0.0.0.0:8200 >/dev/null

docker network create envbridge-it >/dev/null
docker run -d --name envbridge-it-postgres --network envbridge-it \
  -e POSTGRES_USER=infisical -e POSTGRES_PASSWORD=infisical -e POSTGRES_DB=infisical postgres:16-alpine >/dev/null
docker run -d --name envbridge-it-redis --network envbridge-it redis:7-alpine >/dev/null
# Test-only keys for a throwaway instance
docker run -d --name envbridge-it-infisical --network envbridge-it -p 127.0.0.1:8080:8080 \
  -e ENCRYPTION_KEY=6c1fe4e407b8911c104518103505b218 \
  -e AUTH_SECRET=5lrMXKKWCVocS/uerPsl7V+TX/aaUaI7iDkgl3tSmLE= \
  -e DB_CONNECTION_URI=postgres://infisical:infisical@envbridge-it-postgres:5432/infisical \
  -e REDIS_URL=redis://envbridge-it-redis:6379 \
  -e SITE_URL=http://localhost:8080 -e TELEMETRY_ENABLED=false "$INFISICAL_IMAGE" >/dev/null

# AWS Secrets Manager only; LocalStack doesn't check signatures (the unit tests' mock does)
docker run -d --name envbridge-it-localstack -p 127.0.0.1:4566:4566 \
  -e SERVICES=secretsmanager -e EAGER_SERVICE_LOADING=1 "$LOCALSTACK_IMAGE" >/dev/null

# Vaultwarden keeps its accounts in the same PostgreSQL, where the tests can turn one into an old account with weaker password
# hashing (Vaultwarden registers none below 600,000 PBKDF2 rounds). Asked over TCP: the image's first-run setup has no TCP listener
for _ in $(seq 60); do
  if docker exec envbridge-it-postgres pg_isready -q -h 127.0.0.1 -U infisical; then break; fi
  sleep 1
done
for db in vaultwarden vaultwarden_tls; do
  docker exec envbridge-it-postgres psql -q -h 127.0.0.1 -U infisical -v ON_ERROR_STOP=1 -c "CREATE DATABASE $db"
done

# Bitwarden-compatible API; plain HTTP is accepted for loopback addresses. The tests register and sign in many times: the rate limits are lifted
docker run -d --name envbridge-it-vaultwarden --network envbridge-it -p 127.0.0.1:8180:80 \
  -e DATABASE_URL=postgresql://infisical:infisical@envbridge-it-postgres:5432/vaultwarden \
  -e SIGNUPS_ALLOWED=true -e SIGNUPS_VERIFY=false -e I_REALLY_WANT_VOLATILE_STORAGE=true -e DOMAIN=http://127.0.0.1:8180 \
  -e LOGIN_RATELIMIT_MAX_BURST=1000 -e LOGIN_RATELIMIT_SECONDS=1 -e UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 -e UNAUTHENTICATED_RATELIMIT_SECONDS=1 \
  "$VAULTWARDEN_IMAGE" >/dev/null
# The same over HTTPS, for the Bitwarden CLI (bw refuses plain http:// even on loopback): a throwaway self-signed certificate
# for 127.0.0.1, which the tests hand to bw as NODE_EXTRA_CA_CERTS
VAULTWARDEN_TLS_DIR="$PWD/build/integration/vaultwarden-tls"
mkdir -p "$VAULTWARDEN_TLS_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
  -keyout "$VAULTWARDEN_TLS_DIR/key.pem" -out "$VAULTWARDEN_TLS_DIR/cert.pem" 2>/dev/null
chmod 644 "$VAULTWARDEN_TLS_DIR/key.pem" "$VAULTWARDEN_TLS_DIR/cert.pem"
docker run -d --name envbridge-it-vaultwarden-tls --network envbridge-it -p 127.0.0.1:8543:80 -v "$VAULTWARDEN_TLS_DIR:/ssl:ro" \
  -e DATABASE_URL=postgresql://infisical:infisical@envbridge-it-postgres:5432/vaultwarden_tls \
  -e ROCKET_TLS='{certs="/ssl/cert.pem",key="/ssl/key.pem"}' \
  -e SIGNUPS_ALLOWED=true -e SIGNUPS_VERIFY=false -e I_REALLY_WANT_VOLATILE_STORAGE=true -e DOMAIN=https://127.0.0.1:8543 \
  -e LOGIN_RATELIMIT_MAX_BURST=1000 -e LOGIN_RATELIMIT_SECONDS=1 -e UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 -e UNAUTHENTICATED_RATELIMIT_SECONDS=1 \
  "$VAULTWARDEN_IMAGE" >/dev/null

scripts/integration/setup.sh
