#!/usr/bin/env bash
# Starts a real AuthZero on this machine, only for the check. It needs Linux and Docker.
set -euo pipefail
cd "$(dirname "$0")"

version="${AUTHZERO_VERSION:-0.4.0}"
image="ghcr.io/authzerodotdev/server:$version"
domain=authzero.localhost
work="${1:?usage: up.sh FOLDER}"
mkdir -p "$work/keys"

for name in console.$domain examples.$domain mcp.localhost; do
  grep -q " $name\$" /etc/hosts || echo "127.0.0.1 $name" | sudo tee -a /etc/hosts > /dev/null
done

ready() {
  for _ in {1..120}; do
    if "$@" > /dev/null 2>&1; then return; fi
    sleep 0.5
  done
  echo "not ready: $*" >&2
  docker logs --tail 30 authzero >&2 || true
  exit 1
}

docker run -d --name postgres --network host -e POSTGRES_PASSWORD=pa55word postgres:18 -c listen_addresses=127.0.0.1 > /dev/null
ready docker exec postgres psql -h 127.0.0.1 -U postgres -c 'SELECT 1'
docker exec -i postgres psql -qU postgres << 'SQL'
CREATE ROLE authzero LOGIN NOSUPERUSER PASSWORD 'pa55word';
CREATE ROLE authzero_app LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'pa55word';
CREATE DATABASE authzero OWNER authzero;
REVOKE ALL ON DATABASE authzero FROM PUBLIC;
GRANT CONNECT ON DATABASE authzero TO authzero_app;
SQL

authzero() {
  docker run --rm --network host --user "$(id -u):$(id -g)" -v "$work/keys:/keys" \
    -e AUTHZERO_DATABASE_URL=postgres://authzero:pa55word@127.0.0.1:5432/authzero \
    -e AUTHZERO_INSTALLATION_DOMAIN=$domain -e AUTHZERO_KEY_CUSTODY=postgres \
    -e AUTHZERO_KEY_ENCRYPTION_KEYS_FILE=/keys/key-encryption --entrypoint /authzero "$image" "$@"
}
authzero keys keygen /keys/key-encryption
authzero migrate
authzero bootstrap admin@example.com examples
authzero application create examples development --organization examples
authzero user create examples person@example.com

# AuthZero sends the codes to port 2525, where the check waits for them.
docker run -d --name authzero --network host --user "$(id -u):$(id -g)" -v "$work/keys:/keys:ro" \
  -e AUTHZERO_DATABASE_URL=postgres://authzero_app:pa55word@127.0.0.1:5432/authzero \
  -e AUTHZERO_HTTP_ADDR=127.0.0.1:8080 -e AUTHZERO_INSTALLATION_DOMAIN=$domain -e AUTHZERO_KEY_CUSTODY=postgres \
  -e AUTHZERO_KEY_ENCRYPTION_KEYS_FILE=/keys/key-encryption \
  -e AUTHZERO_SMTP_ADDR=127.0.0.1:2525 -e AUTHZERO_MAIL_FROM=hi@$domain "$image" > /dev/null
ready curl -sf http://127.0.0.1:8080/readyz

docker run -d --name caddy --network host -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2 > /dev/null
ready docker cp caddy:/data/caddy/pki/authorities/local/root.crt "$work/root.crt"
cat /etc/ssl/certs/ca-certificates.crt "$work/root.crt" > "$work/authorities.pem"
ready curl -sf --cacert "$work/root.crt" https://examples.$domain/.well-known/openid-configuration
