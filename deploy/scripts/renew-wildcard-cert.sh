#!/usr/bin/env bash
# Issue or renew cartaiv.com + *.cartaiv.com via Let's Encrypt DNS-01 (Cloudflare).
# Does not touch ports 80/443 and does not interact with medcore-caddy-1.
set -euo pipefail

DOMAIN="${CARTAIV_DOMAIN:-cartaiv.com}"
TLS_DIR="${CARTAIV_TLS_DIR:-/etc/cartaiv/tls}"
CF_INI="${CLOUDFLARE_INI:-/etc/cartaiv/secrets/cloudflare.ini}"
SERVICE_NAME="${CARTAIV_SERVICE:-cartaiv-mail}"

if [[ ! -f "$CF_INI" ]]; then
  echo "missing Cloudflare credentials file: $CF_INI" >&2
  echo "Create it with mode 0600 and a single line:" >&2
  echo "dns_cloudflare_api_token = <zone-dns-edit-token>" >&2
  exit 1
fi

if ! command -v certbot >/dev/null 2>&1; then
  echo "certbot is required (package: certbot python3-certbot-dns-cloudflare)" >&2
  exit 1
fi

install -d -m 0750 "$TLS_DIR"

certbot certonly \
  --dns-cloudflare \
  --dns-cloudflare-credentials "$CF_INI" \
  --dns-cloudflare-propagation-seconds 30 \
  --agree-tos \
  --non-interactive \
  --keep-until-expiring \
  --cert-name "$DOMAIN" \
  -d "$DOMAIN" \
  -d "*.${DOMAIN}"

LIVE="/etc/letsencrypt/live/${DOMAIN}"
install -m 0644 "${LIVE}/fullchain.pem" "${TLS_DIR}/fullchain.pem"
install -m 0640 "${LIVE}/privkey.pem" "${TLS_DIR}/privkey.pem"

# Zero-downtime reload: SIGHUP reloads the in-process TLS context.
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_NAME"; then
  systemctl kill -s HUP "$SERVICE_NAME"
elif docker ps --format '{{.Names}}' | grep -qx cartaiv-mail; then
  docker kill -s HUP cartaiv-mail
fi

echo "wildcard certificate installed in ${TLS_DIR} and reload requested"
