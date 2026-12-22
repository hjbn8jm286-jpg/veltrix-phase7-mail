# CARTA IV mail — production deployment (Sprint 1)

This directory deploys the public mail server for `cartaiv.com` on the existing
host `43.131.245.138`.

**Host constraint:** `medcore-caddy-1` already serves `getmedcore.com` on TCP
80 and 443. This package never stops, rebuilds, reconfigures, or binds those
ports. HTTP/JMAP listens on `127.0.0.1:8787` only. Optional reverse-proxy
integration is documented in `CADDY_OPTIONAL.md` and must be applied by an
operator after explicit confirmation.

Outbound TCP 25 is blocked on this Lighthouse instance. External delivery uses
the configured 587/465 SMTP relay.

## Preflight (required)

```bash
docker ps --format 'table {{.Names}}\t{{.Ports}}\t{{.Status}}'
ss -ltnp | grep -E ':25|:80|:443|:587|:993|:8787' || true
```

Confirm:

- `medcore-caddy-1` is running and still owns 80/443.
- TCP 25, 587, and 993 are free (or already owned by this mail service).
- Do **not** proceed if 80/443 would need to be rebound.

## Layout

| File | Purpose |
|---|---|
| `docker-compose.yml` | Mail stack; publishes 25/587/993 and localhost 8787 only |
| `Dockerfile` | Runtime image |
| `cartaiv-mail.service` | systemd unit for a host install |
| `.env.example` | Non-secret environment template |
| `scripts/renew-wildcard-cert.sh` | Cloudflare DNS-01 wildcard issue/renew + reload |
| `scripts/backup.sh` | Backup `mail.sqlite3` and `mail-secure` |
| `FIREWALL.md` | Host firewall checklist |
| `CADDY_OPTIONAL.md` | Optional reverse-proxy notes; do not apply automatically |

## Secrets and config

1. Copy `deploy/.env.example` to `/etc/cartaiv/cartaiv.env` (mode `0600`).
2. Generate a strong operator token (`openssl rand -hex 32`) and set `VF_OPERATOR_TOKEN`.
3. Store the relay password in `/etc/cartaiv/secrets/relay.password` (mode `0600`).
4. Point `VF_MAIL_TLS_CERT` / `VF_MAIL_TLS_KEY` at the Let's Encrypt fullchain and privkey.
   Leave `VF_TLS_CERT` unset so `GET /v1/mail/health` stays HTTP on `127.0.0.1:8787`.
5. Never commit `.env`, PEM files, or relay passwords.

Production startup fails closed when:

- any `dev-*-token` or placeholder operator token is present
- TLS certificate or key files are missing or unreadable
- the outbound relay host is unset
- DNS mode is local-only

## Certificates (Cloudflare DNS-01)

Wildcard names: `cartaiv.com` and `*.cartaiv.com`.

Use a Cloudflare API token scoped to **Zone → DNS → Edit** for `cartaiv.com` only.
Store it in `/etc/cartaiv/secrets/cloudflare.ini` as documented in the renew script.

```bash
sudo ./deploy/scripts/renew-wildcard-cert.sh
```

Renewal writes new PEMs and sends `SIGHUP` to the mail process (or relies on the
in-process mtime watcher). Existing SMTP/IMAP sessions stay up; new handshakes
use the renewed chain.

Verify after issue:

```bash
openssl s_client -connect mail.cartaiv.com:993 -servername mail.cartaiv.com </dev/null
openssl s_client -connect mail.cartaiv.com:587 -starttls smtp -servername mail.cartaiv.com </dev/null
openssl s_client -connect mail.cartaiv.com:25 -starttls smtp -servername mail.cartaiv.com </dev/null
```

The presented SAN must include `cartaiv.com` and `*.cartaiv.com`.

## systemd

```bash
sudo cp deploy/cartaiv-mail.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cartaiv-mail
curl -sS http://127.0.0.1:8787/v1/mail/health
```

## Docker Compose

```bash
cd deploy
cp .env.example .env   # then edit; never commit .env
docker compose up -d
```

Compose uses host networking so the process can bind:

- `0.0.0.0:25` inbound MX
- `0.0.0.0:587` authenticated submission
- `0.0.0.0:993` IMAPS
- `127.0.0.1:8787` HTTP/JMAP

It does **not** bind 80 or 443.

## Ports

| Port | Role |
|---|---|
| 25 | Public inbound MX only. Unauthenticated relay to external recipients is `550 5.7.1`. Local recipient must exist. |
| 587 | Authenticated submission only. STARTTLS then SMTP AUTH. Envelope sender must match the authenticated mailbox. |
| 993 | IMAPS (implicit TLS). |
| 8787 | HTTP/JMAP on localhost. |

## DNS (Cloudflare, mail records DNS-only)

| Name | Type | Value |
|---|---|---|
| `mail.cartaiv.com` | A | `43.131.245.138` |
| `cartaiv.com` | MX | `10 mail.cartaiv.com` |
| `*.cartaiv.com` | MX | `10 mail.cartaiv.com` |
| `cartaiv.com` | TXT | SPF including the relay provider and `ip4:43.131.245.138`, ending in `-all` |
| `<selector>._domainkey.cartaiv.com` | TXT | DKIM public key returned by domain creation |
| `_dmarc.cartaiv.com` | TXT | `v=DMARC1; p=quarantine; rua=mailto:<report-address>` |
| PTR of `43.131.245.138` | PTR | `mail.cartaiv.com` |

## Health and logs

- Health: `GET http://127.0.0.1:8787/v1/mail/health`
- Logs must not contain message bodies, passwords, or private keys.

## Backup

```bash
sudo ./deploy/scripts/backup.sh /var/backups/cartaiv
```
