# Firewall checklist — CARTA IV mail

Run these checks **before** opening ports. Do not change rules that belong to
`medcore-caddy-1` / `getmedcore.com`.

## Observe current listeners

```bash
docker ps --format 'table {{.Names}}\t{{.Ports}}\t{{.Status}}'
ss -ltnp
```

Expected before mail deploy:

- `80/tcp` and `443/tcp` owned by the existing Caddy container
- `25`, `587`, `993` unused
- `8787` unused or already bound to localhost by this service

## Allow mail ports only

Open these TCP ports to the public internet:

- `25` inbound MX
- `587` submission
- `993` IMAPS

Keep these closed to the public internet:

- `80` / `443` — already served by `medcore-caddy-1`; do not add competing binds
- `8787` — HTTP/JMAP stays on localhost unless an operator later adds a reverse proxy

Example (`ufw`), only if UFW is already the host firewall:

```bash
sudo ufw status verbose
sudo ufw allow 25/tcp comment 'cartaiv inbound mx'
sudo ufw allow 587/tcp comment 'cartaiv submission'
sudo ufw allow 993/tcp comment 'cartaiv imaps'
sudo ufw status verbose
```

Do **not** run `ufw allow 80` or `ufw allow 443` as part of this mail deploy.

## Cloud security group

On the Tencent Cloud Lighthouse firewall, allow inbound TCP 25, 587, and 993.
Leave the existing 80/443 rules unchanged.

Outbound TCP 25 is blocked by default on this instance. Outbound delivery must
use the configured 587 or 465 relay. Allow outbound TCP 587 and 465 to that relay.

## After deploy

```bash
ss -ltnp | grep -E ':25|:587|:993|:8787|:80|:443'
curl -sS http://127.0.0.1:8787/v1/mail/health
curl -sSI https://getmedcore.com | head
```

`getmedcore.com` must still answer, and `medcore-caddy-1` must still be running.
