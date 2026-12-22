# mail — V-Mail / CARTA IV

Phase 7 mail core: SMTP, IMAP, JMAP, SPF/DKIM/DMARC, and Federation HPKE fusion.

## Runtime modes

- **Development / tests:** `mail.dns_mode=local`, `DomainTlsManager` self-signed
  certificates, combined SMTP listener. Isolated `LocalDnsRegistry` only.
- **Production (`cartaiv.com`):** public MX via `dnspython`, outbound delivery
  through a 587/465 SMTP relay, externally managed Let's Encrypt PEMs, split
  listeners on 25 (inbound MX) and 587 (submission), IMAPS on 993.

See `deploy/README.md` for the production package. HTTP/JMAP binds localhost
and must not occupy TCP 80/443 on the shared host.

## Security labels

Standard internet mail is `STANDARD TLS` or `STANDARD CLEAR`. Federation HPKE
mail is `FEDERATION HPKE E2EE` only when the endpoint supplies a sealed envelope.

## AURUM IV Letter pair subdomains

`POST /v1/mail/domains/pair` provisions `<pair>.cartaiv.com` (or another parent)
and registers exactly two authorized peer addresses. Delivery on a pair
subdomain is peer-only: any other sender or recipient is rejected before store
or queue. Pair Letters require an endpoint-sealed HPKE envelope and are labeled
`FEDERATION HPKE E2EE` with a D3 durable receipt. Standard `@cartaiv.com`
accounts keep normal Gmail/Outlook interoperability.

Unbind with `DELETE /v1/mail/domains/pair/{pair_domain}` (optional `purge=true`).
Unbind immediately blocks further pair send/receive and writes a `mail_audit`
record. Stored Letters are retained unless purge is requested.
