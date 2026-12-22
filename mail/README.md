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
