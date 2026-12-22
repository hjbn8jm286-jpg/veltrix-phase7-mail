# Optional reverse-proxy integration

HTTP/JMAP for CARTA IV listens on `127.0.0.1:8787`. Ports 80 and 443 on
`43.131.245.138` are already used by `medcore-caddy-1` for `getmedcore.com`.

This repository does **not** modify Caddy, reload Caddy, or publish 80/443.

If an operator later wants `https://mail.cartaiv.com` on 443, that is a separate
change that requires explicit confirmation and a Caddy site block owned by the
operator. Until then, clients should use:

- SMTP submission: `mail.cartaiv.com:587` with STARTTLS
- IMAPS: `mail.cartaiv.com:993`
- HTTP/JMAP: SSH tunnel or a later confirmed reverse proxy to `127.0.0.1:8787`

Example site block (**do not apply from this deploy package**):

```
mail.cartaiv.com {
    reverse_proxy 127.0.0.1:8787
}
```

Applying that block is outside Sprint 1 automation and must not interrupt
`getmedcore.com`.
