FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VF_CONFIG=/opt/cartaiv/config/production.cartaiv.json \
    VF_ENV=production \
    VF_MAIL_PRODUCTION=1

WORKDIR /opt/cartaiv

COPY mail/requirements.txt /tmp/mail-requirements.txt
RUN pip install --no-cache-dir -r /tmp/mail-requirements.txt

COPY core /opt/cartaiv/core
COPY genesis /opt/cartaiv/genesis
COPY identity /opt/cartaiv/identity
COPY vault /opt/cartaiv/vault
COPY pulse /opt/cartaiv/pulse
COPY sovereign /opt/cartaiv/sovereign
COPY treaty /opt/cartaiv/treaty
COPY mail /opt/cartaiv/mail
COPY config /opt/cartaiv/config
COPY clients /opt/cartaiv/clients

RUN useradd --system --home /var/lib/cartaiv --shell /usr/sbin/nologin cartaiv \
    && mkdir -p /var/lib/cartaiv /etc/cartaiv/tls /etc/cartaiv/secrets \
    && chown -R cartaiv:cartaiv /var/lib/cartaiv

USER cartaiv
EXPOSE 25 587 993 8787

ENV PYTHONPATH=/opt/cartaiv/core
CMD ["python3", "-m", "veltrix_federation_core"]
