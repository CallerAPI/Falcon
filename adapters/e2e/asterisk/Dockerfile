# Real Asterisk for the adapter test. Alpine's package, the AGI's Python, and pip for the ARI app.
FROM alpine:3.20
RUN apk add --no-cache asterisk python3 py3-pip \
  && rm -f /etc/asterisk/*.conf \
  && mkdir -p /var/lib/asterisk/agi-bin /var/spool/asterisk /var/log/asterisk /var/run/asterisk
COPY asterisk.conf modules.conf logger.conf pjsip.conf rtp.conf http.conf ari.conf extensions.conf /etc/asterisk/
CMD ["asterisk", "-f", "-vvv"]
