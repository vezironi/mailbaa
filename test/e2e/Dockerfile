# Test-only client for the e2e script: talks to the stack over the compose
# network (no host ports needed).
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends swaks libnet-ssleay-perl libio-socket-ssl-perl curl openssl ca-certificates jq \
 && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
