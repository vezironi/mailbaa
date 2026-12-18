# syntax=docker/dockerfile:1
# Build context: docker/unbound.
FROM alpine:3
RUN apk add --no-cache unbound dns-root-hints drill \
 && mkdir -p /var/lib/unbound && chown unbound:unbound /var/lib/unbound
COPY --chmod=0644 unbound.conf /etc/unbound/unbound.conf
COPY --chmod=0755 entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
