# syntax=docker/dockerfile:1
# Build context: repository root.
FROM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mailbaa ./cmd/mailbaa

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 5001 mailbaa \
 && useradd -u 5002 -g 5001 -M -d /nonexistent -s /usr/sbin/nologin mailbaa
COPY --from=build /out/mailbaa /usr/local/lib/mailbaa/mailbaa
COPY --chmod=0755 docker/panel/mailbaa-wrapper.sh /usr/local/bin/mailbaa
COPY --chmod=0755 docker/panel/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
