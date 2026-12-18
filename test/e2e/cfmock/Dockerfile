# syntax=docker/dockerfile:1
# Test-only fake Cloudflare API for the e2e script (build context: this dir).
FROM golang:1.27-trixie AS build
WORKDIR /src
COPY main.go ./
RUN go mod init cfmock && CGO_ENABLED=0 go build -trimpath -o /out/cfmock .

FROM scratch
COPY --from=build /out/cfmock /cfmock
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/cfmock"]
