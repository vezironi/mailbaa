# syntax=docker/dockerfile:1
# Test-only SMTP relay sink for the e2e script (build context: this dir).
FROM golang:1.27-trixie AS build
WORKDIR /src
COPY main.go ./
RUN go mod init smtpsink && CGO_ENABLED=0 go build -trimpath -o /out/smtpsink .

FROM scratch
COPY --from=build /out/smtpsink /smtpsink
USER 65534:65534
EXPOSE 587 8025
ENTRYPOINT ["/smtpsink"]
