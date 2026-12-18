# Screenshot runner for test/ui/screenshots.sh: Chromium plus fonts close
# to what the panel's system font stack picks on desktops (Noto Sans).
FROM debian:trixie-slim
RUN apt-get update \
	&& apt-get install -y --no-install-recommends chromium fonts-noto-core fontconfig ca-certificates wget \
	&& rm -rf /var/lib/apt/lists/*
