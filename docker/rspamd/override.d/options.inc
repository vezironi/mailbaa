# override.d (not local.d): local.d merges arrays, which would keep the
# RFC1918 defaults. Only loopback is "local": the RFC1918 default includes the
# Docker gateway (172.x.0.1), the apparent source of every connection the
# userland proxy carries (IPv6 clients, hairpin, rootless Docker); with
# sign_local that would DKIM-sign and ARC-seal spoofed inbound mail.
local_addrs = ["127.0.0.0/8", "::1"];
