# Rspamd's own symbol timeouts go up to 15s.
task_timeout = 20s;

# Recursive DNSSEC-validating resolver on the compose network: public
# resolvers are blocked by most DNSBLs.
dns {
  nameserver = ["unbound:53"];
  timeout = 2s;
  retransmits = 2;
}
