# Recursive DNSSEC-validating resolver on the compose network: public
# resolvers are blocked by most DNSBLs.
dns {
  nameserver = ["unbound:53"];
  timeout = 2s;
  retransmits = 2;
}
