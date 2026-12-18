# Rspamd's own symbol timeouts go up to 15s.
task_timeout = 20s;

# Recursive DNSSEC-validating resolver on the compose network: public
# resolvers are blocked by most DNSBLs.
dns {
  nameserver = ["unbound:53"];
  timeout = 2s;
  retransmits = 2;
}

# Map polling (upstream default 5min): the per-domain spam action comes
# from the panel as an HTTP map (rspamd.conf.override) and should apply
# within about a minute. Remote maps (maps.rspamd.com) send Expires of hours,
# which rspamd honours over this; local file maps are checked more often too.
map_watch_interval = 30s;
