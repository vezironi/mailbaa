# Milter for Postfix (inet:rspamd:11332), scanning in-process.
bind_socket = "*:11332";
milter = yes;
timeout = 120s;
count = 1;
upstream "local" {
  default = yes;
  self_scan = yes;
}
# Never let network clients make rspamd read local files (e.g. DKIM keys).
allow_file_and_shm_inputs = false;
