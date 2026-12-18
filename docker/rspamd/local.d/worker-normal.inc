# The proxy scans in-process (self_scan); one normal worker keeps RAM low.
bind_socket = "localhost:11333";
count = 1;
# Never let network clients make rspamd read local files (e.g. DKIM keys).
allow_file_and_shm_inputs = false;
