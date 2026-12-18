# Controller/web UI only on loopback inside the container (never published).
bind_socket = "localhost:11334";
count = 1;
# Never let network clients make rspamd read local files (e.g. DKIM keys).
allow_file_and_shm_inputs = false;
