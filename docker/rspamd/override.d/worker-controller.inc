# Controller on the compose network (port 11334, never published) for spam
# and ham learning from Dovecot (IMAPSieve, docker/dovecot/sieve). Commands
# from secure_ip need no password (controller ruling R35): loopback (rspamc
# in this container) and Dovecot's fixed address only. Everyone else needs
# the password, which nobody knows: the Dockerfile appends password and
# enable_password hashes of random throwaway values at build time (the
# upstream default password is "q1").
# Note (defence in depth): rspamd has no per-command ACL, so secure_ip
# grants Dovecot's address every controller command (e.g. learning, stats,
# saving settings, fuzzy add/delete, cache and history reset), not only
# learn_spam/learn_ham. Only the rspamd-learn pipe program uses it; a
# compromised dovecot container could also poison or reset the Bayes data.
bind_socket = "*:11334";
secure_ip = ["127.0.0.1", "::1", "{= env.DOVECOT_IP|default('172.31.250.10') =}"];
