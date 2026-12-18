-- Brute-force guard (internal/guard): per bucket ("mail", "login", "api")
-- and client key (IPv4 address or IPv6 /64) the recent failures (unix
-- seconds, space separated; written at most once a minute per key), the
-- current or last block's end (unix seconds, 0 = never blocked), the
-- number of blocks in a row (doubles the next one) and the failure count
-- that triggered the block.
CREATE TABLE guard_ips (
  bucket        TEXT    NOT NULL,
  ip            TEXT    NOT NULL,
  failures      TEXT    NOT NULL DEFAULT '',
  blocked_until INTEGER NOT NULL DEFAULT 0,
  level         INTEGER NOT NULL DEFAULT 0,
  block_fails   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket, ip)
);
