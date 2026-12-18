-- Hourly send limit (internal/policy): recipients counted per SASL login
-- and minute (unix seconds / 60) at Postfix END-OF-DATA. Rows older than
-- the one-hour window are deleted when the counters are flushed; the panel
-- loads the last hour at start.
CREATE TABLE send_counts (
  login  TEXT    NOT NULL,
  minute INTEGER NOT NULL,
  count  INTEGER NOT NULL,
  PRIMARY KEY (login, minute)
);
