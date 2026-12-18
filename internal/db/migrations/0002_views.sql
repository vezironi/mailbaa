-- Read-only lookup views. Postfix (sqlite tables) and Dovecot (sql passdb /
-- userdb) query only these views, never the base tables.

-- Hosted domains: active domains plus active aliases of active domains.
CREATE VIEW v_domains AS
SELECT d.name AS name FROM domains d WHERE d.active = 1
UNION ALL
SELECT da.alias_name FROM domain_aliases da
  JOIN domains d ON d.id = da.target_domain_id
  WHERE da.active = 1 AND d.active = 1;

-- Deliverable / login-capable mailboxes.
CREATE VIEW v_mailboxes AS
SELECT m.local_part || '@' || d.name AS address,
       d.name || '/' || m.local_part || '/' AS maildir,
       m.quota AS quota,
       m.password_hash AS password,
       d.name AS domain,
       m.local_part AS local_part
FROM mailboxes m JOIN domains d ON d.id = m.domain_id
WHERE m.active = 1 AND d.active = 1;

-- Postfix virtual_alias_maps. Postfix looks up "local@domain" and, failing
-- that, "@domain" (catch-all). Every active mailbox without its own alias row
-- maps to itself so a catch-all never swallows mail for real mailboxes.
-- Domain aliases map "local@alias" to "local@target" (resolved recursively by
-- Postfix) and "@alias" to the target's catch-all destinations. A forwarding
-- row whose source is a deactivated mailbox is ignored (no delivery, no
-- forwarding, no backscatter).
CREATE VIEW v_alias_map AS
SELECT a.source AS source, a.goto AS goto
FROM aliases a JOIN domains d ON d.id = a.domain_id
WHERE a.active = 1 AND d.active = 1
  AND NOT EXISTS (SELECT 1 FROM mailboxes m JOIN domains dm ON dm.id = m.domain_id
                  WHERE m.local_part || '@' || dm.name = a.source AND m.active = 0)
UNION ALL
SELECT mb.address, mb.address
FROM v_mailboxes mb
WHERE NOT EXISTS (SELECT 1 FROM aliases a WHERE a.source = mb.address AND a.active = 1)
UNION ALL
SELECT substr(a.source, 1, instr(a.source, '@')) || da.alias_name,
       CASE WHEN substr(a.source, 1, 1) = '@' THEN a.goto ELSE a.source END
FROM aliases a
  JOIN domains d ON d.id = a.domain_id
  JOIN domain_aliases da ON da.target_domain_id = d.id
WHERE a.active = 1 AND d.active = 1 AND da.active = 1
  AND NOT EXISTS (SELECT 1 FROM mailboxes m JOIN domains dm ON dm.id = m.domain_id
                  WHERE m.local_part || '@' || dm.name = a.source AND m.active = 0)
UNION ALL
SELECT mb.local_part || '@' || da.alias_name, mb.address
FROM v_mailboxes mb
  JOIN domains d ON d.name = mb.domain
  JOIN domain_aliases da ON da.target_domain_id = d.id
WHERE da.active = 1
  AND NOT EXISTS (SELECT 1 FROM aliases a WHERE a.source = mb.address AND a.active = 1);

-- Postfix smtpd_sender_login_maps: which login may send as an address.
-- A mailbox owns its own address (and its domain-alias forms); a plain alias
-- is owned by the local mailboxes in its goto list. Catch-alls and a
-- mailbox's own forwarding row grant nothing.
CREATE VIEW v_sender_login AS
SELECT mb.address AS address, mb.address AS owner
FROM v_mailboxes mb
UNION ALL
SELECT mb.local_part || '@' || da.alias_name, mb.address
FROM v_mailboxes mb
  JOIN domains d ON d.name = mb.domain
  JOIN domain_aliases da ON da.target_domain_id = d.id
WHERE da.active = 1
UNION ALL
SELECT a.source, mb.address
FROM aliases a
  JOIN domains d ON d.id = a.domain_id
  JOIN v_mailboxes mb ON instr(',' || a.goto || ',', ',' || mb.address || ',') > 0
WHERE a.active = 1 AND d.active = 1
  AND substr(a.source, 1, 1) <> '@'
  AND NOT EXISTS (SELECT 1 FROM mailboxes m2 JOIN domains d2 ON d2.id = m2.domain_id
                  WHERE m2.local_part || '@' || d2.name = a.source);
