-- PW Sentinel: complete database schema (MariaDB 10.5+ / MySQL 8).
--
-- One file, safe to re-run (IF NOT EXISTS everywhere). Load it into an empty database:
--
--     mariadb -u sentinel -p sentinel < hub/schema/schema.sql
--
-- The code fails soft when a table is missing: a page whose tables are absent answers "database
-- schema is out of date (reload hub/schema/schema.sql)". Each section below is labelled with the
-- step number of the owner's original migration, for cross-reference only.

SET NAMES utf8mb4;

-- ---------------------------------------------------------------- core: request log, blocklist, rollups

CREATE TABLE IF NOT EXISTS sec_events (
  id       BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ts       DATETIME(3)   NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  ip       VARBINARY(16) NULL,
  ip_str   VARCHAR(45)   NULL,
  country  CHAR(2)       NULL,
  city     VARCHAR(64)   NULL,                 -- 030: edge visitor-location headers, when the CDN sends them
  region   VARCHAR(64)   NULL,
  lat      DECIMAL(7,4)  NULL,
  lon      DECIMAL(7,4)  NULL,
  cf_ray   VARCHAR(32)   NULL,
  method   VARCHAR(8)    NULL,
  host     VARCHAR(128)  NULL,
  uri      VARCHAR(512)  NULL,
  qs       VARCHAR(768)  NULL,
  referer  VARCHAR(512)  NULL,
  ua       VARCHAR(512)  NULL,
  status   SMALLINT      NULL,
  dur_ms   INT           NULL,
  score    TINYINT UNSIGNED NOT NULL DEFAULT 0,
  flags    VARCHAR(255)  NULL,
  sid      VARCHAR(64)   NULL,
  fp       CHAR(12)      NULL,                 -- 035: request-header fingerprint
  site_id  SMALLINT UNSIGNED NULL DEFAULT NULL,  -- 088: the gate site this request belongs to (NULL = this hub's own traffic)
  PRIMARY KEY (id),
  KEY k_ts (ts),
  KEY ix_sec_events_ip_ts (ip_str, ts),
  KEY k_fp_ts (fp, ts),
  KEY k_score_ts (score, ts),
  KEY k_site_ts (site_id, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sec_blocklist (
  ip_str      VARCHAR(45)  NOT NULL,
  site_id     SMALLINT UNSIGNED NOT NULL DEFAULT 1,       -- 043
  scope       ENUM('all','site') NOT NULL DEFAULT 'all',  -- 043
  mode        ENUM('challenge','block','tarpit') NOT NULL DEFAULT 'block',
  reason      VARCHAR(190) NULL,
  added       DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  expires     DATETIME(3)  NULL,                          -- NULL = permanent
  hits        INT UNSIGNED NOT NULL DEFAULT 0,
  reported_at DATETIME     NULL,                          -- 046: reported to AbuseIPDB
  PRIMARY KEY (ip_str),
  KEY k_expires (expires),
  KEY k_scope_site (scope, site_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sec_ip_daily (
  day        DATE         NOT NULL,
  ip_str     VARCHAR(45)  NOT NULL,
  hits       INT UNSIGNED NOT NULL DEFAULT 0,
  errs       INT UNSIGNED NOT NULL DEFAULT 0,
  flagged    INT UNSIGNED NOT NULL DEFAULT 0,
  max_score  TINYINT UNSIGNED NOT NULL DEFAULT 0,
  country    CHAR(2)      NULL,
  first_seen DATETIME(3)  NULL,
  last_seen  DATETIME(3)  NULL,
  PRIMARY KEY (day, ip_str),
  KEY k_ip_day (ip_str, day),
  KEY k_day_score (day, max_score)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sec_cf_rule (
  ip_str   VARCHAR(45) NOT NULL,
  rule_id  VARCHAR(64) NOT NULL,              -- the CDN's IP access rule id (edge push)
  created  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (ip_str)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Optional analyst tables: the dashboard shows an analyst's daily brief and its block / watch
-- recommendations when something writes them. Nothing in this repository does; they stay empty.
CREATE TABLE IF NOT EXISTS sec_ai_brief (
  day      DATE        NOT NULL,
  created  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  model    VARCHAR(80) NULL,
  brief    MEDIUMTEXT  NOT NULL,
  actions  MEDIUMTEXT  NULL,
  PRIMARY KEY (day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sec_ai_action (
  id         INT UNSIGNED NOT NULL AUTO_INCREMENT,
  day        DATE         NOT NULL,
  ip_str     VARCHAR(45)  NOT NULL,
  country    CHAR(2)      NULL,
  action     ENUM('block','watch','tarpit','clear') NOT NULL,
  confidence TINYINT UNSIGNED NOT NULL DEFAULT 0,
  score      SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  hits       INT UNSIGNED NOT NULL DEFAULT 0,
  reason     VARCHAR(500) NULL,
  report     MEDIUMTEXT   NULL,
  status     ENUM('pending','applied','dismissed','reverted') NOT NULL DEFAULT 'pending',
  created    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  decided    DATETIME(3)  NULL,
  decided_by VARCHAR(40)  NULL,
  PRIMARY KEY (id),
  UNIQUE KEY u_day_ip (day, ip_str),
  KEY k_status (status, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Today's dashboard views (the server-local day, the same clock NOW(3) writes sec_events.ts with).
CREATE OR REPLACE VIEW sec_v_summary_today AS
  SELECT COUNT(*) AS requests,
         COUNT(DISTINCT ip_str) AS unique_ips,
         SUM(score > 0 OR (flags IS NOT NULL AND flags <> '')) AS flagged,
         SUM(status >= 400) AS errors,
         ROUND(AVG(NULLIF(score, 0)), 1) AS avg_hostile_score,
         MAX(score) AS max_score
    FROM sec_events WHERE ts >= CURRENT_DATE();

CREATE OR REPLACE VIEW sec_v_top_ips_today AS
  SELECT ip_str, MAX(country) AS country, COUNT(*) AS hits, SUM(status >= 400) AS errs,
         SUM(score > 0 OR (flags IS NOT NULL AND flags <> '')) AS flagged, MAX(score) AS max_score,
         MIN(ts) AS first_seen, MAX(ts) AS last_seen
    FROM sec_events WHERE ts >= CURRENT_DATE() AND ip_str IS NOT NULL
   GROUP BY ip_str
   ORDER BY max_score DESC, flagged DESC, hits DESC;

CREATE OR REPLACE VIEW sec_v_country_today AS
  SELECT country, COUNT(*) AS hits, COUNT(DISTINCT ip_str) AS ips, MAX(score) AS max_score, SUM(score > 0) AS flagged
    FROM sec_events WHERE ts >= CURRENT_DATE()
   GROUP BY country
   ORDER BY flagged DESC, hits DESC;

CREATE OR REPLACE VIEW sec_v_hot_paths_today AS
  SELECT uri, COUNT(*) AS hits, COUNT(DISTINCT ip_str) AS ips, MAX(score) AS max_score, SUM(status >= 400) AS errs
    FROM sec_events WHERE ts >= CURRENT_DATE()
   GROUP BY uri
   ORDER BY max_score DESC, hits DESC;

-- ---------------------------------------------------------------- 033: IP intel cache

CREATE TABLE IF NOT EXISTS sec_ip_intel (
  ip_str         VARCHAR(45)  NOT NULL,
  gn_noise       TINYINT      NOT NULL DEFAULT 0,   -- seen mass-scanning the internet
  gn_riot        TINYINT      NOT NULL DEFAULT 0,   -- known-benign common service
  gn_class       VARCHAR(24)  NULL,                 -- benign | malicious | unknown | unobserved
  gn_name        VARCHAR(120) NULL,
  gn_link        VARCHAR(255) NULL,
  gn_last_seen   DATE         NULL,
  gn_checked_at  DATETIME     NULL,
  asn            INT UNSIGNED NULL,
  as_org         VARCHAR(160) NULL,
  is_datacenter  TINYINT      NULL,                 -- 1 = hosting / datacenter ASN
  asn_checked_at DATETIME     NULL,
  PRIMARY KEY (ip_str),
  KEY k_gn_checked  (gn_checked_at),
  KEY k_asn_checked (asn_checked_at),
  KEY k_dc          (is_datacenter)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------- 034: optional analytics overlay (humans vs machines)

CREATE TABLE IF NOT EXISTS sec_ga_daily (
  day              DATE         NOT NULL,
  country          CHAR(2)      NOT NULL DEFAULT '',   -- '' = day total
  sessions         INT UNSIGNED NOT NULL DEFAULT 0,
  active_users     INT UNSIGNED NOT NULL DEFAULT 0,
  new_users        INT UNSIGNED NOT NULL DEFAULT 0,
  engaged_sessions INT UNSIGNED NOT NULL DEFAULT 0,
  page_views       INT UNSIGNED NOT NULL DEFAULT 0,
  updated_at       DATETIME     NOT NULL,
  PRIMARY KEY (day, country),
  KEY k_day (day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------- 043 / 044 / 048: hub, multi-site, honeypot sites

CREATE TABLE IF NOT EXISTS sec_sites (
  id            SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
  slug          VARCHAR(40)  NOT NULL,
  name          VARCHAR(120) NOT NULL,
  hosts         VARCHAR(255) NULL,
  status        ENUM('active','paused','revoked') NOT NULL DEFAULT 'active',
  kind          ENUM('site','honeypot') NOT NULL DEFAULT 'site',
  enforce       TINYINT(1)   NOT NULL DEFAULT 0,  -- hub-side switch; the agent must ALSO be in enforce mode
  inherit_fleet TINYINT(1)   NOT NULL DEFAULT 1,  -- receive scope='all' blocks decided elsewhere
  store_qs      TINYINT(1)   NOT NULL DEFAULT 0,  -- keep query strings (scored either way)
  key_prefix    VARCHAR(20)  NULL,
  key_hash      CHAR(64)     NULL,                -- sha256(full key); the key itself is never stored
  key_created   DATETIME     NULL,
  enrol_hash    CHAR(64)     NULL,
  enrol_expires DATETIME     NULL,
  enrol_used    DATETIME     NULL,
  install_note  VARCHAR(255) NULL,
  created       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen     DATETIME(3)  NULL,
  last_ip       VARCHAR(45)  NULL,
  agent_ver     VARCHAR(20)  NULL,
  agent_mode    VARCHAR(10)  NULL,
  agent_php     VARCHAR(20)  NULL,
  policy_rev    CHAR(16)     NULL,
  events_total  BIGINT UNSIGNED NOT NULL DEFAULT 0,
  notes         VARCHAR(500) NULL,
  gate          TINYINT(1)   NOT NULL DEFAULT 0,  -- 088: gate site, fed by this server's own gate (no agent, no key)
  PRIMARY KEY (id),
  UNIQUE KEY u_slug (slug),
  UNIQUE KEY u_key_prefix (key_prefix)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Site 1 is the hub itself (logged natively by includes/sec/seclog.php); blocklist scope needs it.
INSERT INTO sec_sites (id, slug, name, hosts, status, enforce, inherit_fleet, store_qs, notes)
SELECT 1, 'hub', 'this hub', NULL, 'active', 0, 1, 1, 'The hub itself, logged by includes/sec/seclog.php.'
  FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM sec_sites WHERE id = 1);

CREATE TABLE IF NOT EXISTS sec_site_events (
  id       BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  site_id  SMALLINT UNSIGNED NOT NULL,
  ts       DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  cts      DATETIME(3)  NULL,
  ip       VARBINARY(16) NULL,
  ip_str   VARCHAR(45)  NULL,
  country  CHAR(2)      NULL,
  method   VARCHAR(8)   NULL,
  host     VARCHAR(128) NULL,
  uri      VARCHAR(512) NULL,
  qs       VARCHAR(768) NULL,
  referer  VARCHAR(512) NULL,
  ua       VARCHAR(512) NULL,
  fp       CHAR(12)     NULL,
  status   SMALLINT     NULL,
  dur_ms   INT          NULL,
  score    TINYINT UNSIGNED NOT NULL DEFAULT 0,
  flags    VARCHAR(255) NULL,
  PRIMARY KEY (id),
  KEY k_site_ts    (site_id, ts),
  KEY k_site_ip_ts (site_id, ip_str, ts),
  KEY k_site_score (site_id, score, ts),
  KEY k_site_fp    (site_id, fp, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_site_audit (
  id      INT UNSIGNED NOT NULL AUTO_INCREMENT,
  ts      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  site_id SMALLINT UNSIGNED NOT NULL,
  actor   VARCHAR(40)  NOT NULL,
  action  VARCHAR(40)  NOT NULL,
  detail  VARCHAR(500) NULL,
  PRIMARY KEY (id),
  KEY k_site_ts (site_id, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_honey (
  id        BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ts        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  site_id   SMALLINT UNSIGNED NOT NULL,
  ip_str    VARCHAR(45)  NULL,
  country   CHAR(2)      NULL,
  fp        CHAR(12)     NULL,
  method    VARCHAR(8)   NULL,
  host      VARCHAR(128) NULL,
  uri       VARCHAR(512) NULL,
  qs        VARCHAR(768) NULL,
  ua        VARCHAR(512) NULL,
  bait      VARCHAR(40)  NULL,            -- the path family the honeypot page classified the request into
  fields    VARCHAR(255) NULL,            -- form / JSON field NAMES a POST carried (never values)
  body_len  INT UNSIGNED NULL,
  headers   VARCHAR(1024) NULL,
  blocked   TINYINT(1)   NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  KEY k_ts (ts),
  KEY k_ip_ts (ip_str, ts),
  KEY k_bait (bait, ts),
  KEY k_site_ts (site_id, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------- 046: threat feeds, trusted networks

CREATE TABLE IF NOT EXISTS sec_feed (
  name        VARCHAR(24)  NOT NULL,
  url         VARCHAR(255) NULL,
  status      VARCHAR(16)  NOT NULL DEFAULT 'never',   -- never | ok | error | skipped
  note        VARCHAR(255) NULL,
  entries     INT UNSIGNED NOT NULL DEFAULT 0,
  last_fetch  DATETIME     NULL,
  last_ok     DATETIME     NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_feed_ip (
  id        INT UNSIGNED NOT NULL AUTO_INCREMENT,
  feed      VARCHAR(24)   NOT NULL,
  fam       TINYINT UNSIGNED NOT NULL,        -- 4 or 6
  ip_start  VARBINARY(16) NOT NULL,
  ip_end    VARBINARY(16) NOT NULL,
  cidr      VARCHAR(50)   NOT NULL,
  note      VARCHAR(120)  NULL,
  refreshed DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY k_lookup (fam, ip_start, ip_end),
  KEY k_feed (feed)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_trusted (
  cidr     VARCHAR(64)  NOT NULL,
  label    VARCHAR(120) NULL,
  added    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  added_by VARCHAR(40)  NULL,
  PRIMARY KEY (cidr)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------- 047: proof-of-work challenge, runtime settings

CREATE TABLE IF NOT EXISTS sec_challenge (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ts         DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  ip_str     VARCHAR(45)  NULL,
  country    CHAR(2)      NULL,
  fp         CHAR(12)     NULL,
  uri        VARCHAR(512) NULL,
  ua         VARCHAR(512) NULL,
  prior      SMALLINT     NOT NULL DEFAULT 0,
  why        VARCHAR(120) NULL,
  difficulty TINYINT UNSIGNED NOT NULL DEFAULT 16,
  solved_at  DATETIME(3)  NULL,
  solve_ms   INT UNSIGNED NULL,
  result     ENUM('issued','solved','failed','expired') NOT NULL DEFAULT 'issued',
  PRIMARY KEY (id),
  KEY k_ts (ts),
  KEY k_ip_ts (ip_str, ts),
  KEY k_result (result, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_settings (
  k          VARCHAR(64)  NOT NULL,
  v          TEXT         NOT NULL,
  updated    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_by VARCHAR(40)  NULL,
  PRIMARY KEY (k)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------- 051-090: device fleet

CREATE TABLE IF NOT EXISTS sec_fleet_devices (
  id               SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
  name             VARCHAR(80)   NOT NULL,
  model            VARCHAR(120)  NULL,
  platform         VARCHAR(16)   NULL,            -- 059: windows | linux | macos | ios | android
  os_ver           VARCHAR(80)   NULL,
  android          VARCHAR(20)   NULL,
  patch            VARCHAR(20)   NULL,
  app_ver          VARCHAR(20)   NULL,
  app_code         INT UNSIGNED  NULL,            -- 052
  key_prefix       VARCHAR(24)   NULL,
  key_hash         CHAR(64)      NULL,
  key_created      DATETIME      NULL,
  status           ENUM('active','paused','revoked') NOT NULL DEFAULT 'active',
  mode             ENUM('monitor','enforce') NOT NULL DEFAULT 'monitor',   -- 062: new devices start in monitor
  auto_enforce     TINYINT(1)    NOT NULL DEFAULT 1,
  trust            ENUM('trusted','member','guest','quarantine') NULL DEFAULT NULL,   -- 068
  trust_applied    VARCHAR(16)   NULL DEFAULT NULL,
  trust_applied_at DATETIME      NULL DEFAULT NULL,
  trust_note       VARCHAR(160)  NULL DEFAULT NULL,
  enforced_at      DATETIME      NULL,
  created          DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen        DATETIME(3)   NULL,
  last_ip          VARCHAR(45)   NULL,
  guard_on         TINYINT(1)    NOT NULL DEFAULT 0,
  battery          TINYINT UNSIGNED NULL,
  charging         TINYINT(1)    NULL,
  net_json         TEXT          NULL,
  posture_json     TEXT          NULL,
  guard_json       TEXT          NULL,
  policy_json      TEXT          NULL,            -- 059: per-device policy overrides
  policy_state     TEXT          NULL,
  loc_lat          DECIMAL(9,6)  NULL,
  loc_lon          DECIMAL(9,6)  NULL,
  loc_acc          SMALLINT UNSIGNED NULL,
  loc_at           DATETIME      NULL,
  apps_count       SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  events_total     BIGINT UNSIGNED NOT NULL DEFAULT 0,
  rules_rev        CHAR(16)      NULL,
  ai_auto          TINYINT(1)    NOT NULL DEFAULT 0,   -- 054
  vpn_node         VARCHAR(64)   NULL DEFAULT NULL,    -- 057: the device's node name on the VPN
  vpn_node_id      BIGINT UNSIGNED NULL DEFAULT NULL,  -- 087: the node's id (names repeat: one phone model, one hostname)
  hs_user          INT UNSIGNED  NULL,                 -- 064: the VPN user it belongs to
  invite_id        INT UNSIGNED  NULL,
  push_key         VARBINARY(512) NULL,                -- 066
  push_key_at      DATETIME      NULL,
  notes            VARCHAR(500)  NULL,
  PRIMARY KEY (id),
  UNIQUE KEY u_prefix (key_prefix),
  UNIQUE KEY uq_sec_fleet_devices_vpn_node_id (vpn_node_id),   -- one node, one card (NULLs don't collide)
  KEY idx_sec_fleet_devices_vpn_node (vpn_node)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 090: the networks an enrolled device has checked in from (IPv6 /64, IPv4 /32), noted on each
-- authenticated hub/device.php check-in. Blocking refuses a network an active device used recently,
-- so a phone whose carrier moves it to a new /64 every few days is never blocked by its own hub.
CREATE TABLE IF NOT EXISTS sec_dev_net (
  device_id  SMALLINT UNSIGNED NOT NULL,
  net        VARCHAR(64)  NOT NULL,              -- '2001:db8:1:2::/64' or '192.0.2.10/32'
  first_seen DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  hits       INT UNSIGNED NOT NULL DEFAULT 1,
  PRIMARY KEY (device_id, net),
  KEY k_net_seen (net, last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_device_events (
  id        BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  device_id SMALLINT UNSIGNED NOT NULL,
  ts        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  cts       DATETIME(3)  NULL,
  kind      VARCHAR(10)  NOT NULL,          -- dns | block | posture | net | app | loc | guard
  app       VARCHAR(128) NULL,
  domain    VARCHAR(253) NULL,
  dst       VARCHAR(45)  NULL,
  action    VARCHAR(10)  NULL,              -- allow | block | feed | app | rule | audit
  n         INT UNSIGNED NOT NULL DEFAULT 1,
  why       VARCHAR(120) NULL,
  detail    VARCHAR(512) NULL,
  PRIMARY KEY (id),
  KEY k_dev_ts (device_id, ts),
  KEY k_dev_kind_ts (device_id, kind, ts),
  KEY k_dev_app (device_id, app),
  KEY k_domain (domain(64))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_device_apps (
  device_id     SMALLINT UNSIGNED NOT NULL,
  pkg           VARCHAR(128) NOT NULL,
  label         VARCHAR(120) NULL,
  ver           VARCHAR(60)  NULL,
  installer     VARCHAR(80)  NULL,
  sys           TINYINT(1)   NOT NULL DEFAULT 0,
  first_install DATETIME     NULL,
  last_update   DATETIME     NULL,
  lookups       INT UNSIGNED NOT NULL DEFAULT 0,
  blocked       INT UNSIGNED NOT NULL DEFAULT 0,
  seen          DATETIME     NULL,
  removed       DATETIME     NULL,
  PRIMARY KEY (device_id, pkg),
  KEY k_installer (device_id, installer)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_device_rules (
  id        INT UNSIGNED NOT NULL AUTO_INCREMENT,
  device_id SMALLINT UNSIGNED NOT NULL DEFAULT 0,   -- 0 = every device
  kind      ENUM('domain','app') NOT NULL,
  value     VARCHAR(253) NOT NULL,
  why       VARCHAR(120) NULL,
  added     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  added_by  VARCHAR(40) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY u_rule (device_id, kind, value)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_device_rf (
  device_id  SMALLINT UNSIGNED NOT NULL,
  kind       ENUM('wifi','bt','nfc') NOT NULL,
  ident      VARCHAR(64)  NOT NULL,
  label      VARCHAR(128) NULL,
  rssi       SMALLINT     NULL,
  channel    SMALLINT UNSIGNED NULL,
  freq       INT UNSIGNED NULL,
  extra      VARCHAR(160) NULL,
  vendor     VARCHAR(80)  NULL,
  source     ENUM('manual','auto') NOT NULL DEFAULT 'manual',
  lat        DECIMAL(9,6) NULL,
  lon        DECIMAL(9,6) NULL,
  acc        SMALLINT UNSIGNED NULL,
  first_seen DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  hits       INT UNSIGNED NOT NULL DEFAULT 1,
  PRIMARY KEY (device_id, kind, ident),
  KEY k_dev_kind (device_id, kind, last_seen),
  KEY k_dev_loc (device_id, lat, lon)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_device_ai_action (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  device_id  SMALLINT UNSIGNED NOT NULL,
  created    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  kind       ENUM('domain','app') NOT NULL,
  target     VARCHAR(253) NOT NULL,
  reason     VARCHAR(255) NULL,
  severity   TINYINT UNSIGNED NOT NULL DEFAULT 1,
  status     ENUM('pending','applied','dismissed') NOT NULL DEFAULT 'pending',
  decided    DATETIME(3)  NULL,
  decided_by VARCHAR(40)  NULL,
  PRIMARY KEY (id),
  UNIQUE KEY u_rec (device_id, kind, target),
  KEY k_dev_status (device_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_device_invites (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
  code_prefix VARCHAR(24)  NOT NULL,
  code_hash   CHAR(64)     NOT NULL,
  label       VARCHAR(80)  NOT NULL,
  hs_user     INT UNSIGNED NULL,
  trust       ENUM('trusted','member','guest') NOT NULL DEFAULT 'member',
  uses_left   INT          NOT NULL DEFAULT 2,
  mints       INT          NOT NULL DEFAULT 0,
  expires_at  DATETIME     NOT NULL,
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used   DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY code_prefix (code_prefix)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sec_crew (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
  name        VARCHAR(80)  NOT NULL,
  hs_user     INT UNSIGNED NOT NULL,
  key_prefix  VARCHAR(24)  NOT NULL,
  key_hash    CHAR(64)     NOT NULL,
  status      ENUM('active','revoked') NOT NULL DEFAULT 'active',
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used   DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY key_prefix (key_prefix)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------- 061: geographic rules

CREATE TABLE IF NOT EXISTS sec_geo_rules (
  id         INT UNSIGNED    NOT NULL AUTO_INCREMENT,
  scope      ENUM('global','continent','country','region','city','area') NOT NULL,
  code       VARCHAR(64)     NULL,
  lat        DECIMAL(8,5)    NULL,
  lon        DECIMAL(9,5)    NULL,
  radius_m   INT UNSIGNED    NULL,
  action     ENUM('allow','block','tarpit','watch') NOT NULL DEFAULT 'watch',
  label      VARCHAR(120)    NULL,
  note       VARCHAR(190)    NULL,
  enabled    TINYINT(1)      NOT NULL DEFAULT 1,
  hits       BIGINT UNSIGNED NOT NULL DEFAULT 0,
  last_hit   DATETIME(3)     NULL,
  created    DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  created_by VARCHAR(40)     NULL,
  PRIMARY KEY (id),
  KEY k_scope (enabled, scope),
  KEY k_code  (scope, code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
