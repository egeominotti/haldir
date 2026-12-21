# Zero-Dictionary Webshell & Probe Traps (`v0.2.17`) Design

**Date:** 2026-12-21  
**Status:** Approved & Implementing  
**Target Version:** `v0.2.17`

## Goal

Eliminate static webshell dictionary drift and catch arbitrary random-name PHP/script/backup scanners (`po55.php`, `pu9.php`, `gck.php`, `djpiukbf.php`, `apikey.php.suspected`, `/wp-content/uploads/2026/01/index.php`, `/cache/cache/cache/cache/cache.php`) in **both** `forward_auth` and `inline` deployments while preserving **0.00% false positives** on real customers, Googlebot/Bingbot, payment webhooks, and WordPress admins.

## Empirical Evidence (29,969 Production Requests)

Replayed against live Caddy + Haldir logs across `dmluxurybrands.com` and `modernist-shop.com`:

- **Layer 1 (Structural W^X + Path-Stutter + Backup/Quarantine/Hex Grammar)** caught 100% pure attackers (`apikey.php.suspected`, `apismtp.php.suspected`, `.env.production`, `.env.gz`, `/wp-admin/0x0.php`, `/wp-content/upgrade-temp-backup/plugins/about.php`, `/wp-content/uploads/2026/01/index.php`, `/wp-includes/assets/admin.php`, `/cache/cache/cache/cache/cache.php`, `/wp-admin/includes/includes/cache.php`, `/images/images/images/cache.php`, `/storage/media/media/cache.php`) with **0 false positives**.
- **Layer 2 (`ScriptProbeGuard`)** observed real shoppers/bots hitting **0** non-core `.php` scripts, real WordPress admins hitting **2–4** core `/wp-admin/*.php` scripts with `wordpress_logged_in_` cookies, and random-name webshell scanners hitting **7, 29, 53, 56** distinct non-core `.php` paths. Exempting core CMS scripts + authenticated `/wp-admin/` sessions with threshold `6` in a 120s window catches every random-name scanner with **0 false positives**.
- **Layer 3 (`NotFoundProbeFlood`)** tracks distinct upstream `404 Not Found` hits on high-signal script/backup/config/secret extensions in `inline` mode, so existing `200 OK` routes and broken product/image slugs never increment the counter.

## Architecture

1. **`crates/haldir-core/src/exploit_traps/structural.rs`** (`<= 220` lines, pure Sans-IO, zero heap allocation):
   - Called from `patterns.rs::matches_webshell_normalized` on lowercase, 3-pass percent-decoded path bytes.
   - **W^X directory violations**: executable extensions (`.php`, `.phtml`, `.phar`, `.php3..8`, `.phps`, `.asp`, `.aspx`, `.jsp`, `.jspx`, `.cgi`) inside strictly non-executable directories (`wp-content/{uploads,upgrade,upgrade-temp-backup,cache,languages,ai1wm-backups,backups,backup}`, `wp-includes/{assets,images,css,js,fonts}`, `wp-admin/{images,css,js}`, `storage/{logs,media,framework}`, or any `uploads/` directory segment).
   - **Path-stutter recursion**: adjacent identical directory segments (`seg[i] == seg[i+1]`, len `>= 2`) ending in an executable script extension.
   - **Quarantine/backup/dump/hex grammar**: `*.php.{suspected,bak,old,orig,save,swp,swo,dist,disabled,tmp,backup,txt}`, `*.php~`, `.env.<backup/env/archive>`, `.sql`/`.sql.{gz,bz2,zip,bak,xz}`/`.sqlite`/`.sqlite3`/`.db.gz`, and `0x<hex+>.php`.
2. **`crates/haldir-core/src/waf/script_probe.rs`** (`<= 250` lines, pure Sans-IO, O(1) bounded memory):
   - `ScriptProbeGuard` (`MAX_SCRIPT_PROBE_IPS = 8192`, `SCRIPT_PROBE_WINDOW_MS = 120_000`, fixed `[u64; 32]` hash slots per IP, zero per-IP heap strings).
   - `WafConfig.script_probe_threshold: u32` (default `6`, `0` disables, validated `<= 32`).
   - `WafFindingKind::ScriptProbeFlood` (`"script_probe_flood"`) & `WafFindingKind::NotFoundProbeFlood` (`"not_found_probe_flood"`).
   - `is_probeable_script_path(path, cookie_header)` (exempts core CMS scripts and `/wp-admin/` requests carrying a `wordpress_logged_in_` cookie).
   - `is_inline_404_probe_path(path)` (matches only high-signal script/config/backup/secret extensions on real upstream `404`).
   - 17th Kani CBMC proof in `crates/haldir-core/src/waf/kani_proofs.rs` proving zero-panic/overflow, `threshold == 0` no-op, capacity bound `<= 8192`, and core-script/admin exemption invariants.
3. **`crates/haldir-http/src/{waf_enforce.rs, zero_rule_waf.rs, discovery_bait.rs, state.rs, listener.rs}`**:
   - Extract `apply_waf_finding` + inline 404 probe enforcement + NAT session escalation hook into `waf_enforce.rs` to keep every file well under the 300-line invariant.
   - Lock ordering preserved: `waf_script_probe_guard` / `waf_not_found_probe_guard` mutexes are always dropped BEFORE acquiring `BanTable::write_mu`.
   - IPv6 `/64` prefix keying when `enforce.ipv6_prefix_ban_len > 0` closes privacy-address rotation against probe counters as well.
4. **Production Rollout**:
   - Upgrade `dmluxurybrands-com` and `modernist-shop-com` to `v0.2.17`.
   - Promote `[waf] mode = "detect"` -> `"tarpit"` on both hosts while preserving `0640 root:haldir` config permissions and zero-loss ban/counter persistence.
