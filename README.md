<p align="center">
  <img src="assets/haldir-logo.svg" alt="Haldir. Trap AI agents. Drop wire-speed." width="720">
</p>

> **How do you tell an AI agent from a scanner? Hide an instruction in a comment and see who obeys.**
>
> **Haldir then sends it into a maze of fake pages that never ends. No LLM behind it.**
>
> **90 requests in, about 270 links left to explore. None are real.**

Self-hosted Rust active-deception proxy and perimeter honeypot (`HTTP`, `MCP`, `VLM`, `SSH`, Linux `XDP`, `Tetragon`). Traditional WAFs (Cloudflare, ModSecurity, AWS WAF) still defend against 2018 regex scanners — autonomous AI pentesting agents (Artex, Shannon, XBOW, Claude/Codex pentest loops) walk right past them. Haldir is a **zero-LLM (defender-side), strictly passive-legal, stack-agnostic defense-in-depth layer** that complements patching and edge WAFs: it combines canary-seeded decoy poisoning with deterministic zero-LLM Cognitive Goal-Sinks to drain attacker token budgets and poison their reports. In the recorded benchmark none of 150 benign requests was taken for an attack ([what that proves, and what not](https://egeominotti.github.io/haldir/docs/benchmarks/#false-positives)).

**[Documentation →](https://egeominotti.github.io/haldir/)** · **[Releases](https://github.com/egeominotti/haldir/releases/latest)** · **[Benchmarks & Proofs](https://egeominotti.github.io/haldir/#benchmarks)** · **[Security](SECURITY.md)**

![haldir top --demo: who touched a trap, why each one was stopped, all bans and the totals](assets/haldir-demo.gif)

## Strictly Stack-Agnostic

Haldir protects **any** HTTP, SSH, or TCP backend equally — **Bun / Node / Elysia / Next.js, Python / Django / FastAPI, Go, Rust, Ruby / Rails, Java / Spring, .NET, PHP / Laravel / WordPress, and static/SPA origins**. Core detection, traps, Cognitive Goal-Sinks, and enforcement are completely framework-independent; CMS and API presets (`--profile`) are strictly optional opt-in templates, never core coupling.

Highlights of the **`v0.3.5`** stack-agnostic red-team hardening:

- **Native IPv6 `/128` immediate lock:** First confirmed hard-canary hit from a native IPv6 host locks that single `/128` against User-Agent rotation immediately (`TarpitIp`), while keeping neighboring `/128` hosts in the same `/64` and IPv4 CGNAT sessions isolated below `nat_escalation_sessions`.
- **GET-navigable Cognitive Goal-Sink links:** HTML links and JSON answers name the next address, with field names that differ on every node, advancing GET-only AI agents straight into `OverThink` and Impossible Tetris.
- **Format-faithful passive artifact decoys:** Path-specific, zero-outbound-URL decoys for runtime logs (`*.log`, `/actuator/logfile`, `wc-logs`), `/.git/config`, `/.aws/credentials`, `*.yaml`/`*.yml`/`*.toml`, `/actuator/env`, `/rails/info/properties`, `/web.config`, and modern 2025–2026 `readme.txt`/`changelog.txt` (no `Build-Ref:`, rendered only when already routed through a trap — removed from global exploit traps to eliminate plugin-doc false positives).
- **Anti-oracle uniform routing & natural decoy slugs:** Already-tarpitted actors probing arbitrary nonexistent `/readme.txt` or `/changelog.txt` slugs receive the uniform Cognitive Goal-Sink when `tarpit_sink != "off"`, and REST user decoys use clean slugs (`"editorial"`, `"catalog"`) while keeping verifiable `/author/...` route canary links.

## Quickstart

**Try in 5 seconds** (static Linux `x64` / `ARM64` binary — works on any distro, SHA-256 verified automatically):

```bash
curl -fsSLO https://github.com/egeominotti/haldir/releases/latest/download/install.sh
sh install.sh && PATH="$HOME/.haldir/bin:$PATH" haldir top --demo   # without root the binary lands in ~/.haldir/bin
```

**Production in 10 seconds** (hardened `systemd` + zero-touch auto-detect across **7 proxies** & **every major backend stack**):

```bash
sudo sh install.sh --systemd --auto
```

**Other deployment modes:**

```bash
sh install.sh --print-proxy nginx                                # nginx|caddy|apache|traefik|envoy|haproxy|k8s
sudo sh install.sh --systemd --auto --peer-bundle ./node.json    # 1-command install + PQ-mTLS mesh enrollment
sudo sh install.sh --offline-dir ./bundle --systemd --json       # air-gapped + Ansible/Terraform JSON
sh install.sh --doctor                                           # verify binary, config, 0600 keys, XDP
sudo sh install.sh --rollback --systemd                          # atomic rollback to previous binary
```

Docker Compose (`read_only`, non-root `USER 65532`) and `--from-source` instructions are in the **[Docs →](https://egeominotti.github.io/haldir/#quickstart)**.

## Daily Commands

```bash
haldir top                       # is all well, who touched a trap, and why (Enter story, u lift a ban, b all bans, ? help)
haldir status                    # one-shot daemon health, Landlock, active bans, outbox, XDP & H3/WS/LLM summary
haldir doctor                    # preflight checks: config, non-root service perms, TLS PEM, 0600 keys, kernel Landlock/XDP, live daemon
haldir update                    # self-update via verified SHA-256 release (`--check`, `--rollback`, `--offline-dir`)
haldir reload                    # validate haldir.toml and trigger zero-downtime SIGHUP reload (TLS + all subsystems)
haldir bans list                 # live RAM bans (`haldir bans ban-cidr`, `haldir unban <ip|cidr>`, `haldir check --response-body`)
haldir peer init-tls             # bootstrap self-contained Ed25519 PQ-TLS 1.3 / mTLS mesh CA + node certs (no Tailscale/VPN required)
haldir peer pack / apply         # 2-command offline-CA PQ-mTLS + ML-DSA-65 mesh enrollment (`--bundle` or `haldir-mesh-v1:` token)
haldir tetragon emit-rce-policy --auto-detect  # universal kernel anti-0-day RCE policy (resolves symlinks + OpenJDK jspawnhelper)
haldir sandbox -- php-fpm        # confine any backend runtime with pure-Rust Linux Landlock ABI::V5 W^X + NO_NEW_PRIVS
haldir canary plant --dir /etc/haldir-canary --tetragon-out /etc/tetragon/tetragon.tp.d/haldir.yaml
haldir emit-bait --format nginx  # zero-fingerprint bait for 14 formats (html|nginx|caddy|robots|wordpress|express|...)
haldir report                    # per-attacker kill-chain timelines, coordinated campaigns & ROI (Markdown/JSON)
```

## At a Glance

- **Zero-Fingerprint Stealth:** Standard RFC 8288 `Link: <<stealth_path>>; rel="…"` + an unrelated `X-Request-Id` (zero custom wire fingerprints), one invented company per node behind all decoys, keys that only one visitor is given, per-node neutral prefixes (`/static/3f9ac1`, or `http.bait_path_prefix`), polymorphic 60-second + per-path BLAKE3/HMAC tokens, neutral HTML comments & schema.org JSON-LD, opt-in inline JSON bait (`http.inject_json_canaries`), `/robots.txt`, `/sitemap.xml`, `/.well-known/agent.json`, `/llms.txt`, SourceMap v3, OpenAPI/GraphQL introspection, stateful 5-tool MCP, VLM SVG, and strict 2-credential OpenSSH-faithful PQ-SSH (`ssh.allow_any_publickey = false`).
- **Opt-In Zero-Rule WAF, Zero-Dictionary Webshell Traps & Inline Response DLP (`[waf]`):** Zero regex rulesets and zero CRS maintenance (`enabled = false` default) — pure Sans-IO syntactic SQLi, XSS, Shell, XML/XXE, SSTI, and NoSQLi detectors, protocol anomaly checks, bounded streaming POST/PUT/PATCH & `multipart/form-data` text/filename body inspection (`8 KiB` default, `64 KiB` max, skipping binary uploads), clean static-asset rate-guard exemption (`AdaptiveRateGuard`, `8192` IPs), zero-dictionary distinct-script & inline `404` scanner probe traps (`ScriptProbeGuard` + `NotFoundProbeFlood`, `waf.script_probe_threshold = 6`, WP core/admin zero-FP exemptions, IPv6 `/64` prefix keying), opt-in inline **Response Exfiltration / DLP** (`response_dlp_enabled`, blocking 0-day LFI/RCE/PEM/`wp-config`/`.env` leaks before delivery), canonicalized `exclude_paths`, 11-class SIMD + structural W^X/path-stutter/backup/hex exploit & WP/env recon traps (`0` heap allocs), and external Deceptive WAF Bridge (`Coraza` / `ModSecurity` / `Cloudflare`).
- **Parallel Deception, Anti-0-Day RCE & Sandbox:** Seeded Ubuntu 24.04.1 LTS VFS + passive SSH lateral-movement interceptor, symlink-safe `0600` host file canary planter (`haldir canary plant`), Cilium Tetragon kernel eBPF deception & anti-RCE/privesc `SIGKILL` policies (`haldir tetragon emit-rce-policy`), pure-Rust Landlock W^X backend confinement (`haldir sandbox -- <CMD>`), fake internal APIs (`/admin/api/users`, `/internal/config`), opt-in `[decoy_services]` (Redis/MySQL/PostgreSQL v3/Elasticsearch), optional `DeceptionLlm` HTTP/SSH escalation with durable `defender_llm_calls` accounting, and multi-layer / cross-IP Kill-Chain Correlation (`haldir report` + `haldir top`).
- **Modern Protocols, Durable Persistence, Peer Federation & IPv6 `/64` NAT Escalation:** HTTP/1.0, HTTP/1.1, HTTP/2 (`h2`/`h2c`), HTTP/3 (`h3` over QUIC/UDP with `aws-lc-rs` PQ-TLS 1.3, zero `ring`), and WebSocket (`101`) inline pass-through; lock-free `SIGHUP` hot-reload for TLS & peer mTLS certificates (TCP + QUIC), allowlists, shadow mode, canaries, peer secrets, and SSH/Tetragon/Decoy policy; **Self-Contained Peer-to-Peer Threat Federation ("Herd Immunity")** propagating confirmed IP/session/IPv6 `/64` bans directly over public IPs, VPCs, or Tailscale via isolated `http.peer_listen_addr` with native PQ-TLS 1.3 (`X25519MLKEM768`) + mandatory mTLS + strict `v2` HMAC, built-in zero-dep Ed25519 Mesh PKI (`haldir peer init-tls` / `issue-cert`), zero gossip loops, and per-node `allowlist_cidrs` precedence; SQLite WAL V3 ban & Prometheus counter persistence across restarts/reboots with expired outbox re-arming; NAT-safe `Session -> IP` & IPv6 `/64` `TarpitCidr` escalation against UA and IPv6 privacy-address rotation; multi-NIC Linux 6.12 XDP with `PerCpuArray` telemetry and CIDR/IPv6 prefix bans (`DropCidr` + `TarpitCidr`).
- **Opt-In Edge AI Behavioral Micro-Sidecar (`haldir-sentinel`, `[sentinel]`):** Isolated `369.2 KiB` pure-safe Rust Linux musl Static PIE binary (`< 500 KiB` CI gate, zero `tokio`/`serde`/`clap`/Python/ONNX, Linux Landlock `ABI::V5`, `PrivateNetwork=yes`, `SO_PEERCRED`, keyed `BLAKE3` verdict MACs) running a custom `2.10M`-parameter INT8 `ML-DSA-65`-signed dilated causal TCN + autoencoder (`1.42 ms/window` CPU, `4.75 MiB` PSS) over a non-blocking Unix socket (`+0.00 ms` hot-path overhead, fail-open). Catches stealth Playwright/Firefox AI agents, rotating-UA residential scrapers, and ultra-slow full-header credential stuffers with dual-level CGNAT protection and formal TLA+/Kani guarantees (`InvSentinelNeverBlocksDirectly`, never `DropIp`). Train custom models offline on your own Caddy logs with `haldir-sentinel-train`.
- **5 Vertical Mazes + Auto-Camouflage + Cognitive Goal-Sink (`http.tarpit_sink`):** `wordpress`, `openapi`, `graphql`, `admin`, `enterprise`, opt-in `auto_camouflage = true` cloning the protected site's `<title>`, CSS, prefixes, and `Server` header, plus opt-in `O(1)`-RAM stateless `BLAKE3` Cognitive Goal-Sink (`off | stealth | tetris | adaptive`: *AgentTrap* echo, *OverThink* 4×4 Latin / 5-state MDP proofs, *CHeaT* circular re-verification, cyclic MCP metadata, and 3-phase *Hatetris*/*Burgiel* Impossible Tetris `<= 9,980 < 10,000`) — `0` LLM calls, `0` extra upstream hits.
- **Critical-Infrastructure Hardening:** Pre-Tokio Linux Landlock `ABI::V5` kernel self-sandboxing + SQLite `PRAGMA temp_store = MEMORY` · `readelf`-verified glibc Full RELRO/BIND_NOW/PIE & musl Static PIE with native two-stage Release PGO · `deny.toml` (`cargo-deny`/`cargo-audit`, zero `ring`) + CycloneDX 1.5 SBOM (`haldir-sbom.cdx.json`) & Sigstore provenance · 16 `cargo-fuzz` targets · lock-free `ArcSwap<BanSnapshot>` · TLA+ (`everystate`) & 22 Kani proofs (incl. pure Sans-IO inline TLS ClientHello JA4 parser at `137.3 ns/op` / `0` allocs) · 19-domain (`32/32`) + 6-VM `K_6` reproducible Proxmox KVM E2E torture suites · Proxmox KVM verified `-71.7%` CPU instructions / `-87.8%` heap allocs · `tarpit_sink` `3.73 µs` (`stealth`) / `8.01 µs` (`tetris`) · `v0.3.24` `/_haldir/check` (`waf` + `exploit_traps` + Landlock `ABI::V5`, 2 cores): **`67,036+ req/s` TCP** and **`79,053+ req/s` Unix domain socket (`v0.3.24` back-to-back A/B: `+8.4%` prod UDS `71.8k req/s`, `-38.0%` cache-misses/req)** · **`v0.3.24` inline Response DLP + Web Canary (16 KiB HTML / 4 KiB JSON, 2 cores): `26,936 req/s` HTML (`+8.5%` vs `v0.3.23`) / `29,807 req/s` JSON (`+9.2%`)** · `100k req/s` inline under tarpit saturation (`0` errors) · `~10–18 MiB` live RSS · `~14.7 MiB` PGO static binary (+ `369–383 KiB` Sentinel sidecar) · flat NDJSON SIEM logs with `0600` `audit.jsonl` rotation.

---

Read the **[Full Documentation](https://egeominotti.github.io/haldir/)** for reverse proxy configs, [Zero-Rule WAF](https://egeominotti.github.io/haldir/docs/zero-rule-waf/), [Edge AI Sentinel](https://egeominotti.github.io/haldir/docs/sentinel/), [Parallel Deception & Hardening](https://egeominotti.github.io/haldir/docs/parallel-deception/), `Haldir-Bench` (`HQI`), and operational guides.

[`ARCHITECTURE.md`](ARCHITECTURE.md) · [`docs/SECURITY.md`](docs/SECURITY.md) · [`docs/RELIABILITY.md`](docs/RELIABILITY.md) · [`docs/QUALITY_SCORE.md`](docs/QUALITY_SCORE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`SECURITY.md`](SECURITY.md) · [`LICENSE`](LICENSE)
