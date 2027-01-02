<p align="center">
  <img src="assets/haldir-logo.svg" alt="Haldir. Trap AI agents. Drop wire-speed." width="720">
</p>

**Haldir is a self-hosted proxy that catches AI hacking agents and traps them in an endless maze of fake pages.**

There is no LLM on the defender side, and nothing changes for real users. The attacker burns its time and tokens on pages that do not exist.

**[Documentation](https://egeominotti.github.io/haldir/docs/)** · **[Releases](https://github.com/egeominotti/haldir/releases/latest)** · **[Benchmarks](https://egeominotti.github.io/haldir/docs/benchmarks/)** · **[Security](SECURITY.md)**

![haldir top --demo: who touched a trap, why each one was stopped, all bans and the totals](assets/haldir-demo.gif)

## Why Haldir

Classic WAFs like Cloudflare, ModSecurity and AWS WAF match regex rules written for old scanners. Autonomous AI pentest agents walk straight past those rules. Haldir is built for this new attacker, and works alongside patching and your edge WAF, not in place of them.

## How it works

**1. Catch.** Haldir hides an instruction in your pages: a comment or a link that people never see. Browsers don't render it and well-behaved crawlers don't follow it, so any client that acts on it has outed itself as a program reading what no person sees: typically an AI agent. Canary tokens and decoys (a fake `.git/config`, `.aws/credentials`, logs, admin APIs, MCP tools and an SSH honeypot) confirm that someone is attacking. [Detection & Mazes](https://egeominotti.github.io/haldir/docs/detection/)

**2. Trap.** A confirmed attacker is sent into a maze: an endless site of fake pages that can copy the look of yours. Every page follows from a per-node secret, the path and the time, so nothing is stored, it costs you almost nothing, and it never calls an LLM or your backend. The agent burns its token budget and its time, and its report fills up with fake findings. Agents that give up on a maze that leads nowhere can get the optional Cognitive Goal-Sink instead: a goal that always seems almost reached. [Detection & Mazes](https://egeominotti.github.io/haldir/docs/detection/#the-maze)

**3. Block.** Haldir bans by IP, by session and by IPv6 `/64`, and shares the bans across all your nodes through a peer mesh. On Linux it can drop banned traffic at wire speed with XDP. An optional [zero-rule WAF](https://egeominotti.github.io/haldir/docs/zero-rule-waf/) stops SQLi, XSS and shell injection without any regex rules to maintain. [Parallel Deception & Hardening](https://egeominotti.github.io/haldir/docs/parallel-deception/)

An optional ~369 KiB [Sentinel](https://egeominotti.github.io/haldir/docs/sentinel/) sidecar runs a behavioral model, trained on your own logs (including compressed Action|Reaction `behavior.kv.gz` logs), to catch stealthy browser agents and rotating-UA scrapers that never touch a trap. An optional `3.48 KB` passive browser micro-sensor ([`@haldir/beacon`](https://egeominotti.github.io/haldir/docs/edge-and-beacon/#haldir-beacon), zero cookies/PII) exposes headless Playwright/CDP automation and invisible DOM honeypots.

## What you get

- **No LLM bill.** The maze is computed, not generated. The attacker pays for every request.
- **No rules to maintain.** Detection relies on bait only a machine would follow, not on signature lists you have to keep up to date.
- **No false alarms in our benchmark.** In the recorded run, 0 of 150 benign requests were flagged as attacks ([what that proves, and what not](https://egeominotti.github.io/haldir/docs/benchmarks/#false-positives)). Start in `shadow_mode = true` to check it on your own traffic.
- **Works with any stack — server, reverse proxy, log tail, or serverless edge.** Node/Bun, Python, Go, Rust, Ruby, Java, .NET, PHP/WordPress and static sites, behind nginx, Caddy, Apache, Traefik, Envoy, HAProxy or Kubernetes — or as a built-in [multi-host ACME reverse proxy](https://egeominotti.github.io/haldir/docs/proxies/#multi-host-acme), zero-proxy-edit [`haldir watch`](https://egeominotti.github.io/haldir/docs/proxies/#haldir-watch) log tailer, or WebAssembly serverless middleware ([`@haldir/edge`](https://egeominotti.github.io/haldir/docs/edge-and-beacon/#haldir-edge)) for Cloudflare Workers, Vercel Edge, Next.js and Bun. [Reverse Proxies](https://egeominotti.github.io/haldir/docs/proxies/)
- **Small and fast.** A ~14.7 MiB static Linux binary (x64/ARM64) that uses ~10–26 MiB of RAM, handles ~67k checks/s over TCP (~79k/s over a Unix socket) on 2 cores, scales to 290k bans/s across 16 lock-free shards, pulls inbound [Threat-Intel EDL feeds](https://egeominotti.github.io/haldir/docs/waf-sinks/#outbox-sinks), and exports authenticated EDL & [STIX 2.1](https://egeominotti.github.io/haldir/docs/waf-sinks/#outbox-sinks) feeds for firewalls, MISP/OpenCTI and `@haldir/edge`.
- **AI firewall & Blue-Team SOC native.** Optional zero-LLM [`[waf.ai_guard]`](https://egeominotti.github.io/haldir/docs/zero-rule-waf/#ai-guard) blocks prompt injection, JSON/UTF-8 Unicode smuggling and MCP tool poisoning on Linux & Edge WASM; native [`haldir mcp`](https://egeominotti.github.io/haldir/docs/cli/#mcp) connects Claude/Cursor/AiSOC directly to Haldir; reports emit MITRE ATT&CK/ATLAS/D3FEND matrices, rich OCSF 1.1.0, STIX 2.1, 7 SigmaHQ rules (`deploy/sigma/`) and `ML-DSA-65` signed forensic bundles (`haldir verify-bundle`).
- **Self-hosted, free and open source.** Apache-2.0.

## Quickstart

**1. Try the live demo** (no config, no root needed):

```bash
curl -fsSLO https://github.com/egeominotti/haldir/releases/latest/download/install.sh
sh install.sh && PATH="$HOME/.haldir/bin:$PATH" haldir top --demo   # without root the binary lands in ~/.haldir/bin
```

**2. Run it in production** as a hardened `systemd` service. `--auto` detects your proxy and your backend:

```bash
sudo sh install.sh --systemd --auto
```

**3. Start in shadow mode.** The installer writes `shadow_mode = false`, which means blocking is on. Switch it to watch-only before any traffic arrives:

```bash
sudo sed -i 's/^shadow_mode = false/shadow_mode = true/' /etc/haldir/haldir.toml && sudo haldir reload --config /etc/haldir/haldir.toml
```

**4. Connect your proxy.** Print the snippet for yours and paste it into its config:

```bash
sh install.sh --print-proxy nginx                                # nginx|caddy|apache|traefik|envoy|haproxy|k8s
```

Watch `haldir top` for a day or more, allowlist anything that must never be stopped, then set `shadow_mode = false`. The [rollout guide](https://egeominotti.github.io/haldir/docs/rollout/) walks through each step.

One static Linux binary for x64 and ARM64. It runs on any distro, and the installer checks its SHA-256 for you.

<details>
<summary><b>More install options</b>: mesh, air-gapped, doctor, rollback</summary>

```bash
sudo sh install.sh --systemd --auto --peer-bundle ./node.json    # 1-command install + PQ-mTLS mesh enrollment
sudo sh install.sh --offline-dir ./bundle --systemd --json       # air-gapped + Ansible/Terraform JSON
sh install.sh --doctor                                           # verify binary, config, 0600 keys, XDP
sudo sh install.sh --rollback --systemd                          # atomic rollback to previous binary
```

</details>

Docker Compose and build-from-source instructions are in the **[Quickstart & Install guide](https://egeominotti.github.io/haldir/docs/)**.

## Daily commands

```bash
haldir top          # live view: is all well, who touched a trap, and why
haldir status       # one-shot health check of the running daemon
haldir doctor       # preflight: checks config, keys, permissions and kernel features
haldir update       # update to the latest verified release
haldir reload       # check haldir.toml and apply it without downtime
haldir bans list    # see who is banned right now
haldir watch         # tail Caddy/Nginx/Apache access logs with zero proxy edits
haldir mcp           # Blue-Team MCP stdio server for Claude/Cursor/AiSOC (read-only default)
haldir report        # MITRE ATT&CK/ATLAS/D3FEND timelines, STIX 2.1 & ML-DSA-65 forensic bundles
haldir verify-bundle # offline BLAKE3 + ML-DSA-65 forensic evidence bundle verification
```

All commands and flags: [CLI reference](https://egeominotti.github.io/haldir/docs/cli/).

## Built like critical infrastructure

- **Sandboxed by the kernel.** Haldir locks itself down with Linux Landlock before it serves a request, and `haldir sandbox` can confine your backend too.
- **Fails open.** If Haldir is slow or unreachable, requests go straight to your app, so your site stays up.
- **Formally checked.** 6 TLA+ models, 24 Kani proofs and 22 `cargo-fuzz` targets cover the core decision logic.
- **Verified supply chain.** SHA-256 checked installs, a CycloneDX SBOM, Sigstore provenance, and `cargo-deny`/`cargo-audit` in CI.
- **Modern protocols.** HTTP/1.1, HTTP/2, HTTP/3 and WebSocket, with post-quantum TLS 1.3 and mTLS for the peer mesh.
- **Durable.** Bans and counters survive restarts, and logs stream as flat NDJSON for your SIEM.

More in [`ARCHITECTURE.md`](ARCHITECTURE.md), the [documentation](https://egeominotti.github.io/haldir/) and the [FAQ](https://egeominotti.github.io/haldir/docs/faq/).

---

[`ARCHITECTURE.md`](ARCHITECTURE.md) · [`docs/SECURITY.md`](docs/SECURITY.md) · [`docs/RELIABILITY.md`](docs/RELIABILITY.md) · [`docs/QUALITY_SCORE.md`](docs/QUALITY_SCORE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`SECURITY.md`](SECURITY.md) · [`LICENSE`](LICENSE)
