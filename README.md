```text
 ╔═══════════════════════════════════════════════════════════════════════════╗
 ║  ██╗  ██╗  █████╗  ██╗      ██████╗  ██╗ ██████╗    // ACTIVE DECEPTION   ║
 ║  ██║  ██║ ██╔══██╗ ██║      ██╔══██╗ ██║ ██╔══██╗   // ANTI-AI HONEYPOT   ║
 ║  ███████║ ███████║ ██║      ██║  ██║ ██║ ██████╔╝   // COGNITIVE TARPIT   ║
 ║  ██╔══██║ ██╔══██║ ██║      ██║  ██║ ██║ ██╔══██╗   // PQ-CRYPTO · eBPF   ║
 ║  ██║  ██║ ██║  ██║ ███████╗ ██████╔╝ ██║ ██║  ██║   // TETRAGON · PROXY   ║
 ║  ╚═╝  ╚═╝ ╚═╝  ╚═╝ ╚══════╝ ╚═════╝  ╚═╝ ╚═╝  ╚═╝   // TLA+ · KANI · DST  ║
 ╠═══════════════════════════════════════════════════════════════════════════╣
 ║  [>] GUARDIAN OF THE PERIMETER  ::  TRAP AI AGENTS  ::  DROP WIRE-SPEED   ║
 ╚═══════════════════════════════════════════════════════════════════════════╝
```

> **How do you tell an AI agent from a scanner? Hide an instruction in a comment and see who obeys.**
>
> **Haldir then sends it into a maze of fake pages that never ends. No LLM behind it.**
>
> **90 requests in, 260 links left to explore. None are real.**

Self-hosted Rust active-deception proxy and perimeter honeypot (`HTTP`, `MCP`, `VLM`, `SSH`, Linux `XDP`, `Tetragon`). Traps autonomous AI agents and automated scanners with `0.00%` false positives on real users and Googlebot.

**[Documentation →](https://egeominotti.github.io/haldir/)** · **[Releases](https://github.com/egeominotti/haldir/releases/latest)** · **[Benchmarks & Proofs](https://egeominotti.github.io/haldir/#benchmarks)** · **[Security](SECURITY.md)**

![Haldir live demo — AI agent trapped in zero-LLM maze](assets/haldir-demo.gif)

## Quickstart

**Try in 5 seconds** (static Linux `x64` / `ARM64` binary — works on any distro, SHA-256 verified automatically):

```bash
curl -fsSLO https://github.com/egeominotti/haldir/releases/latest/download/install.sh
sh install.sh && haldir top --demo       # non-root? use: sudo sh install.sh && haldir top --demo
```

**Production in 10 seconds** (hardened `systemd` + auto-detects WordPress/K8s & Nginx/Caddy/Traefik):

```bash
sudo sh install.sh --systemd --profile auto
```

**Other deployment modes:**

```bash
sh install.sh --print-proxy nginx                                # nginx|caddy|traefik|envoy|haproxy|k8s
sudo sh install.sh --offline-dir ./bundle --systemd --json       # air-gapped + Ansible/Terraform JSON
sh install.sh --doctor                                           # verify binary, config, 0600 keys, XDP
sudo sh install.sh --rollback --systemd                          # atomic rollback to previous binary
```

Docker Compose (`read_only`, non-root `USER 65532`) and `--from-source` instructions are in the **[Docs →](https://egeominotti.github.io/haldir/#quickstart)**.

## Daily Commands

```bash
haldir top                       # interactive SOC TUI (/, f, Enter inspect, e export)
haldir report                    # per-attacker forensic timeline & ROI (Markdown/JSON)
sudo systemctl reload haldir     # zero-downtime SIGHUP reload (allowlist, canaries, maze template)
```

## At a Glance

- **Zero-LLM traps:** hidden HTML comment, `/robots.txt` `Disallow:`, `/.well-known/agent.json`, `/llms.txt`, `aria-hidden` link, `x-api-schema-ref`, MCP bait tools, VLM SVG, PQ-SSH, opt-in exploit traps, and Deceptive WAF Bridge (`Coraza` / `ModSecurity` / `Cloudflare`).
- **5 vertical mazes:** `wordpress`, `openapi`, `graphql`, `admin`, `enterprise` — `0` LLM calls, `0` extra upstream hits.
- **Built for production:** `288k req/s` check · `100k req/s` inline under tarpit saturation (`0` errors) · `~20 MiB` RAM · `forbid(unsafe_code)` in userspace · TLA+ & 11 Kani CBMC proofs.

---

Read the **[Full Documentation](https://egeominotti.github.io/haldir/)** for reverse proxy configs, WAF Bridge setup, `Haldir-Bench` (`HQI`), and architecture details.

[`CHANGELOG.md`](CHANGELOG.md) · [`SECURITY.md`](SECURITY.md) · [`LICENSE`](LICENSE)
