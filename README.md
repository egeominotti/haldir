<p align="center">
  <img src="assets/haldir-logo.svg" alt="Haldir. Trap AI agents. Drop wire-speed." width="720">
</p>

> **How do you tell an AI agent from a scanner? Hide an instruction in a comment and see who obeys.**
>
> **Haldir then sends it into a maze of fake pages that never ends. No LLM behind it.**
>
> **90 requests in, about 270 links left to explore. None are real.**

Self-hosted Rust active-deception proxy and perimeter honeypot (`HTTP`, `MCP`, `VLM`, `SSH`, Linux `XDP`, `Tetragon`). Traps autonomous AI agents and automated scanners with `0.00%` false positives on real users and Googlebot.

**[Documentation →](https://egeominotti.github.io/haldir/)** · **[Releases](https://github.com/egeominotti/haldir/releases/latest)** · **[Benchmarks & Proofs](https://egeominotti.github.io/haldir/#benchmarks)** · **[Security](SECURITY.md)**

![Haldir live demo — AI agent trapped in zero-LLM maze](assets/haldir-demo.gif)

## Quickstart

**Try in 5 seconds** (static Linux `x64` / `ARM64` binary — works on any distro, SHA-256 verified automatically):

```bash
curl -fsSLO https://github.com/egeominotti/haldir/releases/latest/download/install.sh
sh install.sh && PATH="$HOME/.haldir/bin:$PATH" haldir top --demo   # without root the binary lands in ~/.haldir/bin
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
haldir top                       # mouse + keyboard SOC TUI (/, f, Enter inspect, u unban, e export)
haldir bans list                 # live RAM bans (`haldir unban <ip>`, `haldir check`, `haldir test-alert`)
haldir emit-bait --format nginx  # drop-in bait for 13 stacks (html|nginx|caddy|wordpress|express|...)
haldir report                    # per-attacker forensic timeline & ROI (Markdown/JSON)
sudo systemctl reload haldir     # zero-downtime SIGHUP reload (allowlist, canaries, maze, camouflage)
```

## At a Glance

- **Zero-LLM traps:** stealth HTML comment, non-URL JSON-LD (`0.00%` Googlebot FP), `/robots.txt`, `/sitemap.xml`, `/.well-known/agent.json`, `/llms.txt`, `aria-hidden` link, `x-api-schema-ref`, SourceMap v3, OpenAPI/GraphQL introspection, stateful 5-tool MCP, VLM SVG, PQ-SSH, 10-class SIMD exploit traps (`0` heap allocs), and Deceptive WAF Bridge (`Coraza` / `ModSecurity` / `Cloudflare`).
- **5 vertical mazes + Auto-Camouflage:** `wordpress`, `openapi`, `graphql`, `admin`, `enterprise`, plus opt-in `auto_camouflage = true` cloning the protected site's `<title>`, CSS, prefixes, and `Server` header — `0` LLM calls, `0` extra upstream hits.
- **Built for production (`v0.2.4`):** `288k req/s` check · `100k req/s` inline under tarpit saturation (`0` errors) · `~13.3 MiB` live RSS · `17–18 MiB` static musl binary · 1-click Linux XDP (`haldir-ebpf.o`) & Tetragon UDS · flat NDJSON SIEM logs with `0600` `audit.jsonl` rotation · `forbid(unsafe_code)` · TLA+ & 11 Kani proofs.

---

Read the **[Full Documentation](https://egeominotti.github.io/haldir/)** for reverse proxy configs, WAF Bridge setup, `Haldir-Bench` (`HQI`), and architecture details.

[`CHANGELOG.md`](CHANGELOG.md) · [`SECURITY.md`](SECURITY.md) · [`LICENSE`](LICENSE)
