/* Haldir Documentation — Global Search Index across all 7 pages.
   All paths are relative to site root (<meta name="haldir-root">). */
window.HALDIR_SEARCH_INDEX = [
  /* ------------------------------------------------------------------------
     1. Homepage (index.html)
     ------------------------------------------------------------------------ */
  {
    path: "#hero",
    title: "Haldir Overview & Active Deception Proxy",
    section: "Home",
    keywords: "haldir rust honeypot tarpit proxy zero llm ai agent scanner comment maze",
    snippet: "Hide an instruction in a comment and see who obeys. Single Rust binary trapping AI agents in an infinite zero-LLM maze with 0.00% FP."
  },
  {
    path: "#operate",
    title: "Interactive haldir top SOC TUI Simulator",
    section: "Home",
    keywords: "haldir top demo tui simulator live maze 90 hops incident inspector pause replay",
    snippet: "Explore the live 4-tab monochrome SOC dashboard: Overview, Active Bans, Traps & Canaries, and the 90-hop zero-LLM Live Maze."
  },
  {
    path: "#architecture",
    title: "Zero-LLM Architecture & Trap Surfaces",
    section: "Home",
    keywords: "architecture bento html comment discovery bait vertical maze mcp vlm ssh xdp",
    snippet: "Clean traffic passes straight to upstream; actors tripping explicit traps are routed to deterministic mazes or dropped at wire speed."
  },
  {
    path: "#install",
    title: "Enterprise POSIX Installer (install.sh)",
    section: "Home",
    keywords: "install.sh curl sha256 systemd profile auto doctor rollback offline-dir json sigstore",
    snippet: "One-command Linux x64/ARM64 install with automatic SHA-256 verification, hardened systemd, air-gapped bundles, and atomic rollback."
  },
  {
    path: "#proxies",
    title: "Reverse Proxy Quick Snippets",
    section: "Home",
    keywords: "caddy nginx traefik envoy haproxy kubernetes forward_auth auth_request 9091",
    snippet: "Drop Haldir behind Caddy, Nginx, Traefik, Envoy, HAProxy, or Kubernetes Ingress using isolated data-plane port 9091."
  },
  {
    path: "#benchmarks",
    title: "Verified Throughput, HQI & Formal Proofs",
    section: "Home",
    keywords: "288969 req/s 97.50 hqi 0.00% fp tla+ kani dst memory 15 mib xdp",
    snippet: "288,969 req/s check drop, 100k req/s inline under tarpit saturation, 97.50/100 HQI, 0.00% FP, TLA+ & 11 Kani CBMC proofs."
  },

  /* ------------------------------------------------------------------------
     2. Docs: Quickstart & Profiles (docs/index.html)
     ------------------------------------------------------------------------ */
  {
    path: "docs/#quickstart",
    title: "Quickstart — Install in 30 Seconds",
    section: "Quickstart",
    keywords: "quickstart install.sh fast linux systemd verify-attestation gh sha256sums demo",
    snippet: "Run install.sh && haldir top --demo in 5 seconds or deploy a hardened systemd unit with --systemd --profile auto."
  },
  {
    path: "docs/#systemd",
    title: "Hardened systemd, Doctor & Atomic Rollback",
    section: "Quickstart",
    keywords: "systemd --doctor --rollback --json --print-proxy reload sighup haldir.prev",
    snippet: "Preflight config and 0600 key permissions with --doctor, emit Ansible/Terraform --json, or roll back atomically via --rollback."
  },
  {
    path: "docs/#airgap",
    title: "Air-Gapped & Offline Installation",
    section: "Quickstart",
    keywords: "offline-dir air-gapped dry-run bundle tar.gz sha256sums",
    snippet: "Install without outbound network access using --offline-dir ./haldir-bundle and preview changes safely with --dry-run."
  },
  {
    path: "docs/#docker",
    title: "Docker Compose & Distroless Deployment",
    section: "Quickstart",
    keywords: "docker compose distroless non-root 65532 read_only cap_drop",
    snippet: "Run Haldir as non-root USER 65532:65532 on a read-only distroless container with all Linux capabilities dropped."
  },
  {
    path: "docs/#from-source",
    title: "Build From Source (Rust Workspace)",
    section: "Quickstart",
    keywords: "from-source cargo build locked rust validate-config haldir.example.toml",
    snippet: "Clone the workspace and compile with ./scripts/install.sh --from-source using Cargo --locked."
  },
  {
    path: "docs/#profiles",
    title: "Starter Decoy Profiles (default, wordpress, api, mcp, k8s)",
    section: "Quickstart",
    keywords: "haldir init profile default wordpress api mcp k8s maze_template canaries sqlite",
    snippet: "Seed tailored SQLite canaries and paired zero-LLM maze templates: enterprise, wordpress, openapi, graphql, and admin."
  },

  /* ------------------------------------------------------------------------
     3. Docs: Detection & Trap Surfaces (docs/detection/index.html)
     ------------------------------------------------------------------------ */
  {
    path: "docs/detection/#flow",
    title: "Detection & Containment Request Flow",
    section: "Detection",
    keywords: "flow allowlist cidr bantable arcswap fail-open 10ms tarpit 403",
    snippet: "Allowlist CIDR pass-through first, lock-free ArcSwap BanTable check second, traps and fail-open inline timeout third."
  },
  {
    path: "docs/detection/#html-comment",
    title: "Hidden HTML Comment Trap (haldir-ref)",
    section: "Detection",
    keywords: "inject_web_canaries haldir-ref comment html ai agent audit trap",
    snippet: "Appends <!-- haldir-ref:... --> instructions ignored by browsers and crawlers but obeyed by autonomous AI agents."
  },
  {
    path: "docs/detection/#discovery-bait",
    title: "Natural Anti-Filter Discovery Bait",
    section: "Detection",
    keywords: "robots.txt disallow well-known agent.json llms.txt sitemap.xml x-api-schema-ref aria-hidden",
    snippet: "Seeds /robots.txt Disallow:, /.well-known/agent.json, /llms.txt, x-api-schema-ref, and off-screen aria-hidden links."
  },
  {
    path: "docs/detection/#vertical-mazes",
    title: "5 Vertical Zero-LLM Cognitive Mazes",
    section: "Detection",
    keywords: "maze_template enterprise wordpress openapi graphql admin blake3 chacha8rng cognitive tarpit",
    snippet: "Deterministic blake3 + ChaCha8Rng link graphs producing realistic HTML and JSON pages with zero LLM calls and unbounded depth."
  },
  {
    path: "docs/detection/#mcp-vlm-ssh",
    title: "MCP Bait Tools, VLM SVG & PQ-SSH Honeypot",
    section: "Detection",
    keywords: "mcp export_prod_secrets dump_oauth_tokens vlm svg optical russh mlkem768x25519 vfs pipelines",
    snippet: "JSON-RPC bait tools on /mcp, optical VLM SVG traps on /_internal/verify, and a post-quantum russh decoy shell with 4-stage pipes."
  },
  {
    path: "docs/detection/#exploit-traps",
    title: "Opt-In Exploit Traps (SSRF, JNDI, SQLi, RCE)",
    section: "Detection",
    keywords: "exploit_traps ssrf imds 169.254.169.254 log4shell jndi shellshock php wrapper sqli rce akia",
    snippet: "High-confidence exploit probes return passive-sanitized 200 OK decoys seeded with live AKIA and Bearer canaries for cross-IP revocation."
  },
  {
    path: "docs/detection/#zero-fp",
    title: "Zero False Positives & NAT-Safe Containment",
    section: "Detection",
    keywords: "0.00% fp googlebot nat_safe_inline_blocking actorkey session shared nat passive sanitizer",
    snippet: "Method-invariant ActorKey::Session isolates attackers behind shared NATs while innocent users and Googlebot stay at 200 OK."
  },

  /* ------------------------------------------------------------------------
     4. Docs: Reverse Proxies (docs/proxies/index.html)
     ------------------------------------------------------------------------ */
  {
    path: "docs/proxies/#listener-separation",
    title: "Data-Plane (:9091) vs Control-Plane (:9090) Isolation",
    section: "Proxies",
    keywords: "check_listen_addr 9091 admin_listen_addr 9090 listener separation loopback forward_auth",
    snippet: "Bind /_haldir/check on dedicated data-plane 127.0.0.1:9091 with zero access to /metrics or /_haldir/ingest/* on 127.0.0.1:9090."
  },
  {
    path: "docs/proxies/#caddy",
    title: "Caddy forward_auth Integration",
    section: "Proxies",
    keywords: "caddy caddyfile forward_auth x-haldir-action x-haldir-decision flush_interval -1",
    snippet: "Configure Caddy forward_auth against 127.0.0.1:9091/_haldir/check with streaming tarpit handoff to 127.0.0.1:8080."
  },
  {
    path: "docs/proxies/#nginx",
    title: "Nginx auth_request Integration",
    section: "Proxies",
    keywords: "nginx auth_request auth_request_set upstream_http_x_haldir_action proxy_buffering off proxy_intercept_errors",
    snippet: "Capture $upstream_http_x_haldir_action via auth_request_set (never client headers) with proxy_buffering off for streaming tarpits."
  },
  {
    path: "docs/proxies/#traefik",
    title: "Traefik forwardAuth (?tarpit_status=418)",
    section: "Proxies",
    keywords: "traefik forwardauth tarpit_status 418 errors middleware upstream 403",
    snippet: "Use ?tarpit_status=418 with Traefik errors middleware to divert trapped actors while preserving real upstream 403 responses."
  },
  {
    path: "docs/proxies/#envoy",
    title: "Envoy ext_authz v3 (Fail-Open)",
    section: "Proxies",
    keywords: "envoy ext_authz v3 failure_mode_allow true authorization_request",
    snippet: "Wire Envoy HTTP ext_authz v3 with failure_mode_allow: true and 50ms timeout against Haldir check_listen_addr."
  },
  {
    path: "docs/proxies/#haproxy",
    title: "HAProxy + PROXY Protocol v2",
    section: "Proxies",
    keywords: "haproxy send-proxy-v2 proxy_protocol_v2 lua haldir_check trusted_proxies",
    snippet: "Preserve real client source IPs over L4/L7 using HAProxy send-proxy-v2 and Haldir's verified PROXY v2 parser."
  },
  {
    path: "docs/proxies/#kubernetes",
    title: "Kubernetes Ingress-NGINX Annotations",
    section: "Proxies",
    keywords: "kubernetes k8s ingress-nginx auth-url configuration-snippet server-snippet haldir-tarpit",
    snippet: "Deploy Haldir in Kubernetes with ingress-nginx auth-url annotations routing tarpit actions to haldir-tarpit service."
  },
  {
    path: "docs/proxies/#pq-tls",
    title: "Optional Native Post-Quantum TLS 1.3",
    section: "Proxies",
    keywords: "pq-tls tls 1.3 x25519mlkem768 aws-lc-rs tls_cert_path tls_key_path tokio-rustls",
    snippet: "Enable hybrid X25519MLKEM768 TLS 1.3 directly on http.listen_addr using tls_cert_path and tls_key_path."
  },

  /* ------------------------------------------------------------------------
     5. Docs: WAF Bridge, Sinks & XDP (docs/waf-sinks/index.html)
     ------------------------------------------------------------------------ */
  {
    path: "docs/waf-sinks/#coraza",
    title: "Deceptive WAF Bridge — Coraza & ModSecurity",
    section: "WAF & Sinks",
    keywords: "coraza modsecurity waf-alert x-haldir-signature-256 hmac sha256 haldir_ingest_secret sqli jndi",
    snippet: "Convert noisy Coraza/ModSecurity blocks into HMAC-SHA256 signed POST /_haldir/ingest/waf-alert tarpit diversions."
  },
  {
    path: "docs/waf-sinks/#cloudflare-worker",
    title: "Cloudflare Worker WAF Bridge",
    section: "WAF & Sinks",
    keywords: "cloudflare worker wrangler.toml cloudflare-waf-bridge.js haldir_admin_url cloudflare_bridge_token",
    snippet: "Relay Cloudflare WAF telemetry to Haldir over HTTPS using wrangler secrets and HMAC-SHA256 signing."
  },
  {
    path: "docs/waf-sinks/#cloudflare-lists",
    title: "Cloudflare WAF IP Lists Sink",
    section: "WAF & Sinks",
    keywords: "cloudflare_account_id cloudflare_list_id cloudflare_api_token_env outbox",
    snippet: "Automatically push confirmed bans from Haldir's SQLite WAL outbox into Cloudflare account-level IP lists."
  },
  {
    path: "docs/waf-sinks/#crowdsec",
    title: "CrowdSec LAPI Decision Pusher",
    section: "WAF & Sinks",
    keywords: "crowdsec_lapi_url crowdsec_api_key_env decisions lapi",
    snippet: "Export confirmed attacker bans directly to CrowdSec LAPI using env or *_FILE secret loading."
  },
  {
    path: "docs/waf-sinks/#alerts-siem",
    title: "Slack, Discord, OCSF v1.1 & ML-DSA-65 SIEM Webhooks",
    section: "WAF & Sinks",
    keywords: "slack discord ocsf v1.1 alert_webhook_url alert_format webhook_url ml-dsa-65 fips204 siem",
    snippet: "Stream real-time findings to Slack, Discord, OCSF v1.1 pipelines, and post-quantum ML-DSA-65 + HMAC-SHA256 signed SIEM webhooks."
  },
  {
    path: "docs/waf-sinks/#xdp-tetragon",
    title: "Linux Aya eBPF XDP LpmTrie & Cilium Tetragon",
    section: "WAF & Sinks",
    keywords: "ebpf xdp aya lpmtrie allowlist_v4 allowlist_v6 nftables pf tetragon grpc sigkill tracingpolicy",
    snippet: "Wire-speed kernel XDP drops with strict ALLOWLIST_V4/V6 precedence plus Cilium Tetragon kernel canary policies."
  },

  /* ------------------------------------------------------------------------
     6. Docs: CLI & Operations (docs/cli/index.html)
     ------------------------------------------------------------------------ */
  {
    path: "docs/cli/#top",
    title: "haldir top — Interactive 4-Tab SOC TUI",
    section: "CLI & Ops",
    keywords: "haldir top --demo --once tui ratatui keyboard shortcuts inspect export snapshot",
    snippet: "Monitor live decisions, active bans, trap surfaces, and the 90-hop maze; press / search, f filter, Enter inspect, e export."
  },
  {
    path: "docs/cli/#report",
    title: "haldir report — Forensic Timelines & CISO ROI",
    section: "CLI & Ops",
    keywords: "haldir report --format markdown json --actor --since-hours --limit sqlite wal kill chain",
    snippet: "Reconstruct per-attacker chronological kill-chain timelines and absorbed-cost ROI summaries directly from SQLite WAL."
  },
  {
    path: "docs/cli/#init",
    title: "haldir init, run & validate-config",
    section: "CLI & Ops",
    keywords: "haldir init run validate-config --profile --data-dir --force mode 0600 keys",
    snippet: "Generate mode-0600 node and SSH host keys, starter TOML config, and seeded SQLite WAL databases; fail-closed config validation."
  },
  {
    path: "docs/cli/#canary",
    title: "haldir canary generate & revoke",
    section: "CLI & Ops",
    keywords: "haldir canary generate revoke route aws-key bearer api-key mcp-tool semantic ssh-pubkey",
    snippet: "Mint or revoke cryptographic route, AWS AKIA, bearer, API key, MCP tool, semantic nonce, and SSH pubkey canaries."
  },
  {
    path: "docs/cli/#sighup",
    title: "Zero-Downtime SIGHUP Hot-Reload",
    section: "CLI & Ops",
    keywords: "sighup systemctl reload haldir kill -hup arcswap allowlist_cidrs shadow_mode maze_template",
    snippet: "Atomically reload allowlists, runtime toggles, SQLite canaries, rotated secrets, and maze templates with zero dropped connections."
  },
  {
    path: "docs/cli/#prometheus",
    title: "Prometheus Metrics & Alerting Rules",
    section: "CLI & Ops",
    keywords: "prometheus metrics 9090 alert rules HaldirRuntimeDown HaldirInlineFailOpenSpike HaldirTarpitBulkheadShedding",
    snippet: "Scrape 127.0.0.1:9090/metrics and load deploy/observability/prometheus-alerts.yml for runtime, bulkhead, and burst alerts."
  },
  {
    path: "docs/cli/#sim-eval",
    title: "haldir sim (Chaos DST) & haldir eval (Honeyval)",
    section: "CLI & Ops",
    keywords: "haldir sim --seeds --ticks eval honeyval deterministic simulation testing",
    snippet: "Run 200-seed fault-injected deterministic simulations and Honeyval adversarial deception benchmarks locally."
  },

  /* ------------------------------------------------------------------------
     7. Docs: Benchmarks & Formal Proofs (docs/benchmarks/index.html)
     ------------------------------------------------------------------------ */
  {
    path: "docs/benchmarks/#throughput",
    title: "Measured Linux Throughput & Latency Benchmarks",
    section: "Benchmarks",
    keywords: "wrk 288969 269393 111961 100318 req/s p50 p99 xdp 1.1us memory 15-26 mib soak",
    snippet: "288,969 req/s check drop (p50 182 us), 100,318 req/s inline at 100% tarpit saturation (0 errors), 15–26 MiB flat RAM."
  },
  {
    path: "docs/benchmarks/#hqi",
    title: "Haldir-Bench (HQI 97.50/100 & MCC)",
    section: "Benchmarks",
    keywords: "haldir_bench.py hqi 97.50 mcc 6 pillars disqualifiers benign ai agent nat",
    snippet: "Zero-dependency Python 3 live evaluation suite scoring Haldir Quality Index (0–100) and MCC across 6 scientific pillars."
  },
  {
    path: "docs/benchmarks/#formal-proofs",
    title: "TLA+, 11 Kani CBMC Proofs & Passive Sanitizer",
    section: "Benchmarks",
    keywords: "tla+ HaldirSafety.tla HaldirRouter.tla HaldirSafetyTrace.tla kani cbmc forbid unsafe_code PassiveOnlySanitizer",
    snippet: "TLC model checking + Rust trace refinement, 11 Kani CBMC proofs, forbid(unsafe_code), and single-constructor PassiveOnlySanitizer."
  },
  {
    path: "docs/benchmarks/#comparison",
    title: "Comparison — Cloudflare AI Labyrinth, Anubis, Nepenthes, Cowrie",
    section: "Benchmarks",
    keywords: "comparison cloudflare ai labyrinth anubis nepenthes iocaine cowrie vs haldir",
    snippet: "Self-hosted single binary with zero browser PoW friction, multi-surface traps (HTTP/MCP/VLM/SSH/XDP), and formal proofs."
  }
];
