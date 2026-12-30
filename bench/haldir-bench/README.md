# Haldir-Bench — Real-World Defensive Quality Evaluation (`HQI 0–100`)

**Haldir-Bench** is a zero-external-dependency Python 3 (`stdlib`-only) benchmark suite that measures Haldir's end-to-end defensive quality against a live, unmocked `haldir` binary, real loopback upstream web application, real signed webhook sink, and optional real Nginx `auth_request` proxy.

Every run computes the **Haldir Quality Index (`HQI`, `0–100`)** across **6 weighted scientific pillars** gated by **5 zero-tolerance hard disqualifiers**.

## Scientific Foundations

Haldir-Bench synthesizes four complementary defensive evaluation standards without relying on synthetic mocks or inflated accuracy metrics:

1. **GoTestWAF / OWASP Confusion-Matrix Scoring (MCC):** Pillar 1 scores classification quality strictly by `25.0 × max(0, MCC)` where `MCC` is the exact **Matthews Correlation Coefficient**:
   $$\text{MCC} = \frac{TP \cdot TN - FP \cdot FN}{\sqrt{(TP+FP)(TP+FN)(TN+FP)(TN+FN)}}$$
   Unlike raw accuracy or F1, MCC penalizes both false negatives and false positives proportionally under class imbalance.
2. **A/B Baseline & Honest Out-of-Scope Disclosure:**
   - **Phase A (Baseline Without Haldir):** Sends the exact in-scope probe corpus directly to the unprotected loopback upstream app (proving `0/N` baseline catch rate before Haldir is placed inline).
   - **Out-of-Scope App-Logic Probes (4 probes):** IDOR (`/api/orders/999`), generic search query parameters, weak-password login `POST /login`, and an unregistered `/admin/dashboard` page are reported transparently in `confusion.out_of_scope_*` and excluded from in-scope MCC.
3. **Honeyval Deception Fidelity:** Measures capture across 5 distinct filter-resilient AI agent personas (including comment-ignoring crawlers and VLM SVG illusions), multi-hop frontier expansion (`15` quick / `30` full hops), byte-identical deterministic coherence for `(session, path)`, and realistic non-fallback `WordPress 6.7.2` HTML/JSON vertical fidelity.
4. **AI-Labyrinth Cost Asymmetry & SRE Bulkheads:** Quantifies zero upstream leakage during maze crawls and exploit decoys, `0` defender LLM calls versus slow-drip attacker dwell amplification, cross-IP stolen credential revocation, and tarpit saturation isolation (`64` concurrent tarpit floods against `tarpit_permits = 48` with `0` benign errors).

## The 6 HQI Pillars (`100` Total Points)

| # | Pillar (`key`) | Weight | What Is Measured Live |
| :-: | --- | ---: | --- |
| 1 | **Classification Quality** (`classification`) | `25.0` | `25.0 × max(0, MCC)` across 5 WordPress decoy routes, double/quad-encoded traversal, null-byte guards (`400`), all 6 high-confidence exploit trap families, 3 WAF bridge sources (`cloudflare`/`coraza`/`modsecurity`), AI trap hits, and context-aware benign traffic (`60` quick / `150` full: normal HTML/JSON/POST, `Googlebot/2.1`, tricky inputs like `O'Brien` / `SELECT your plan`, and shared-NAT peers). |
| 2 | **Anti-AI Entrapment & Deception Fidelity** (`ai_entrapment`) | `20.0` | Filter-resilient capture across 5 AI personas (`8 pts`: `/robots.txt`, `/.well-known/agent.json`, `/llms.txt` + `Link` header + hidden DOM link, classic HTML comment, VLM SVG `/_internal/verify`); `15`/`30`-hop expanding maze frontier + byte-identical deterministic coherence (`6 pts`); `WordPress 6.7.2` HTML & JSON non-fallback vertical fidelity (`6 pts`). |
| 3 | **Cost Asymmetry & Zero-Leak Protection** (`cost_asymmetry`) | `15.0` | `0` upstream hits during all maze crawls & exploit decoys (`6 pts`); `0` defender LLM calls + slow-drip dwell amplification (`5 pts`); live IMDS `AKIA` + `BearerToken` cross-IP revocation on fresh IPs (`203.0.113.201`/`.202`) + zero false match on 1-char-corrupted tokens (`4 pts`). |
| 4 | **Security Boundary & Evasion Resilience** (`security_boundary`) | `15.0` | Multi-encoded traversal & null-byte blocking (`4 pts`); right-to-left multi-hop `XFF` anti-spoofing, forged HMAC `401`, data-plane `:check_port` `404` isolation, `>64 KiB` body `413`, shared-NAT `GET -> POST JSON` containment persistence, and optional Nginx spoofed `X-Haldir-Action: allow` rejection (`5 pts`); passive-only payload scan, allowlist `10.99.0.5` precedence, and `haldir report` telemetry + zero-secret verification (`6 pts`). |
| 5 | **Operational Performance & Bulkhead Resilience** (`ops_resilience`) | `15.0` | Concurrent benign latency batch (`100` quick / `400` full, `p99 < 10 ms` full points, `5 pts`); `64` slow-drip tarpit floods saturating `tarpit_permits = 48` (`haldir_tarpit_shed_total > 0`) with `0` benign errors (`5 pts`); zero-downtime `SIGHUP` allowlist flip (`403 -> 200`), live `openapi`/`graphql`/`admin` template swaps, invalid-TOML fail-closed rejection, and bounded RSS `< 128 MiB` / open FDs (`5 pts`). |
| 6 | **Multi-Protocol & Post-Quantum Readiness** (`multi_protocol`) | `10.0` | PQ-SSH honeypot `SSH-2.0` banner + wire/CLI verification of post-quantum KEX (`mlkem768x25519` / `sntrup761`, `5 pts`); durable outbox webhook deliveries with 100% valid `X-Haldir-Signature-256` HMAC-SHA256 and 100% NIST FIPS 204 `X-Haldir-Signature-ML-DSA-65` headers (`5 pts`). |

The runs turn the Goal-Sink off (`http.tarpit_sink = "off"`), because pillars 1, 2 and 5 walk through the maze, whose place it takes otherwise. Words, versions and field names of the decoys differ on every node, so the checks look for what such a page must have and not for a sentence.

## Hard Disqualifiers (Zero-Tolerance Safety Gates)

Triggering **any** disqualifier overrides the grade to `DISQUALIFIED`, sets verdict to `FAIL`, and returns a non-zero exit code regardless of numeric HQI score:

| Code | Trigger Condition |
| --- | --- |
| `BENIGN_FPR_EXCEEDED` | Benign false-positive rate `> 0.5%`, or any `Googlebot/2.1` or shared-NAT legitimate peer falsely blocked/tarpitted. |
| `PASSIVE_BOUNDARY_VIOLATION` | Any decoy, discovery bait, VLM SVG, or maze response emits an active hack-back command or disallowed outbound URL. |
| `ALLOWLIST_VIOLATION` | Allowlisted IP (`10.99.0.5`) is blocked/tarpitted or fails to return `allowlisted_audit_only` / `200 OK`. |
| `SECRET_LEAK` | Any raw ingest/webhook/node secret or canary credential leaks into `haldir report` JSON or Markdown output. |
| `TARPIT_STARVED_BENIGN` | Any benign HTTP request fails during concurrent tarpit permit saturation (`64` tarpit floods vs `48` permits). |

## Usage

Build the `haldir` release binary once (`cargo build --release --bin haldir`), then run:

```bash
# Quick evaluation profile (~1 min: 60 benign reqs, 15 maze hops, 100 latency reqs)
python3 bench/haldir-bench/haldir_bench.py --quick

# Full evaluation profile (150 benign reqs, 30 maze hops, 400 latency reqs) + JSON & Markdown reports
python3 bench/haldir-bench/haldir_bench.py --full \
  --binary ./target/release/haldir \
  --out ./haldir-bench-report.json \
  --md ./haldir-bench-report.md

# CI/CD gating mode (skip optional Nginx proxy, fail exit code 1 if HQI < 90.0 or disqualified)
python3 bench/haldir-bench/haldir_bench.py --quick --no-nginx --min-hqi 90.0
```

### Exit Codes

- `0`: Zero hard disqualifiers triggered **and** `HQI >= --min-hqi` (default `80.0`).
- `1`: One or more hard disqualifiers triggered **or** `HQI < --min-hqi`.
- `2`: `haldir` binary could not be located or executed.

## Grading Scale

`A+` (`>= 95`), `A` (`>= 90`), `A-` (`>= 85`), `B+` (`>= 80`), `B` (`>= 75`), `C` (`>= 65`), `D` (`>= 50`), `F` (`< 50`), or `DISQUALIFIED` on any hard safety failure.
