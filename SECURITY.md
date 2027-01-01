# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes, in the latest release |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Please **do not** open public GitHub issues or pull requests for suspected security vulnerabilities.

Report security issues privately via **GitHub Security Advisories** for `egeominotti/haldir`:

- <https://github.com/egeominotti/haldir/security/advisories/new>

Include as much of the following as possible:

- Affected version / commit and deployment mode (`standalone`, `inline`, or `forward_auth`).
- Minimal reproduction steps or sanitized configuration (`haldir.toml`, with all secrets redacted).
- Impact assessment (e.g., fail-open bypass, control-plane exposure, sanitizer escape, panic/DoS, or privilege boundary issue).

## Threat Model & Strictly Passive Legal Boundary

Haldir is designed for production perimeters with explicit safety invariants:

- **Strictly passive deception (`PassiveOnlySanitizer` / `SafeDeceptionPayload`)**: Every tarpit and optional LLM deception payload must pass `PassiveOnlySanitizer::sanitize` in `crates/haldir-core/src/tarpit/sanitizer.rs` (the sole constructor of `SafeDeceptionPayload`). It rejects reverse shells, active hack-back commands targeting attacker hosts, and outbound exfiltration URLs across both raw and normalized escape views, failing closed to static Tier-0 responses.
- **No hack-back**: Haldir wastes attacker time and collects passive telemetry only; it never executes commands against attacker infrastructure.
- **Prompt-injection isolation**: Optional LLM escalation wraps attacker input inside an untrusted data-only `untrusted_attacker_input` JSON field with zero tool, shell, or network access, bounded by concurrency/token bulkheads and circuit breakers.
- **Fail-open inline, fail-closed startup**: Runtime faults or decision timeouts on inline or forward-auth checks fail open to allow non-blocked traffic, whereas invalid configs, partial TLS settings, or missing required secrets fail closed at startup.
- **Memory & panic safety**: Userspace crates forbid `unsafe_code` (`clippy::unwrap_used`, `expect_used`, and `panic` denied outside tests).

## Verifying Releases

Prebuilt release artifacts (`SHA256SUMS` and Sigstore build provenance attestations) are published on GitHub Releases for `egeominotti/haldir`:

1. Download and inspect the pinned release tag before running any installer:

```bash
TAG=v0.3.23   # the release that you install
curl -fsSLO "https://github.com/egeominotti/haldir/releases/download/${TAG}/install.sh"
less install.sh
sh install.sh --version "$TAG" --verify-attestation
```

2. To verify a downloaded release archive manually with `sha256sum` and GitHub CLI (`gh`):

```bash
curl -fsSLO "https://github.com/egeominotti/haldir/releases/download/${TAG}/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify <haldir-archive.tar.gz> --repo egeominotti/haldir
```

## Production Deployment Hardening Checklist

- [ ] **Separate data-plane and control-plane listeners**: Bind `http.check_listen_addr` (`127.0.0.1:9091`, `/_haldir/check` only) and/or `http.check_unix_socket` (`/run/haldir/check.sock`, mode `0660`) separately from `http.admin_listen_addr` (`127.0.0.1:9090`, `/metrics`, `/_haldir/ingest/canary-trip`, `/_haldir/ingest/waf-alert`). Keep all internal listeners on loopback, Unix sockets, or a private management interface—never expose them publicly.
- [ ] **Read proxy decisions from upstream headers only**: In Nginx/Caddy/Traefik/Envoy/HAProxy, branch on the auth response header (e.g., `$upstream_http_x_haldir_action`), never client-supplied request headers.
- [ ] **Run as non-root with minimal privileges**:
  - **Container (`docker-compose.yml` / `Dockerfile`)**: Distroless `USER 65532:65532`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and loopback-only host bindings for `9090` and `9091`.
  - **Linux `systemd` (`install.sh --systemd`)**: Dedicated `haldir` system user with hardened `haldir.service` (`1.1 OK` exposure score verified on Debian 13 `systemd` 257 and Ubuntu 24.04 `systemd` 255).
- [ ] **Protect keys and keep secrets out of TOML**: Keep `haldir-node.key`, `haldir-mldsa65.sk`, and `ssh_host_{ed25519,ecdsa,rsa}_key` at mode `0600` (and `haldir.toml` at `0640`). Configure all secrets via `*_env` or `{VAR}_FILE` environment variables rather than literal TOML values.
- [ ] **Configure `allowlist_cidrs` and `trusted_proxies`**: Explicitly include internal networks, healthcheck probes, and management CIDRs in `allowlist_cidrs`, and restrict `trusted_proxies` to your actual reverse-proxy peers.
- [ ] **Stage rollouts in shadow mode**: Start with `shadow_mode = true` (default for `inline` and `forward_auth`), `firewall_dry_run = true`, and `nat_safe_inline_blocking = true` on shared-NAT deployments before enabling active enforcement.
