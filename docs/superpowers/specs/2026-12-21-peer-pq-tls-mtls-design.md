# Peer-to-Peer PQ-TLS 1.3 & mTLS Transport Design (`v0.2.19`)

## Intent

Make Haldir Peer-to-Peer Threat Federation ("Herd Immunity") 100% self-contained over **any** network — public internet, multi-cloud VPS, private VPC, LAN, or Tailscale — without requiring Tailscale, an external VPN, Let's Encrypt DNS, or a reverse proxy in front of `:9092`.

## Chosen Approach (Approach 1 — Native PQ-TLS 1.3 + Optional mTLS Built Into Haldir)

Rejected alternatives:
- **Reverse proxy (Caddy/Nginx) in front of `:9092`**: requires external proxy wiring, public DNS/ACME or Cloudflare WAF exceptions on every node.
- **OS-level WireGuard (`wg0`)**: adds an external network daemon and key/routing lifecycle outside Haldir.

Selected design:
1. **Inbound PQ-TLS 1.3 + Optional Mandatory mTLS (`[http]`)**:
   - `peer_tls_cert_path`, `peer_tls_key_path`: wraps `http.peer_listen_addr` in TLS 1.3-only `aws-lc-rs` (`X25519MLKEM768` preferred first, ALPN `http/1.1`), rotatable zero-downtime via `SIGHUP` (`ArcSwap<Option<TlsAcceptor>>`).
   - `peer_tls_client_ca_path` (optional): enables strict **mutual TLS (mTLS)** via `rustls::server::WebPkiClientVerifier` — peers without a valid Mesh-CA-signed client certificate fail closed during the TLS 1.3 handshake before any HTTP bytes are parsed.
   - `peer_listen_addr` also enforces `max_connections_per_ip` to defend internet-exposed peer ports against Slowloris floods.
2. **Outbound PQ-TLS 1.3 + Pinned Mesh CA + mTLS (`[enforce]`)**:
   - `peer_ca_cert_path`: pins `PeerSyncEnforcer`'s `rustls::ClientConfig` (`TLS 1.3` + `X25519MLKEM768`) exclusively to the private Mesh CA (preventing public CA MITM).
   - `peer_client_cert_path`, `peer_client_key_path`: presents the node's mTLS client certificate.
   - **Fail-closed plaintext guard**: `PeerSyncEnforcer` rejects `http://` URLs targeting non-private/non-mesh hosts (only `localhost`, loopback, RFC 1918, RFC 6598 `100.64.0.0/10`, link-local, and IPv6 ULA `fc00::/7` may use `http://`; public IPs and public hostnames MUST use `https://`).
3. **Zero-Dependency Built-In Mesh PKI CLI (`haldir peer init-tls` / `haldir peer issue-cert`)**:
   - Pure-Rust, zero-`unsafe`, zero-`ring`, zero-new-crate X.509 v3 Ed25519 CA + node certificate generator backed by `aws-lc-rs` already linked into Haldir.
   - Generates `peer-ca.crt` (`0644`), `peer-ca.key` (`0600`), per-node `<name>.crt` (`0644`, `serverAuth` + `clientAuth`, IPv4/IPv6/DNS SANs), `<name>.key` (`0600`), and optional shared `haldir-peer.key` (`0600`).
4. **Landlock & `haldir doctor` Parity**:
   - Pre-Tokio Linux Landlock `ABI::V5` (`sandbox.rs`) adds RO allowlist rules for `peer_secret_env` (`*_FILE`) and all 6 peer TLS/CA/client PEM paths.
   - `haldir doctor` checks PEM validity, `0600`/symlink hygiene, `User=haldir` readability (`svc_perms`), and suppresses the wildcard `0.0.0.0:9092` warning when `peer_tls_cert_path` is active (reporting `PQ-TLS 1.3` / `PQ-mTLS 1.3`).
