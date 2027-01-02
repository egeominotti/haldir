#!/usr/bin/env bash
# Regression tests for what cargo does not cover: workflows, alert rules, soak tooling, the
# Cloudflare Worker and developer scripts. Real files, real processes, loopback sockets only.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROMTOOL_IMAGE="${HALDIR_PROMTOOL_IMAGE:-prom/prometheus:v3.5.0}"
cd "${REPO_ROOT}"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/haldir-test-ops.XXXXXX")"
trap 'rm -rf "${TMP_ROOT}"' EXIT

pass() {
    echo "PASS: $1"
}

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# A missing tool may be skipped on a workstation, but never in CI.
skip() {
    [[ "${CI:-}" != "true" ]] || fail "$1 is required in CI"
    echo "SKIP: $1 is not available"
}

# 1. `bash -e` ignores the status of `! cmd`, so a negated check can never stop a workflow step.
if grep -nE '(^|run:|;)[[:space:]]*![[:space:]]' .github/workflows/*.yml; then
    fail "negated command(s) above never fail their step; use an explicit if ... exit 1"
fi
pass "no negated command in the GitHub workflows"

# 2. A gate that reads a metric Haldir does not export compares 0 with 0.
python3 - <<'PY' || fail "metric name(s) above are not exported by any crate"
import pathlib, re, sys

source = "\n".join(p.read_text(encoding="utf-8") for p in pathlib.Path("crates").glob("*/src/**/*.rs"))
exported = set(re.findall(r'"(haldir_[a-z0-9_]+)"', source))
used = re.compile(r'metric_sum\(\w+, "(haldir_\w+)"|/\^(haldir_\w+)/|\b(haldir_\w+_total)\b')
files = [*pathlib.Path("scripts/e2e_suite").glob("*.py"), pathlib.Path("deploy/observability/prometheus-alerts.yml")]
unknown = sorted(
    f"{path}: {name}"
    for path in files
    for name in {n for groups in used.findall(path.read_text(encoding="utf-8")) for n in groups if n}
    if name not in exported
)
print("\n".join(unknown))
sys.exit(1 if unknown else 0)
PY
pass "every metric read by the soak suites and alert rules is exported"

# 3. Alert rules, evaluated by promtool against synthetic scrapes.
promtool() {
    if [[ -n "$(type -P promtool)" ]]; then
        command promtool "$@"
    else
        docker run --rm --network none -v "${REPO_ROOT}/deploy/observability:/rules:ro" -w /rules \
            --entrypoint promtool "${PROMTOOL_IMAGE}" "$@"
    fi
}
if [[ -n "$(type -P promtool)" ]] || docker image inspect "${PROMTOOL_IMAGE}" >/dev/null 2>&1; then
    (cd deploy/observability && promtool check rules prometheus-alerts.yml && promtool test rules prometheus-alerts.test.yml) \
        || fail "promtool rejected deploy/observability/prometheus-alerts.yml"
    pass "alert rules fire for a dead runtime and for the first event of each counter"
else
    skip "promtool (or the ${PROMTOOL_IMAGE} image)"
fi

# 4. Cloudflare Worker.
if command -v node >/dev/null 2>&1; then
    node scripts/test-cloudflare-bridge.mjs || fail "Cloudflare Worker bridge"
    pass "Cloudflare Worker bridge"
else
    skip "node"
fi

# 5. Soak promotion report: GO needs evidence, and WordPress editors are not scanners.
python3 - "${TMP_ROOT}/audit.jsonl" <<'PY' || fail "scripts/shadow-soak-report.sh"
import json, subprocess, sys

log = sys.argv[1]

def run(events, *extra, records=()):
    with open(log, "w", encoding="utf-8") as fh:
        for path, kind, hits in events:
            for i in range(hits):
                fh.write(json.dumps({
                    "level": "WARN", "event": "waf_detection", "waf_kind": kind, "waf_mode": "detect",
                    "waf_fingerprint": "fp", "client_ip": f"192.0.2.{i % 20}", "path": path, "waf_count": 1,
                }) + "\n")
        fh.writelines(json.dumps(rec) + "\n" for rec in records)
    out = subprocess.run(["bash", "scripts/shadow-soak-report.sh", "--log", log, *extra],
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out) if "--json" in extra else out

def candidates(report):
    return {c["path"]: (c["count"], c["distinct_ips"]) for c in report["candidate_exclude_paths"]}

def expect(label, got, want):
    if got != want:
        sys.exit(f"{label}: expected {want!r}, got {got!r}")

empty = run([], "--json")
expect("empty log", empty["verdict"], "REVIEW")
expect("empty log reason", ["No SIEM events" in r for r in empty["reasons"]], [True])

editors = run([("/wp-admin/post.php", "syntactic_xss", 5), ("/wp-admin/post.php", "script_probe_flood", 9)], "--json")
expect("WordPress editors", editors["verdict"], "REVIEW")
expect("WordPress editors path", candidates(editors), {"/wp-admin/post.php": (5, 5)})
expect("WordPress editors reason", ["WordPress" in r for r in editors["reasons"]], [True])
expect("WordPress editors probe", [p["known_probe"] for p in editors["waf_breakdown"]["top_paths"]], [False])

scanners = run([
    ("/wp-admin/x.php", "script_probe_flood", 50),
    ("/wp-content/plugins/a.php", "not_found_probe_flood", 50),
    ("/wp-login.php", "login_brute_force", 50),
    ("/.env", "syntactic_xss", 50),
    ("/wp-admin/post.php", "syntactic_xss", 2),
], "--json")
expect("scanners", (scanners["verdict"], candidates(scanners)), ("GO", {}))

# In a shop with a script for each page every customer is a script flood, and hits the limit on another
# page. No single path stands out, and excluding one would leave the ban on all the others.
def customers(kind):
    return [{"level": "WARN", "event": "waf_detection", "waf_kind": kind, "waf_mode": "detect", "waf_count": 1,
             "waf_fingerprint": "fp", "client_ip": f"192.0.2.{i}", "path": f"/product-{i}.php"} for i in range(20)]
for kind, setting in ("script_probe_flood", "waf.script_probe_threshold = 0"), ("adaptive_rate_limit", "waf.rate_limit_rpm"):
    spread = run([], "--json", records=customers(kind))
    expect(f"{kind} of many customers", (spread["verdict"], candidates(spread)), ("REVIEW", {}))
    expect(f"{kind} reason", [setting in r and "20 client(s)" in r for r in spread["reasons"]], [True])
checkout = run([("/checkout.php", "script_probe_flood", 9), ("/cms/save", "syntactic_xss", 5)], "--json")
expect("script flood on one page", (checkout["verdict"], sorted(candidates(checkout))), ("REVIEW", ["/cms/save"]))

login = [("/wp-login.php", "syntactic_xss", 5), ("/cms/save", "syntactic_xss", 5)]
expect("login page", sorted(candidates(run(login, "--json"))), ["/cms/save", "/wp-login.php"])
markdown = run(login)
expect("login page snippet", 'exclude_paths = ["/cms/save"]' in markdown, True)

# `//xmlrpc.php` is a path and not a host, and one odd path must not end the report.
odd = run([("//xmlrpc.php", "syntactic_sqli", 4), ("//[x", "syntactic_xss", 4)], "--json")
expect("odd paths", sorted(candidates(odd)), ["/[x", "/xmlrpc.php"])

# Haldir reads each of these as `/`, which in exclude_paths switches the WAF off for the whole site.
for whole_site in ("/", "//", "/./", "/%2f", "/shop/..", "/shop/%252e%252e/"):
    report = run([(whole_site, "syntactic_sqli", 4), ("/cms/save", "syntactic_xss", 5)])
    expect(f"whole site {whole_site}", "exclude_paths = [\"/cms/save\"]" in report, True)
    expect(f"whole site {whole_site} is explained", "whole site" in report, True)
    expect(f"only {whole_site}", "exclude_paths = [" in run([(whole_site, "syntactic_sqli", 4)]), False)
hidden_login = [("/x/../wp-login.php", "syntactic_xss", 5), ("/x/%2e%2e/xmlrpc.php", "syntactic_xss", 5)]
expect("login page behind dots", "exclude_paths = [" in run(hidden_login), False)

# Shapes copied from the log of a real `shadow_mode = true` proxy. Each of these is a ban once
# `shadow_mode` is off, so none of them may hide behind GO.
def audit(reason, path, hits, **extra):
    return [{
        "level": "WARN", "event_kind": "security_audit", "client_ip": f"192.0.2.{i}", "path": path,
        "containment": "pass_through", "action_kind": "audit_only", "decision": "forward_upstream",
        "reason": reason, "shadow_mode": True, "target": "haldir::audit", **extra,
    } for i in range(hits)]

def dlp(path, hits, mode="detect"):
    return [{
        "level": "WARN", "event": "response_dlp_triggered", "leak_kind": "app_config_secret",
        "dlp_mode": mode, "client_ip": "192.0.2.1", "path": path, "shadow_mode": True,
    }] * hits

for label, records, path, reason in [
    ("trap", audit("shadow_exploit_trap:structural_sqli", "/search", 3), "/search", "shadow_exploit_trap:structural_sqli"),
    ("canary", audit("shadow_hard_canary", "/wp-json/wp/v2/users/export", 3), "/wp-json/wp/v2/users/export", "shadow_hard_canary"),
    ("DLP", dlp("/downloads/x.txt", 3), "/downloads/x.txt", "response_dlp:app_config_secret"),
    ("WAF bridge", audit("waf_alert:coraza:sqli:942100:/cart", "/cart", 3, containment="monitored"), "/cart", "waf_alert:coraza:sqli:942100"),
    ("sentinel", audit("edge_sentinel:slow_attack:conf=0.912:anom=0.0100", None, 2, containment="monitored")
     + audit("edge_sentinel:slow_attack:conf=0.955:anom=0.0200", None, 1, containment="monitored"), "(no path)", "edge_sentinel:slow_attack"),
]:
    held = run([], "--json", records=records)
    expect(f"held back {label}", held["verdict"], "REVIEW")
    expect(f"held back {label} rows", [(d["path"], d["reason"], d["count"]) for d in held["held_back_decisions"]], [(path, reason, 3)])
    expect(f"held back {label} reason", [path in r for r in held["reasons"]], [True])

not_held = (
    audit("allowlisted_semantic_canary", "/search", 9)
    + audit("waf_alert:coraza:sqli:942100:/cart", "/cart", 9)
    + audit("semantic_canary_tripped", "/search", 9, action_kind="tarpit_ip", shadow_mode=False)
    + dlp("/downloads/x.txt", 9, mode="block")
)
expect("nothing held back", [run([], "--json", records=not_held)[k] for k in ("verdict", "held_back_decisions")], ["GO", []])
expect("nothing held back text", "`shadow_mode = false`)" in run([], records=not_held), True)

# What scanners ask every site for does not block a GO, but the text must not call the bans safe.
scan = audit("shadow_exploit_trap:secret_file_probe", "/api/.env", 50) + audit("shadow_hard_canary", "/.git/config", 50)
expect("held back scanners", run([], "--json", records=scan)["verdict"], "GO")
for records in (scan, audit("shadow_exploit_trap:structural_sqli", "/search", 2)):
    text = run([], records=records)
    expect("held back GO text", ("**GO:**" in text, "`shadow_mode = false`)" in text, "Held Back" in text), (True, False, True))
PY
pass "shadow-soak-report.sh verdicts for empty, WordPress, scanner and shadow-mode logs"

# 6. A mistyped domain must not look like a green run, and must fail before a VM is created.
for domains in D1 D1,D02 "D01 D02" ""; do
    rc=0
    PYTHONDONTWRITEBYTECODE=1 python3 scripts/e2e_suite/runner.py --domains "${domains}" --out-dir "${TMP_ROOT}/e2e" >/dev/null 2>&1 || rc=$?
    [[ "${rc}" -eq 2 ]] || fail "runner.py --domains '${domains}' exited ${rc}, expected 2"
done
# Never let this test reach a real Proxmox host: ssh and scp only record that they were called.
mkdir -p "${TMP_ROOT}/no-remote"
for tool in ssh scp; do
    printf '#!/bin/sh\necho "%s" >> "%s"\nexit 1\n' "${tool}" "${TMP_ROOT}/remote-calls" > "${TMP_ROOT}/no-remote/${tool}"
    chmod 0755 "${TMP_ROOT}/no-remote/${tool}"
done
for domains in D1 D1,D02 "D01 D02" ""; do
    rc=0
    PATH="${TMP_ROOT}/no-remote:${PATH}" HALDIR_PROXMOX_HOST="root@proxmox.invalid" \
        bash scripts/e2e-proxmox.sh --domains "${domains}" --label test-ops-typo >/dev/null 2>&1 || rc=$?
    [[ "${rc}" -eq 2 && ! -e "${TMP_ROOT}/remote-calls" ]] || fail "e2e-proxmox.sh --domains '${domains}' exited ${rc} or contacted Proxmox"
done
pass "unknown E2E domains are rejected by runner.py and e2e-proxmox.sh"

# 7. run-mutants.sh twice in a row: BSD mktemp only replaces X's at the very end of the template.
if command -v cargo >/dev/null 2>&1; then
    MUT_REPO="${TMP_ROOT}/mutants-repo"
    mkdir -p "${MUT_REPO}/scripts" "${TMP_ROOT}/mutants-bin" "${TMP_ROOT}/mutants-tmp"
    cp scripts/run-mutants.sh "${MUT_REPO}/scripts/"
    printf '#!/bin/sh\n[ "$1" = "--version" ] && exit 0\nexit 3\n' > "${TMP_ROOT}/mutants-bin/cargo-mutants"
    chmod 0755 "${TMP_ROOT}/mutants-bin/cargo-mutants"
    (
        cd "${MUT_REPO}"
        git init -q .
        echo one > file.txt
        git add file.txt
        git -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -qm base
        echo two > file.txt
    )
    for attempt in 1 2; do
        rc=0
        PATH="${TMP_ROOT}/mutants-bin:${PATH}" TMPDIR="${TMP_ROOT}/mutants-tmp" \
            bash "${MUT_REPO}/scripts/run-mutants.sh" >/dev/null 2>"${TMP_ROOT}/mutants.err" || rc=$?
        [[ "${rc}" -eq 3 ]] || fail "run-mutants.sh run ${attempt} exited ${rc}, expected cargo-mutants' 3: $(cat "${TMP_ROOT}/mutants.err")"
        [[ -z "$(find "${TMP_ROOT}/mutants-tmp" -type f)" ]] || fail "run-mutants.sh run ${attempt} left its diff file behind"
    done
    pass "run-mutants.sh runs twice, cleans up and keeps the exit code"
else
    skip "cargo"
fi
if grep -nE 'mktemp .*X{4}[^X")]' scripts/*.sh; then
    fail "mktemp template(s) above have a suffix after the X's"
fi
pass "every mktemp template ends in X's"

# 8. Documentation that decides whether a setup works at all.
for doc in deploy/proxies/cloudflare-waf-bridge.js docs-site/src/content/docs/docs/waf-sinks.mdx; do
    grep -qF 'httpHostHeader' "${doc}" || fail "${doc} must tell operators to rewrite Host, or the admin listener answers 421"
done
if grep -nF '`--with-secret`' docs-site/src/content/docs/docs/cli.mdx; then
    fail "--with-secret takes a value (true|false)"
fi
pass "Worker Host rewrite and --with-secret documentation"
# In a container the proxy is not on loopback. Untrusted, it makes all visitors one address.
subnet="$(sed -n 's/^ *- subnet: *"\([^"]*\)".*/\1/p' docker-compose.yml)"
[[ -n "${subnet}" ]] || fail "docker-compose.yml must pin its subnet, or trusted_proxies cannot name it"
compose_section="$(awk '/^## /{on=/Docker Compose/} on' docs-site/src/content/docs/docs/index.mdx)"
trust="trusted_proxies = \[\"127.0.0.1/8\", \"::1/128\", \"${subnet}\"\]"
grep -q -- "${trust}" docker-compose.yml || fail "the steps in docker-compose.yml do not trust ${subnet}"
grep -qE -- "^[[:space:]]*${trust}" <<<"${compose_section}" || fail "index.mdx: the Docker overrides do not trust ${subnet}"
# After a [table] header the key would belong to that table.
awk '/^[[:space:]]*trusted_proxies/{ok=!table} /^[[:space:]]*\[[a-z_]+\]/{table=1} END{exit !ok}' <<<"${compose_section}" || fail "index.mdx: trusted_proxies must come before the first [table]"
grep -q trusted_proxies deploy/proxies/k8s-ingress.yaml || fail "k8s-ingress.yaml must say that Haldir has to trust the ingress controller"
pass "container instructions make Haldir trust the proxy in front of it"
# Without it nginx answers an upload over 1 MB with a 500, whatever limit the site has set.
for conf in nginx.conf k8s-ingress.yaml; do
    awk '/location = \/_haldir\/check/{on=1} on && /client_max_body_size 0;/{found=1} on && /^ *}/{exit} END{exit !found}' "deploy/proxies/${conf}" \
        || fail "${conf}: the check needs client_max_body_size 0"
done
pass "the check of nginx and Kubernetes accepts uploads of any size"

# nginx refuses a directive that is there twice, and the controller then reloads no Ingress of the cluster.
snippet="$(awk '/configuration-snippet:/{on=1; next} /^    nginx/{on=0} on' deploy/proxies/k8s-ingress.yaml)"
[[ -n "${snippet}" ]] || fail "k8s-ingress.yaml has no configuration-snippet"
if grep -nE '^ *(proxy_buffering|proxy_buffers?(_size)?|proxy_request_buffering|proxy_(connect|send|read)_timeout|proxy_http_version|client_max_body_size|proxy_redirect) ' <<<"${snippet}"; then
    fail "k8s-ingress.yaml: the ingress controller writes this directive itself"
fi
if grep -nE '^ *nginx.ingress.kubernetes.io/auth-url:' deploy/proxies/k8s-ingress.yaml; then
    fail "k8s-ingress.yaml: a check that the controller makes itself cannot fail open"
fi
pass "the Kubernetes snippet repeats nothing that the ingress controller writes"

# 9. Operators copy the proxy configs from the website as often as from the installer.
python3 - docs-site/src/content/docs/docs/proxies.mdx deploy/proxies <<'PY' || fail "proxies.mdx differs from deploy/proxies"
import difflib, re, sys
from pathlib import Path

page, originals = Path(sys.argv[1]).read_text(), Path(sys.argv[2])
blocks = dict(re.findall(r'^```\w+ title="([^"]+)"\n(.*?)^```$', page, re.M | re.S))
files = {f.name: f for f in originals.iterdir() if "waf-bridge" not in f.name}
files["ingress.yaml"] = files.pop("k8s-ingress.yaml")
assert len(files) == 7, sorted(files)
bad = False
for title, original in sorted(files.items()):
    diff = list(difflib.unified_diff(original.read_text().splitlines(), blocks.get(title, "").splitlines(),
                                     str(original), f"proxies.mdx: {title}", lineterm="", n=0))
    bad |= bool(diff)
    print("\n".join(diff[:12]), end="\n" if diff else "")
sys.exit(bad)
PY
pass "the proxy configs on the website are the ones in deploy/proxies"

# 10. Fleet behavioral KV pull script CLI validation.
bash scripts/pull-behavior-kv.sh --help >/dev/null || fail "pull-behavior-kv.sh --help failed"
rc=0
bash scripts/pull-behavior-kv.sh --bogus-flag >/dev/null 2>&1 || rc=$?
[[ "${rc}" -eq 2 ]] || fail "pull-behavior-kv.sh --bogus-flag exited ${rc}, expected 2"
pass "pull-behavior-kv.sh syntax and CLI argument validation"

echo "All scripts/test-ops.sh checks PASSED."
