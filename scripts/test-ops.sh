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

def run(events, *extra):
    with open(log, "w", encoding="utf-8") as fh:
        for path, kind, hits in events:
            for i in range(hits):
                fh.write(json.dumps({
                    "level": "WARN", "event": "waf_detection", "waf_kind": kind, "waf_mode": "detect",
                    "waf_fingerprint": "fp", "client_ip": f"192.0.2.{i % 20}", "path": path, "waf_count": 1,
                }) + "\n")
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

login = [("/wp-login.php", "syntactic_xss", 5), ("/cms/save", "syntactic_xss", 5)]
expect("login page", sorted(candidates(run(login, "--json"))), ["/cms/save", "/wp-login.php"])
markdown = run(login)
expect("login page snippet", 'exclude_paths = ["/cms/save"]' in markdown, True)
PY
pass "shadow-soak-report.sh verdicts for empty, WordPress and scanner logs"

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

echo "All scripts/test-ops.sh checks PASSED."
