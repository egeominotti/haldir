#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTALL_SH="${REPO_ROOT}/scripts/install.sh"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/haldir-test-install.XXXXXX")"
SERVER_PID=""
cleanup() {
    if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
    fi
    if [[ -n "${TMP_ROOT}" && -d "${TMP_ROOT}" ]]; then
        rm -rf "${TMP_ROOT}"
    fi
}
trap cleanup EXIT

pass() {
    echo "PASS: $1"
}

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# 1. Strict POSIX syntax check.
sh -n "${INSTALL_SH}"
pass "sh -n scripts/install.sh"

# 2. Detect matching platform artifact name.
case "$(uname -s):$(uname -m)" in
    Darwin:arm64) BIN_NAME="haldir-darwin-arm64" ;;
    Darwin:x86_64)
        if [[ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" == "1" ]]; then
            BIN_NAME="haldir-darwin-arm64"
        else
            BIN_NAME="haldir-darwin-x64"
        fi
        ;;
    Linux:x86_64|Linux:amd64) BIN_NAME="haldir-linux-x64" ;;
    Linux:aarch64|Linux:arm64) BIN_NAME="haldir-linux-arm64" ;;
    *) fail "unsupported host platform $(uname -s)/$(uname -m)" ;;
esac
if [[ "$(uname -s)" == "Linux" ]]; then
    if [[ -f /etc/alpine-release ]] || (ldd --version 2>&1 || true) | grep -qi musl; then
        BIN_NAME="${BIN_NAME}-musl"
    else
        for musl_ld in /lib/ld-musl-*.so.1; do
            if [[ -e "${musl_ld}" ]]; then
                BIN_NAME="${BIN_NAME}-musl"
                break
            fi
        done
    fi
fi
ARCHIVE_NAME="${BIN_NAME}.tar.gz"

# 3. CLI help, dry-run, and dry-run --systemd assertions.
help_out="$("${INSTALL_SH}" --help)"
printf '%s\n' "${help_out}" | grep -q 'egeominotti/haldir' || fail "--help missing repo name"
dry_out="$("${INSTALL_SH}" --dry-run --version 0.1.0 --bin-dir "${TMP_ROOT}/dry")"
printf '%s\n' "${dry_out}" | grep -qF "${ARCHIVE_NAME}" || fail "--dry-run missing archive name"
unit_out="$("${INSTALL_SH}" --dry-run --systemd --version 0.1.0)"
for key in \
    'ExecReload=/bin/kill -HUP $MAINPID' \
    'UMask=0077' \
    'NoNewPrivileges=true' \
    'PrivateDevices=true' \
    'ProtectSystem=strict' \
    'ProtectClock=true' \
    'ProtectKernelLogs=true' \
    'ProtectHostname=true' \
    'ProtectProc=invisible' \
    'ProcSubset=pid' \
    'PrivateUsers=true' \
    'RestrictNamespaces=true' \
    'RestrictRealtime=true' \
    'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' \
    'SystemCallArchitectures=native' \
    'SystemCallFilter=@system-service' \
    'MemoryDenyWriteExecute=true' \
    'ReadWritePaths=/var/lib/haldir' \
    'CapabilityBoundingSet=' \
    'MemoryMax=256M' \
    'TasksMax=256'
do
    printf '%s\n' "${unit_out}" | grep -qF "${key}" || fail "--dry-run --systemd missing '${key}'"
done
pass "--help, --dry-run, and --dry-run --systemd hardening keys"

# 4. Reject invalid --version and insecure/spoofed HTTP base URLs.
if "${INSTALL_SH}" --dry-run --version '../evil' >/dev/null 2>&1; then
    fail "expected invalid --version '../evil' to fail"
fi
for bad_url in \
    'http://example.com' \
    'http://127.0.0.1:80@evil.com' \
    'http://localhost:80@evil.com' \
    'http://127.0.0.1.evil.com'
do
    if HALDIR_DOWNLOAD_BASE="${bad_url}" "${INSTALL_SH}" --dry-run >/dev/null 2>&1; then
        fail "expected insecure HALDIR_DOWNLOAD_BASE='${bad_url}' to fail"
    fi
done
pass "rejected invalid --version and insecure/userinfo HTTP URLs"

# 5. Build real loopback HTTP server serving release archives, SHA256SUMS, and /releases/latest 302.
WWW="${TMP_ROOT}/www"
REL_DIR="${WWW}/releases/download/v0.1.0"
mkdir -p "${REL_DIR}"

make_fake_release() {
    local dest_dir="$1"
    local mode="$2"
    python3 - "${dest_dir}" "${BIN_NAME}" "${ARCHIVE_NAME}" "${mode}" <<'PY'
import hashlib, io, os, sys, tarfile

dest_dir, bin_name, archive_name, mode = sys.argv[1:5]
os.makedirs(dest_dir, exist_ok=True)
archive_path = os.path.join(dest_dir, archive_name)

with tarfile.open(archive_path, "w:gz") as tf:
    if mode == "good":
        script = b"#!/bin/sh\necho 'haldir 0.1.0'\n"
        info = tarfile.TarInfo(name=bin_name)
        info.mode = 0o755
        info.size = len(script)
        tf.addfile(info, io.BytesIO(script))
    elif mode == "broken":
        script = b"#!/bin/sh\nexit 1\n"
        info = tarfile.TarInfo(name=bin_name)
        info.mode = 0o755
        info.size = len(script)
        tf.addfile(info, io.BytesIO(script))
    elif mode == "traversal":
        bad = tarfile.TarInfo(name="../evil")
        bad.size = 4
        tf.addfile(bad, io.BytesIO(b"nope"))
        for i in range(260):
            info = tarfile.TarInfo(name=f"filler_{i:04d}.txt")
            data = (f"filler {i} " * 16).encode()
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    elif mode == "symlink":
        sym = tarfile.TarInfo(name=bin_name)
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    elif mode == "hardlink":
        lnk = tarfile.TarInfo(name=bin_name)
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "haldir"
        tf.addfile(lnk)
    elif mode == "extra":
        for name in (bin_name, "README.txt"):
            info = tarfile.TarInfo(name=name)
            info.mode = 0o755
            info.size = 4
            tf.addfile(info, io.BytesIO(b"test"))

digest = hashlib.sha256(open(archive_path, "rb").read()).hexdigest()
if mode == "badsum":
    digest = "0" * 64
with open(os.path.join(dest_dir, "SHA256SUMS"), "w") as fh:
    fh.write(f"{digest}  {archive_name}\n")
PY
}

PORT_FILE="${TMP_ROOT}/server.port"
python3 - "${WWW}" "${PORT_FILE}" <<'PY' &
import functools, http.server, os, sys

root, port_file = sys.argv[1], sys.argv[2]

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_HEAD(self):
        if self.path == "/releases/latest":
            self.send_response(302)
            self.send_header("Location", "/releases/tag/v0.1.0")
            self.end_headers()
            return
        if self.path == "/releases/tag/v0.1.0":
            self.send_response(200)
            self.end_headers()
            return
        super().do_HEAD()

    def do_GET(self):
        if self.path == "/releases/latest":
            self.send_response(302)
            self.send_header("Location", "/releases/tag/v0.1.0")
            self.end_headers()
            return
        if self.path == "/releases/tag/v0.1.0":
            self.send_response(200)
            self.end_headers()
            return
        super().do_GET()

    def log_message(self, fmt, *args):
        pass

handler = functools.partial(Handler, directory=root)
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
with open(port_file, "w") as fh:
    fh.write(str(httpd.server_address[1]))
httpd.serve_forever()
PY
SERVER_PID=$!

for _ in $(seq 1 50); do
    if [[ -s "${PORT_FILE}" ]]; then
        break
    fi
    sleep 0.05
done
[[ -s "${PORT_FILE}" ]] || fail "loopback HTTP server failed to start"
PORT="$(cat "${PORT_FILE}")"
BASE_URL="http://127.0.0.1:${PORT}"

# 6. Good release: --version 0.1.0, idempotent re-run, PATH update, --no-modify-path, --uninstall.
make_fake_release "${REL_DIR}" "good"
FAKE_HOME="${TMP_ROOT}/home"
mkdir -p "${FAKE_HOME}"
TEST_BIN_DIR="${TMP_ROOT}/install-bin"
HOME="${FAKE_HOME}" SHELL="/bin/zsh" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --bin-dir "${TEST_BIN_DIR}" >/dev/null
[[ "$("${TEST_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "installed fake binary did not return haldir 0.1.0"
grep -qF "# haldir" "${FAKE_HOME}/.zshrc" || fail "expected # haldir entry in .zshrc"

# Idempotent second run reports Already up to date and does not duplicate .zshrc line.
out_idemp="$(HOME="${FAKE_HOME}" SHELL="/bin/zsh" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --bin-dir "${TEST_BIN_DIR}")"
printf '%s\n' "${out_idemp}" | grep -q "Already up to date" || fail "expected 'Already up to date' on second run"
[[ "$(grep -c '# haldir' "${FAKE_HOME}/.zshrc")" -eq 1 ]] || fail "duplicate # haldir entries in .zshrc"
pass "loopback --version 0.1.0 install, idempotency, and .zshrc PATH update"

# latest redirect + --no-modify-path.
FAKE_HOME2="${TMP_ROOT}/home2"
mkdir -p "${FAKE_HOME2}"
LATEST_BIN_DIR="${TMP_ROOT}/latest-bin"
HOME="${FAKE_HOME2}" SHELL="/bin/zsh" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --no-modify-path --bin-dir "${LATEST_BIN_DIR}" >/dev/null
[[ "$("${LATEST_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "latest redirect install failed"
[[ ! -f "${FAKE_HOME2}/.zshrc" ]] || fail "--no-modify-path modified .zshrc"
pass "loopback latest 302 redirect and --no-modify-path"

# 7. Reject bad archives: tampered SHA256SUMS, traversal (260+ entries), symlink, hardlink, extra file.
for bad_mode in badsum traversal symlink hardlink extra; do
    if [[ "${bad_mode}" == "badsum" ]]; then
        make_fake_release "${REL_DIR}" "good"
        printf '%064d  %s\n' 0 "${ARCHIVE_NAME}" > "${REL_DIR}/SHA256SUMS"
        expect_msg="SHA-256 mismatch"
    elif [[ "${bad_mode}" == "traversal" ]]; then
        make_fake_release "${REL_DIR}" "traversal"
        expect_msg="parent traversal"
    elif [[ "${bad_mode}" == "symlink" || "${bad_mode}" == "hardlink" ]]; then
        make_fake_release "${REL_DIR}" "${bad_mode}"
        expect_msg="non-regular entry"
    else
        make_fake_release "${REL_DIR}" "extra"
        expect_msg="unexpected entry"
    fi
    if HALDIR_DOWNLOAD_BASE="${BASE_URL}" "${INSTALL_SH}" --version 0.1.0 --force --no-modify-path --bin-dir "${TMP_ROOT}/bad-${bad_mode}" >/dev/null 2>"${TMP_ROOT}/${bad_mode}.err"; then
        fail "expected archive mode '${bad_mode}' to be rejected"
    fi
    if ! grep -qF "${expect_msg}" "${TMP_ROOT}/${bad_mode}.err"; then
        fail "mode '${bad_mode}' gave unexpected error: $(cat "${TMP_ROOT}/${bad_mode}.err")"
    fi
    err_line="$(grep -F "${expect_msg}" "${TMP_ROOT}/${bad_mode}.err" | head -n 1)"
    pass "rejected '${bad_mode}' archive (${err_line})"
done

# 7b. Exact version check: 'haldir 0.1.0-beta.1' must NOT match requested '0.1.0'.
make_fake_release "${REL_DIR}" "good"
EXACT_BIN_DIR="${TMP_ROOT}/exact-bin"
mkdir -p "${EXACT_BIN_DIR}"
printf '#!/bin/sh\necho "haldir 0.1.0-beta.1"\n' > "${EXACT_BIN_DIR}/haldir"
chmod 0755 "${EXACT_BIN_DIR}/haldir"
out_exact="$(HALDIR_DOWNLOAD_BASE="${BASE_URL}" "${INSTALL_SH}" --version 0.1.0 --no-modify-path --bin-dir "${EXACT_BIN_DIR}")"
if printf '%s\n' "${out_exact}" | grep -q "Already up to date"; then
    fail "substring match falsely treated 'haldir 0.1.0-beta.1' as up to date for 0.1.0"
fi
[[ "$("${EXACT_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "expected upgrade from 0.1.0-beta.1 to 0.1.0"
pass "exact version check upgraded 0.1.0-beta.1 -> 0.1.0"

# 8. Atomic rollback / protection: broken upgrade leaves original working binary untouched.
make_fake_release "${REL_DIR}" "broken"
if HALDIR_DOWNLOAD_BASE="${BASE_URL}" "${INSTALL_SH}" --version 0.1.0 --force --no-modify-path --bin-dir "${TEST_BIN_DIR}" >/dev/null 2>"${TMP_ROOT}/broken.err"; then
    fail "expected broken upgrade binary to fail"
fi
[[ "$("${TEST_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "original working binary was corrupted after failed upgrade"
pass "broken upgrade failed cleanly and preserved working binary"

# 9. Uninstall removes binary and .prev.
cp "${TEST_BIN_DIR}/haldir" "${TEST_BIN_DIR}/haldir.prev"
"${INSTALL_SH}" --uninstall --bin-dir "${TEST_BIN_DIR}" >/dev/null
[[ ! -e "${TEST_BIN_DIR}/haldir" && ! -e "${TEST_BIN_DIR}/haldir.prev" ]] || fail "--uninstall left haldir or .prev behind"
pass "--uninstall removed haldir and haldir.prev"

# 9b. Verify --systemd existing-key safety guard and POSIX glibc loader check.
KEY_TEST_DIR="${TMP_ROOT}/systemd-data"
mkdir -p "${KEY_TEST_DIR}"
touch "${KEY_TEST_DIR}/haldir-node.key"
INSTALL_LIB="${TMP_ROOT}/install-lib.sh"
sed '$d' "${INSTALL_SH}" > "${INSTALL_LIB}"
if sh -eu -c ". \"${INSTALL_LIB}\"; FORCE=0; guard_systemd_existing_keys \"${KEY_TEST_DIR}\"" >/dev/null 2>&1; then
    fail "guard_systemd_existing_keys must refuse existing haldir-node.key when FORCE=0"
fi
sh -eu -c ". \"${INSTALL_LIB}\"; FORCE=1; guard_systemd_existing_keys \"${KEY_TEST_DIR}\""
rm -f "${KEY_TEST_DIR}/haldir-node.key"
sh -eu -c ". \"${INSTALL_LIB}\"; FORCE=0; guard_systemd_existing_keys \"${KEY_TEST_DIR}\""
if grep -q 'ls /lib64/ld-linux' "${INSTALL_SH}"; then
    fail "install.sh must not use multi-glob 'ls /lib64/ld-linux' for glibc detection"
fi
pass "systemd existing-key safety guard and POSIX glibc loader check"

# 10. --profile validation, --help completeness, and updated Next steps.
for flag in '--profile' '--offline-dir' '--rollback' '--doctor' '--json' 'HALDIR_PROFILE' 'HALDIR_OFFLINE_DIR'; do
    printf '%s\n' "${help_out}" | grep -qF -- "${flag}" || fail "--help missing '${flag}'"
done
for prof in default wordpress api mcp k8s; do
    prof_out="$("${INSTALL_SH}" --dry-run --profile "${prof}" --version 0.1.0 --bin-dir "${TMP_ROOT}/dry-prof-${prof}")"
    printf '%s\n' "${prof_out}" | grep -qF "Profile" || fail "--dry-run --profile ${prof} missing Profile line"
    printf '%s\n' "${prof_out}" | grep -qF "${prof}" || fail "--dry-run --profile ${prof} missing '${prof}'"
done
env_prof_out="$(HALDIR_PROFILE="mcp" "${INSTALL_SH}" --dry-run --version 0.1.0 --bin-dir "${TMP_ROOT}/dry-prof-env")"
printf '%s\n' "${env_prof_out}" | grep -qF "mcp" || fail "HALDIR_PROFILE=mcp missing from --dry-run output"
if "${INSTALL_SH}" --dry-run --profile bogus --version 0.1.0 >/dev/null 2>&1; then
    fail "expected invalid --profile bogus to fail"
fi
if HALDIR_PROFILE="invalid" "${INSTALL_SH}" --dry-run --version 0.1.0 >/dev/null 2>&1; then
    fail "expected invalid HALDIR_PROFILE=invalid to fail"
fi
make_fake_release "${REL_DIR}" "good"
NEXT_BIN_DIR="${TMP_ROOT}/next-steps-bin"
next_out="$(HALDIR_DOWNLOAD_BASE="${BASE_URL}" "${INSTALL_SH}" --version 0.1.0 --profile wordpress --no-modify-path --bin-dir "${NEXT_BIN_DIR}")"
for expected_step in \
    'haldir top --demo' \
    'haldir init --profile wordpress && haldir run --config haldir.toml' \
    'haldir top' \
    'haldir report'
do
    printf '%s\n' "${next_out}" | grep -qF "${expected_step}" || fail "Next steps missing '${expected_step}'"
done
if printf '%s\n' "${next_out}" | grep -qF 'haldir sim --seeds 100'; then
    fail "Next steps still contains stale 'haldir sim --seeds 100'"
fi
pass "--profile validation (default/wordpress/api/mcp/k8s + reject bogus) and updated Next steps"

# 11. --offline-dir air-gapped install (ZERO network calls) + tampered SHA256SUMS rejection.
OFFLINE_GOOD="${TMP_ROOT}/offline-good"
make_fake_release "${OFFLINE_GOOD}" "good"
OFFLINE_BIN_DIR="${TMP_ROOT}/offline-bin"
HALDIR_DOWNLOAD_BASE="https://invalid.invalid" \
    "${INSTALL_SH}" --offline-dir "${OFFLINE_GOOD}" --profile k8s --no-modify-path --bin-dir "${OFFLINE_BIN_DIR}" >/dev/null
[[ "$("${OFFLINE_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "--offline-dir installed binary did not return haldir 0.1.0"

OFFLINE_ENV_BIN="${TMP_ROOT}/offline-env-bin"
HALDIR_DOWNLOAD_BASE="https://invalid.invalid" HALDIR_OFFLINE_DIR="${OFFLINE_GOOD}" \
    "${INSTALL_SH}" --no-modify-path --bin-dir "${OFFLINE_ENV_BIN}" >/dev/null
[[ "$("${OFFLINE_ENV_BIN}/haldir" --version)" == "haldir 0.1.0" ]] || fail "HALDIR_OFFLINE_DIR env install failed"

OFFLINE_BADSUM="${TMP_ROOT}/offline-badsum"
make_fake_release "${OFFLINE_BADSUM}" "good"
printf '%064d  %s\n' 0 "${ARCHIVE_NAME}" > "${OFFLINE_BADSUM}/SHA256SUMS"
if HALDIR_DOWNLOAD_BASE="https://invalid.invalid" \
    "${INSTALL_SH}" --offline-dir "${OFFLINE_BADSUM}" --no-modify-path --bin-dir "${TMP_ROOT}/offline-badsum-bin" >/dev/null 2>"${TMP_ROOT}/offline-badsum.err"; then
    fail "expected tampered SHA256SUMS in --offline-dir to fail"
fi
grep -qF "SHA-256 mismatch" "${TMP_ROOT}/offline-badsum.err" || fail "unexpected --offline-dir badsum error: $(cat "${TMP_ROOT}/offline-badsum.err")"
[[ ! -e "${TMP_ROOT}/offline-badsum-bin/haldir" ]] || fail "tampered --offline-dir installed binary unexpectedly"

OFFLINE_TRAV="${TMP_ROOT}/offline-traversal"
make_fake_release "${OFFLINE_TRAV}" "traversal"
if HALDIR_DOWNLOAD_BASE="https://invalid.invalid" \
    "${INSTALL_SH}" --offline-dir "${OFFLINE_TRAV}" --no-modify-path --bin-dir "${TMP_ROOT}/offline-trav-bin" >/dev/null 2>"${TMP_ROOT}/offline-trav.err"; then
    fail "expected traversal archive in --offline-dir to fail"
fi
grep -qF "parent traversal" "${TMP_ROOT}/offline-trav.err" || fail "unexpected --offline-dir traversal error: $(cat "${TMP_ROOT}/offline-trav.err")"

if "${INSTALL_SH}" --offline-dir "${OFFLINE_GOOD}" --from-source --dry-run >/dev/null 2>&1; then
    fail "expected --offline-dir + --from-source to be mutually exclusive"
fi
pass "--offline-dir zero-network install, tampered SHA256SUMS/traversal rejection, and --from-source exclusion"

# 12. --rollback atomic restore and fail-closed protection for broken/missing .prev.
ROLLBACK_BIN_DIR="${TMP_ROOT}/rollback-bin"
mkdir -p "${ROLLBACK_BIN_DIR}"
printf '#!/bin/sh\necho "haldir 0.0.9"\n' > "${ROLLBACK_BIN_DIR}/haldir"
chmod 0755 "${ROLLBACK_BIN_DIR}/haldir"
HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --no-modify-path --bin-dir "${ROLLBACK_BIN_DIR}" >/dev/null
[[ "$("${ROLLBACK_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "expected 0.1.0 before rollback"
[[ "$("${ROLLBACK_BIN_DIR}/haldir.prev" --version)" == "haldir 0.0.9" ]] || fail "expected 0.0.9 in haldir.prev"

"${INSTALL_SH}" --rollback --dry-run --bin-dir "${ROLLBACK_BIN_DIR}" >/dev/null
[[ "$("${ROLLBACK_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "--rollback --dry-run modified active binary"

"${INSTALL_SH}" --rollback --bin-dir "${ROLLBACK_BIN_DIR}" >/dev/null
[[ "$("${ROLLBACK_BIN_DIR}/haldir" --version)" == "haldir 0.0.9" ]] || fail "--rollback did not revert active binary to haldir 0.0.9"

# Upgrade back to 0.1.0, then corrupt .prev and verify fail-closed preservation of active binary.
HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --no-modify-path --bin-dir "${ROLLBACK_BIN_DIR}" >/dev/null
printf '#!/bin/sh\nexit 1\n' > "${ROLLBACK_BIN_DIR}/haldir.prev"
chmod 0755 "${ROLLBACK_BIN_DIR}/haldir.prev"
if "${INSTALL_SH}" --rollback --bin-dir "${ROLLBACK_BIN_DIR}" >/dev/null 2>"${TMP_ROOT}/rollback-broken.err"; then
    fail "expected --rollback with broken .prev to fail"
fi
[[ "$("${ROLLBACK_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "broken --rollback corrupted active binary"

rm -f "${ROLLBACK_BIN_DIR}/haldir.prev"
if "${INSTALL_SH}" --rollback --bin-dir "${ROLLBACK_BIN_DIR}" >/dev/null 2>&1; then
    fail "expected --rollback with missing .prev to fail"
fi
[[ "$("${ROLLBACK_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "missing-.prev --rollback touched active binary"
pass "--rollback restored 0.0.9 atomically and failed closed on broken/missing .prev"

# 13. --doctor preflight, config validation, and key permission checks.
DOC_CWD="${TMP_ROOT}/doctor-cwd"
DOC_EMPTY="${TMP_ROOT}/doctor-empty"
DOC_BIN="${TMP_ROOT}/doctor-bin"
DOC_DATA="${TMP_ROOT}/doctor-data"
mkdir -p "${DOC_CWD}" "${DOC_EMPTY}" "${DOC_BIN}" "${DOC_DATA}"

(cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${OFFLINE_BIN_DIR}" >/dev/null)
if (cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_EMPTY}" >/dev/null 2>&1); then
    fail "expected --doctor --bin-dir <empty> to exit 1"
fi

cat > "${DOC_BIN}/haldir" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then
    echo "haldir 0.1.0"
    exit 0
fi
if [ "${1:-}" = "validate-config" ] && [ "${2:-}" = "--config" ] && [ -n "${3:-}" ]; then
    grep -q '^mode = "standalone"$' "$3"
    exit $?
fi
exit 1
EOF
chmod 0755 "${DOC_BIN}/haldir"

DOC_GOOD_CFG="${TMP_ROOT}/doctor-good.toml"
DOC_BAD_CFG="${TMP_ROOT}/doctor-bad.toml"
cat > "${DOC_GOOD_CFG}" <<EOF
mode = "standalone"

[storage]
sqlite_path = "${DOC_DATA}/haldir.db"
EOF
cat > "${DOC_BAD_CFG}" <<EOF
mode = "broken"
EOF
touch "${DOC_DATA}/haldir-node.key"
chmod 0644 "${DOC_DATA}/haldir-node.key"
(cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${DOC_GOOD_CFG}" >/dev/null 2>"${TMP_ROOT}/doc-warn.err")
grep -qF "Insecure key permissions" "${TMP_ROOT}/doc-warn.err" || fail "--doctor did not warn on mode 0644 key file"

chmod 0600 "${DOC_DATA}/haldir-node.key"
doc_ok_out="$(cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${DOC_GOOD_CFG}" 2>"${TMP_ROOT}/doc-clean.err")"
printf '%s\n' "${doc_ok_out}" | grep -qF "mode-0600 safe" || fail "--doctor did not confirm mode-0600 safe key"
if grep -qF "Insecure key permissions" "${TMP_ROOT}/doc-clean.err"; then
    fail "--doctor falsely warned on mode 0600 key"
fi

if (cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${DOC_BAD_CFG}" >/dev/null 2>&1); then
    fail "expected --doctor with invalid config to exit 1"
fi
if (cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${TMP_ROOT}/does-not-exist.toml" >/dev/null 2>&1); then
    fail "expected --doctor with missing --config to exit 1"
fi
pass "--doctor verified good/empty bin-dir, validate-config pass/fail, and 0600 key audit"

# 14. --json machine-readable output validation across all modes + JSON string escaping.
assert_json_payload() {
    local label="$1"
    local payload="$2"
    shift 2
    python3 - "${label}" "${payload}" "$@" <<'PY'
import json, sys

label = sys.argv[1]
payload = sys.argv[2]
checks = sys.argv[3:]

try:
    obj = json.loads(payload)
except Exception as exc:
    sys.stderr.write(f"JSON parse failed for {label}: {exc}\npayload={payload!r}\n")
    sys.exit(1)

if not isinstance(obj, dict):
    sys.stderr.write(f"JSON top-level is not an object for {label}\n")
    sys.exit(1)

required_str = ("status", "action", "target", "version", "binary", "profile", "checksum")
required_bool = ("dry_run", "attestation", "systemd")
for k in required_str:
    if k not in obj or not isinstance(obj[k], str):
        sys.stderr.write(f"{label}: field {k!r} missing or not str in {obj!r}\n")
        sys.exit(1)
for k in required_bool:
    if k not in obj or not isinstance(obj[k], bool):
        sys.stderr.write(f"{label}: field {k!r} missing or not bool in {obj!r}\n")
        sys.exit(1)

for expr in checks:
    if expr.startswith("prefix:"):
        _, k, pfx = expr.split(":", 2)
        if not str(obj.get(k, "")).startswith(pfx):
            sys.stderr.write(f"{label}: expected {k} to start with {pfx!r}, got {obj.get(k)!r}\n")
            sys.exit(1)
    else:
        k, raw_v = expr.split("=", 1)
        if raw_v == "true":
            exp = True
        elif raw_v == "false":
            exp = False
        else:
            exp = raw_v
        if obj.get(k) != exp:
            sys.stderr.write(f"{label}: expected {k}={exp!r}, got {obj.get(k)!r}\n")
            sys.exit(1)
PY
}

JSON_INSTALL_DIR="${TMP_ROOT}/json-install-bin"
json_inst="$(HALDIR_DOWNLOAD_BASE="${BASE_URL}" "${INSTALL_SH}" --version 0.1.0 --profile api --no-modify-path --bin-dir "${JSON_INSTALL_DIR}" --json)"
assert_json_payload "install --json" "${json_inst}" \
    "status=ok" "action=install" "dry_run=false" "target=${BIN_NAME}" "version=haldir 0.1.0" \
    "binary=${JSON_INSTALL_DIR}/haldir" "profile=api" "prefix:checksum:sha256:" "attestation=false" "systemd=false"

JSON_OFFLINE_DIR="${TMP_ROOT}/json-offline-bin"
json_off="$(HALDIR_DOWNLOAD_BASE="https://invalid.invalid" "${INSTALL_SH}" --offline-dir "${OFFLINE_GOOD}" --profile k8s --no-modify-path --bin-dir "${JSON_OFFLINE_DIR}" --json)"
assert_json_payload "offline --json" "${json_off}" \
    "status=ok" "action=offline_install" "dry_run=false" "target=${BIN_NAME}" "version=haldir 0.1.0" \
    "binary=${JSON_OFFLINE_DIR}/haldir" "profile=k8s" "prefix:checksum:sha256:" "attestation=false" "systemd=false"

JSON_RB_DIR="${TMP_ROOT}/json-rb-bin"
mkdir -p "${JSON_RB_DIR}"
printf '#!/bin/sh\necho "haldir 0.0.9"\n' > "${JSON_RB_DIR}/haldir"
chmod 0755 "${JSON_RB_DIR}/haldir"
HALDIR_DOWNLOAD_BASE="${BASE_URL}" "${INSTALL_SH}" --version 0.1.0 --no-modify-path --bin-dir "${JSON_RB_DIR}" >/dev/null
json_rb="$("${INSTALL_SH}" --rollback --bin-dir "${JSON_RB_DIR}" --json)"
assert_json_payload "rollback --json" "${json_rb}" \
    "status=ok" "action=rollback" "dry_run=false" "target=${BIN_NAME}" "version=haldir 0.0.9" \
    "binary=${JSON_RB_DIR}/haldir" "profile=default" "checksum=none" "attestation=false" "systemd=false"

json_doc_ok="$(cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${JSON_INSTALL_DIR}" --json)"
assert_json_payload "doctor ok --json" "${json_doc_ok}" \
    "status=ok" "action=doctor" "dry_run=false" "target=${BIN_NAME}" "version=haldir 0.1.0" \
    "binary=${JSON_INSTALL_DIR}/haldir" "checksum=none" "attestation=false" "systemd=false"

set +e
json_doc_err="$(cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_EMPTY}" --json 2>/dev/null)"
doc_err_rc=$?
set -e
[[ "${doc_err_rc}" -eq 1 ]] || fail "expected --doctor --json on empty bin-dir to exit 1, got ${doc_err_rc}"
assert_json_payload "doctor error --json" "${json_doc_err}" \
    "status=error" "action=doctor" "dry_run=false" "target=${BIN_NAME}" "version=" \
    "binary=${DOC_EMPTY}/haldir" "checksum=none" "attestation=false" "systemd=false"

json_dry="$("${INSTALL_SH}" --dry-run --systemd --profile wordpress --version 0.1.0 --json)"
assert_json_payload "dry-run --systemd --json" "${json_dry}" \
    "status=ok" "action=install" "dry_run=true" "target=${BIN_NAME}" "version=v0.1.0" \
    "binary=/usr/local/bin/haldir" "profile=wordpress" "checksum=dry_run" "attestation=false" "systemd=true"

json_uninst="$("${INSTALL_SH}" --uninstall --bin-dir "${JSON_INSTALL_DIR}" --json)"
assert_json_payload "uninstall --json" "${json_uninst}" \
    "status=ok" "action=uninstall" "dry_run=false" "target=${BIN_NAME}" \
    "binary=${JSON_INSTALL_DIR}/haldir" "checksum=none" "attestation=false" "systemd=false"

ESCAPED_DIR="${TMP_ROOT}/dir with \"quotes\" and \\slash"
json_esc="$("${INSTALL_SH}" --dry-run --version 0.1.0 --bin-dir "${ESCAPED_DIR}" --json)"
assert_json_payload "json_escape --json" "${json_esc}" \
    "status=ok" "action=install" "dry_run=true" "binary=${ESCAPED_DIR}/haldir"
pass "--json verified for install, offline-dir, rollback, doctor (ok+err), dry-run, uninstall, and escaping"

# 15. Real --from-source install into temp --bin-dir (optional skip via HALDIR_TEST_SKIP_SOURCE=1).
if [[ "${HALDIR_TEST_SKIP_SOURCE:-0}" != "1" ]]; then
    SRC_BIN_DIR="${TMP_ROOT}/src-bin"
    (cd "${REPO_ROOT}" && "${INSTALL_SH}" --from-source --no-modify-path --bin-dir "${SRC_BIN_DIR}" >/dev/null)
    src_ver="$("${SRC_BIN_DIR}/haldir" --version)"
    [[ "${src_ver}" == haldir\ * ]] || fail "unexpected --from-source version output: ${src_ver}"
    pass "real --from-source install verified (${src_ver})"
else
    echo "SKIP: --from-source test skipped (HALDIR_TEST_SKIP_SOURCE=1)"
fi

echo "All scripts/test-install.sh Zero-Mock checks PASSED."
