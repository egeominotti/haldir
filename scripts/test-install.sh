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

# 10. Real --from-source install into temp --bin-dir (optional skip via HALDIR_TEST_SKIP_SOURCE=1).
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
