#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTALL_SH="${REPO_ROOT}/scripts/install.sh"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/haldir-test-install.XXXXXX")"
SERVER_PID=""
HEALTH_PID=""
cleanup() {
    # A server left behind by a failed check keeps the caller's pipe open.
    [[ -z "${HEALTH_PID}" ]] || kill "${HEALTH_PID}" 2>/dev/null || true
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
if command -v dash >/dev/null 2>&1; then
    dash -n "${INSTALL_SH}"
fi
bash --posix -n "${INSTALL_SH}"
pass "sh -n, dash -n, and bash --posix -n scripts/install.sh"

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
    Linux:x86_64|Linux:amd64) BIN_NAME="haldir-linux-x64-musl" ;;
    Linux:aarch64|Linux:arm64) BIN_NAME="haldir-linux-arm64-musl" ;;
    *) fail "unsupported host platform $(uname -s)/$(uname -m)" ;;
esac
ARCHIVE_NAME="${BIN_NAME}.tar.gz"

# The awk of Debian 10 (mawk 1.3.3) does not know the classes of POSIX: the installer did not see the nftables backend
# there, and the service, without the privilege for it, did not start.
if grep -n '\[:[a-z]*:\]' "${INSTALL_SH}"; then fail "a character class that old awks do not know"; fi

# 3. CLI help, dry-run, and dry-run --systemd assertions.
help_out="$("${INSTALL_SH}" --help)"
grep -q 'egeominotti/haldir' <<<"${help_out}" || fail "--help missing repo name"
dry_out="$("${INSTALL_SH}" --dry-run --version 0.1.0 --bin-dir "${TMP_ROOT}/dry")"
grep -qF "${ARCHIVE_NAME}" <<<"${dry_out}" || fail "--dry-run missing archive name"
unit_out="$("${INSTALL_SH}" --dry-run --systemd --version 0.1.0)"
# In a container 50% would be half of the host.
proc='ProcSubset=pid' memory='MemoryMax=50%'
if systemd-detect-virt --container --quiet 2>/dev/null; then
    proc='ProcSubset=all'
    memory="MemoryMax=$(($(free -m | awk '/^Mem:/ { print $2 }') / 2))M"
fi
for key in \
    '/haldir reload --config /etc/haldir/haldir.toml --pid $MAINPID' \
    'Type=exec' \
    'Restart=always' \
    'UMask=0077' \
    'NoNewPrivileges=true' \
    'PrivateDevices=true' \
    'ProtectSystem=strict' \
    'ProtectClock=true' \
    'ProtectKernelLogs=true' \
    'ProtectHostname=true' \
    'ProtectProc=invisible' \
    "${proc}" \
    'PrivateUsers=true' \
    'RestrictNamespaces=true' \
    'RestrictRealtime=true' \
    'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' \
    'SystemCallArchitectures=native' \
    'SystemCallErrorNumber=EPERM' \
    'SystemCallFilter=@system-service landlock_create_ruleset landlock_add_rule landlock_restrict_self' \
    'MemoryDenyWriteExecute=true' \
    'RemoveIPC=true' \
    'ReadWritePaths=/var/lib/haldir' \
    'CapabilityBoundingSet=' \
    "${memory}" \
    'TasksMax=256'
do
    grep -qF "${key}" <<<"${unit_out}" || fail "--dry-run --systemd missing '${key}'"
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
        script = b"#!/bin/sh\necho 'simulated loader error: GLIBC_2.39 not found' >&2\nexit 1\n"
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
grep -q "Already up to date" <<<"${out_idemp}" || fail "expected 'Already up to date' on second run"
[[ "$(grep -c '# haldir' "${FAKE_HOME}/.zshrc")" -eq 1 ]] || fail "duplicate # haldir entries in .zshrc"

# Installing into another directory has to reach PATH too, and so has switching back.
for next_dir in "${TMP_ROOT}/install-bin-2" "${TEST_BIN_DIR}"; do
    HOME="${FAKE_HOME}" SHELL="/bin/zsh" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
        "${INSTALL_SH}" --version 0.1.0 --bin-dir "${next_dir}" >/dev/null
    last_line="$(grep -F '# haldir' "${FAKE_HOME}/.zshrc" | tail -n 1)"
    [[ "${last_line}" == "export PATH='${next_dir}':\"\$PATH\" # haldir" ]] \
        || fail "install into ${next_dir} left PATH at: ${last_line}"
done
# A new shell has both directories on PATH: the one installed last has to win, and only once.
for attempt in 1 2; do
    HOME="${FAKE_HOME}" SHELL="/bin/zsh" HALDIR_DOWNLOAD_BASE="${BASE_URL}" PATH="${TEST_BIN_DIR}:${TMP_ROOT}/install-bin-2:${PATH}" \
        "${INSTALL_SH}" --version 0.1.0 --bin-dir "${TMP_ROOT}/install-bin-2" >/dev/null
done
[[ "$(grep -F '# haldir' "${FAKE_HOME}/.zshrc" | tail -n 1)" == *"'${TMP_ROOT}/install-bin-2':"* ]] \
    || fail "an older haldir earlier on PATH still shadows the new install"
[[ "$(grep -c '# haldir' "${FAKE_HOME}/.zshrc")" -eq 4 ]] || fail "repeated install duplicated the PATH line"

# 6b. AUDIT-07: safe quoting for special chars, trailing-slash dedup, and control-char rejection.
SLASH_HOME="${TMP_ROOT}/home-slash"
SLASH_BIN="${TMP_ROOT}/slash-bin"
mkdir -p "${SLASH_HOME}"
HOME="${SLASH_HOME}" SHELL="/bin/zsh" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --bin-dir "${SLASH_BIN}" >/dev/null
HOME="${SLASH_HOME}" SHELL="/bin/zsh" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --bin-dir "${SLASH_BIN}/" >/dev/null
[[ "$(grep -c '# haldir' "${SLASH_HOME}/.zshrc")" -eq 1 ]] || fail "trailing slash duplicated # haldir entry in .zshrc"
[[ "$(grep -F '# haldir' "${SLASH_HOME}/.zshrc")" == "export PATH='${SLASH_BIN}':\"\$PATH\" # haldir" ]] \
    || fail "trailing slash leaked into .zshrc PATH entry"
SLASH_HOME2="${TMP_ROOT}/home-slash-in-path"
mkdir -p "${SLASH_HOME2}"
HOME="${SLASH_HOME2}" SHELL="/bin/zsh" PATH="${SLASH_BIN}/:${PATH}" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --bin-dir "${SLASH_BIN}/" >/dev/null
[[ ! -f "${SLASH_HOME2}/.zshrc" ]] || fail "expected canonical PATH check to recognize trailing-slash BIN_DIR already on PATH"

QUOTE_HOME="${TMP_ROOT}/home-quote"
PWN_MARKER="${TMP_ROOT}/pwn-should-not-exist"
QUOTE_BIN="${TMP_ROOT}/dir 'a\"b\$(touch ${PWN_MARKER})\`touch ${PWN_MARKER}\`\\x"
mkdir -p "${QUOTE_HOME}"
HOME="${QUOTE_HOME}" SHELL="/bin/sh" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --bin-dir "${QUOTE_BIN}" >/dev/null
HOME="${QUOTE_HOME}" SHELL="/usr/bin/fish" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --bin-dir "${QUOTE_BIN}" >/dev/null
sourced_path="$(sh -eu -c ". \"${QUOTE_HOME}/.profile\"; printf '%s' \"\$PATH\"")"
[[ ! -e "${PWN_MARKER}" ]] || fail "sourcing .profile executed injected shell command from BIN_DIR!"
[[ "${sourced_path}" == "${QUOTE_BIN}:"* ]] || fail "sourced .profile PATH did not preserve literal BIN_DIR: ${sourced_path}"
fish_line="$(grep -F '# haldir' "${QUOTE_HOME}/.config/fish/config.fish" | tail -n 1)"
[[ "${fish_line}" == *'\"'* && "${fish_line}" == *'\$('* && "${fish_line}" == *'\\x'* ]] \
    || fail "config.fish did not escape quote/dollar/backslash properly: ${fish_line}"

NL_HOME="${TMP_ROOT}/home-nl"
mkdir -p "${NL_HOME}"
NL_BIN="$(printf '%s/bad\ndir' "${TMP_ROOT}")"
if HOME="${NL_HOME}" SHELL="/bin/sh" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --bin-dir "${NL_BIN}" >/dev/null 2>"${TMP_ROOT}/nl-bin.err"; then
    fail "expected newline in --bin-dir to be rejected by update_shell_path"
fi
grep -qF "control or newline" "${TMP_ROOT}/nl-bin.err" || fail "unexpected control-char error: $(cat "${TMP_ROOT}/nl-bin.err")"
pass "loopback --version 0.1.0 install, idempotency, safe quoting, trailing-slash dedup, and control-char rejection"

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
if grep -q "Already up to date" <<<"${out_exact}"; then
    fail "substring match falsely treated 'haldir 0.1.0-beta.1' as up to date for 0.1.0"
fi
[[ "$("${EXACT_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "expected upgrade from 0.1.0-beta.1 to 0.1.0"
pass "exact version check upgraded 0.1.0-beta.1 -> 0.1.0"

# 8. Atomic rollback / protection: broken upgrade leaves original working binary untouched
#    and surfaces the staged binary's real stderr diagnostic.
make_fake_release "${REL_DIR}" "broken"
if HALDIR_DOWNLOAD_BASE="${BASE_URL}" "${INSTALL_SH}" --version 0.1.0 --force --no-modify-path --bin-dir "${TEST_BIN_DIR}" >/dev/null 2>"${TMP_ROOT}/broken.err"; then
    fail "expected broken upgrade binary to fail"
fi
grep -qF "GLIBC_2.39 not found" "${TMP_ROOT}/broken.err" || fail "broken smoke check hid stderr diagnostic: $(cat "${TMP_ROOT}/broken.err")"
[[ "$("${TEST_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "original working binary was corrupted after failed upgrade"
pass "broken upgrade failed cleanly, surfaced stderr diagnostic, and preserved working binary"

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

# 10. --profile & --libc validation, --help completeness, and updated Next steps.
for flag in '--auto' '--peer-bundle' '--profile' '--libc' '--proxy' '--print-proxy' '--proxy-out' '--offline-dir' '--rollback' '--doctor' '--json' 'HALDIR_PROFILE' 'HALDIR_LIBC' 'HALDIR_PROXY' 'HALDIR_OFFLINE_DIR'; do
    grep -qF -- "${flag}" <<<"${help_out}" || fail "--help missing '${flag}'"
done
if [[ "$(uname -s)" == "Linux" ]]; then
    libc_glibc="$("${INSTALL_SH}" --dry-run --libc glibc --version 0.1.0 --bin-dir "${TMP_ROOT}/dry-glibc")"
    grep -qF "${BIN_NAME%-musl}.tar.gz" <<<"${libc_glibc}" || fail "--libc glibc did not select glibc archive"
    libc_musl="$("${INSTALL_SH}" --dry-run --libc musl --version 0.1.0 --bin-dir "${TMP_ROOT}/dry-musl")"
    grep -qF "${BIN_NAME}.tar.gz" <<<"${libc_musl}" || fail "--libc musl did not select static musl archive"
    if "${INSTALL_SH}" --dry-run --libc bogus --version 0.1.0 >/dev/null 2>&1; then
        fail "expected invalid --libc bogus to fail"
    fi
fi
for prof in default wordpress api mcp k8s; do
    prof_out="$("${INSTALL_SH}" --dry-run --profile "${prof}" --version 0.1.0 --bin-dir "${TMP_ROOT}/dry-prof-${prof}")"
    grep -qF "Profile" <<<"${prof_out}" || fail "--dry-run --profile ${prof} missing Profile line"
    grep -qF "${prof}" <<<"${prof_out}" || fail "--dry-run --profile ${prof} missing '${prof}'"
done
env_prof_out="$(HALDIR_PROFILE="mcp" "${INSTALL_SH}" --dry-run --version 0.1.0 --bin-dir "${TMP_ROOT}/dry-prof-env")"
grep -qF "mcp" <<<"${env_prof_out}" || fail "HALDIR_PROFILE=mcp missing from --dry-run output"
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
    grep -qF "${expected_step}" <<<"${next_out}" || fail "Next steps missing '${expected_step}'"
done
if grep -qF 'haldir sim --seeds 100' <<<"${next_out}"; then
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

if [[ "$(uname -s)" == "Linux" ]]; then
    OFFLINE_GLIBC="${TMP_ROOT}/offline-glibc-fallback"
    GLIBC_BIN="${BIN_NAME%-musl}"
    GLIBC_ARCH="${GLIBC_BIN}.tar.gz"
    python3 - "${OFFLINE_GLIBC}" "${GLIBC_BIN}" "${GLIBC_ARCH}" <<'PY'
import hashlib, io, os, sys, tarfile
dest, bname, aname = sys.argv[1:4]
os.makedirs(dest, exist_ok=True)
apath = os.path.join(dest, aname)
with tarfile.open(apath, "w:gz") as tf:
    script = b"#!/bin/sh\necho 'haldir 0.1.0'\n"
    info = tarfile.TarInfo(name=bname)
    info.mode = 0o755
    info.size = len(script)
    tf.addfile(info, io.BytesIO(script))
digest = hashlib.sha256(open(apath, "rb").read()).hexdigest()
with open(os.path.join(dest, "SHA256SUMS"), "w") as fh:
    fh.write(f"{digest}  {aname}\n")
PY
    OFFLINE_GLIBC_BIN="${TMP_ROOT}/offline-glibc-bin"
    HALDIR_DOWNLOAD_BASE="https://invalid.invalid" \
        "${INSTALL_SH}" --offline-dir "${OFFLINE_GLIBC}" --no-modify-path --bin-dir "${OFFLINE_GLIBC_BIN}" >/dev/null
    [[ "$("${OFFLINE_GLIBC_BIN}/haldir" --version)" == "haldir 0.1.0" ]] || fail "--offline-dir auto glibc fallback failed"
fi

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

# The installer is what one runs when the binary no longer starts. A broken binary must not take the
# place of the copy that --rollback needs.
KEEP_BIN_DIR="${TMP_ROOT}/keep-prev-bin"
mkdir -p "${KEEP_BIN_DIR}"
printf '#!/bin/sh\necho "haldir 0.0.9"\n' > "${KEEP_BIN_DIR}/haldir.prev"
chmod 0755 "${KEEP_BIN_DIR}/haldir.prev"
for broken in 'exit 1' 'exit 0' 'echo "haldir broken"; exit 1'; do
    printf '#!/bin/sh\n%s\n' "${broken}" > "${KEEP_BIN_DIR}/haldir"
    chmod 0755 "${KEEP_BIN_DIR}/haldir"
    "${INSTALL_SH}" --offline-dir "${OFFLINE_GOOD}" --no-modify-path --bin-dir "${KEEP_BIN_DIR}" >/dev/null
    [[ "$("${KEEP_BIN_DIR}/haldir" --version)" == "haldir 0.1.0" ]] || fail "a broken binary ('${broken}') was not replaced"
    [[ "$("${KEEP_BIN_DIR}/haldir.prev" --version)" == "haldir 0.0.9" ]] || fail "a broken binary ('${broken}') replaced the good rollback copy"
done
"${INSTALL_SH}" --rollback --bin-dir "${KEEP_BIN_DIR}" >/dev/null
[[ "$("${KEEP_BIN_DIR}/haldir" --version)" == "haldir 0.0.9" ]] || fail "--rollback after repairing a broken binary did not restore 0.0.9"

# An air-gapped install is repeated to renew the unit, also after `haldir update`. The version from
# before has to stay in haldir.prev, or there is nothing to go back to.
for attempt in 1 2; do
    "${INSTALL_SH}" --offline-dir "${OFFLINE_GOOD}" --no-modify-path --bin-dir "${KEEP_BIN_DIR}" >/dev/null
    [[ "$("${KEEP_BIN_DIR}/haldir.prev" --version)" == "haldir 0.0.9" ]] || fail "install ${attempt} of the same binary replaced the rollback copy"
done
pass "--rollback restored 0.0.9 atomically, failed closed on broken/missing .prev and kept a good .prev"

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
grep -qF "mode-0600 safe" <<<"${doc_ok_out}" || fail "--doctor did not confirm mode-0600 safe key"
if grep -qF "Insecure key permissions" "${TMP_ROOT}/doc-clean.err"; then
    fail "--doctor falsely warned on mode 0600 key"
fi

# AUDIT-08: [storage] # comment + single-quoted sqlite_path, 0700 key rejection, peer/sentinel key audit, and metrics probe.
DOC_SINGLE_CFG="${TMP_ROOT}/doctor-single-quote.toml"
cat > "${DOC_SINGLE_CFG}" <<EOF
mode = "standalone"

[storage] # inline comment
sqlite_path = '${DOC_DATA}/haldir.db'
EOF
chmod 0700 "${DOC_DATA}/haldir-node.key"
(cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${DOC_SINGLE_CFG}" >/dev/null 2>"${TMP_ROOT}/doc-0700.err")
grep -qF "Insecure key permissions" "${TMP_ROOT}/doc-0700.err" || fail "--doctor did not warn on mode 0700 key or failed to parse single-quoted sqlite_path"
chmod 0600 "${DOC_DATA}/haldir-node.key"

touch "${DOC_DATA}/haldir-peer.key" "${DOC_DATA}/haldir-sentinel.key"
chmod 0644 "${DOC_DATA}/haldir-peer.key" "${DOC_DATA}/haldir-sentinel.key"
(cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${DOC_SINGLE_CFG}" >/dev/null 2>"${TMP_ROOT}/doc-extra-keys.err")
grep -qF "haldir-peer.key" "${TMP_ROOT}/doc-extra-keys.err" || fail "--doctor did not audit haldir-peer.key"
grep -qF "haldir-sentinel.key" "${TMP_ROOT}/doc-extra-keys.err" || fail "--doctor did not audit haldir-sentinel.key"
chmod 0600 "${DOC_DATA}/haldir-peer.key"
chmod 0640 "${DOC_DATA}/haldir-sentinel.key"
(cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${DOC_SINGLE_CFG}" >/dev/null 2>"${TMP_ROOT}/doc-extra-clean.err")
if grep -qF "Insecure key permissions" "${TMP_ROOT}/doc-extra-clean.err"; then
    fail "--doctor falsely warned on 0600 haldir-peer.key / 0640 haldir-sentinel.key: $(cat "${TMP_ROOT}/doc-extra-clean.err")"
fi
chmod 0700 "${DOC_DATA}/haldir-sentinel.key"
(cd "${DOC_CWD}" && "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${DOC_SINGLE_CFG}" >/dev/null 2>"${TMP_ROOT}/doc-sentinel-0700.err")
grep -qF "haldir-sentinel.key" "${TMP_ROOT}/doc-sentinel-0700.err" || fail "--doctor did not reject mode 0700 haldir-sentinel.key"
chmod 0600 "${DOC_DATA}/haldir-sentinel.key"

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

# Every failure prints one JSON object: a die inside $(...), and a command stopped by `set -e`.
LONE_DIR="${TMP_ROOT}/no-checkout/bin"
mkdir -p "${LONE_DIR}"
cp "${INSTALL_SH}" "${LONE_DIR}/install.sh"
assert_json_error() {
    local label="$1" expected="$2" payload rc=0
    shift 2
    payload="$(cd "${LONE_DIR}" && "$@" --json --no-modify-path --bin-dir "${TMP_ROOT}/json-err-bin" 2>/dev/null)" || rc=$?
    [[ "${rc}" -ne 0 ]] || fail "${label}: expected a non-zero exit"
    assert_json_payload "${label}" "${payload}" "status=error" "dry_run=false" "prefix:error:${expected}"
}
assert_json_error "invalid --version" "invalid version 'not-a-version'" "${INSTALL_SH}" --version not-a-version
assert_json_error "failed release lookup" "failed to resolve latest release tag" \
    env HALDIR_DOWNLOAD_BASE="${BASE_URL}/missing" "${INSTALL_SH}"
assert_json_error "--from-source outside a checkout" "--from-source must be run inside" \
    "${LONE_DIR}/install.sh" --from-source
assert_json_error "download answered with 404" "installer stopped with exit code" \
    env HALDIR_DOWNLOAD_BASE="${BASE_URL}" "${INSTALL_SH}" --version 9.9.9
pass "--json verified for install, offline-dir, rollback, doctor (ok+err), dry-run, uninstall, escaping, and failures"

# 14b. --profile auto resolution + --dry-run --profile auto / --auto --dry-run.
auto_dry_out="$("${INSTALL_SH}" --dry-run --profile auto --version 0.1.0 --bin-dir "${TMP_ROOT}/dry-prof-auto")"
grep -qF "Profile" <<<"${auto_dry_out}" || fail "--dry-run --profile auto missing Profile line"
grep -qF "(auto-detected)" <<<"${auto_dry_out}" || fail "--dry-run --profile auto missing '(auto-detected)'"
auto_flag_dry_out="$(env -u HALDIR_PROFILE "${INSTALL_SH}" --auto --dry-run --version 0.1.0 --bin-dir "${TMP_ROOT}/dry-auto-flag")"
grep -qF "Profile" <<<"${auto_flag_dry_out}" || fail "--auto --dry-run missing Profile step"
grep -qF "(auto-detected)" <<<"${auto_flag_dry_out}" || fail "--auto --dry-run missing '(auto-detected)'"

auto_json="$(HALDIR_PROFILE="auto" "${INSTALL_SH}" --dry-run --version 0.1.0 --bin-dir "${TMP_ROOT}/dry-prof-auto-json" --json)"
python3 - "${auto_json}" <<'PY'
import json, sys
obj = json.loads(sys.argv[1])
if obj.get("profile") not in ("default", "wordpress", "k8s"):
    sys.stderr.write(f"expected concrete auto-resolved profile, got {obj.get('profile')!r}\n")
    sys.exit(1)
PY

DETECT_WP_HTML="${TMP_ROOT}/detect-wp-html"
mkdir -p "${DETECT_WP_HTML}/var/www/html"
touch "${DETECT_WP_HTML}/var/www/html/wp-config.php"
wp_html_json="$(HALDIR_DETECT_ROOT="${DETECT_WP_HTML}" "${INSTALL_SH}" --dry-run --profile auto --version 0.1.0 --json)"
assert_json_payload "profile auto wp html" "${wp_html_json}" "profile=wordpress"

DETECT_WP_HTML_NESTED="${TMP_ROOT}/detect-wp-html-nested"
mkdir -p "${DETECT_WP_HTML_NESTED}/var/www/html/wordpress"
touch "${DETECT_WP_HTML_NESTED}/var/www/html/wordpress/wp-config.php"
wp_html_nested_json="$(HALDIR_DETECT_ROOT="${DETECT_WP_HTML_NESTED}" "${INSTALL_SH}" --dry-run --profile auto --version 0.1.0 --json)"
assert_json_payload "profile auto wp /var/www/html/*" "${wp_html_nested_json}" "profile=wordpress"

DETECT_WP_SITE="${TMP_ROOT}/detect-wp-site"
mkdir -p "${DETECT_WP_SITE}/var/www/blog"
touch "${DETECT_WP_SITE}/var/www/blog/wp-config.php"
wp_site_json="$(HALDIR_DETECT_ROOT="${DETECT_WP_SITE}" "${INSTALL_SH}" --dry-run --profile auto --version 0.1.0 --json)"
assert_json_payload "profile auto wp /var/www/*" "${wp_site_json}" "profile=wordpress"

DETECT_WP_SRV="${TMP_ROOT}/detect-wp-srv"
mkdir -p "${DETECT_WP_SRV}/srv/shop"
touch "${DETECT_WP_SRV}/srv/shop/wp-config.php"
wp_srv_json="$(HALDIR_DETECT_ROOT="${DETECT_WP_SRV}" "${INSTALL_SH}" --dry-run --profile auto --version 0.1.0 --json)"
assert_json_payload "profile auto wp /srv/*" "${wp_srv_json}" "profile=wordpress"

DETECT_K8S_DIR="${TMP_ROOT}/detect-k8s-dir"
mkdir -p "${DETECT_K8S_DIR}/etc/kubernetes"
k8s_dir_json="$(HALDIR_DETECT_ROOT="${DETECT_K8S_DIR}" "${INSTALL_SH}" --dry-run --profile auto --version 0.1.0 --json)"
assert_json_payload "profile auto k8s dir" "${k8s_dir_json}" "profile=k8s"

DETECT_EMPTY="${TMP_ROOT}/detect-empty"
DETECT_KUBELET_BIN="${TMP_ROOT}/detect-kubelet-bin"
mkdir -p "${DETECT_EMPTY}" "${DETECT_KUBELET_BIN}"
printf '#!/bin/sh\nexit 0\n' > "${DETECT_KUBELET_BIN}/kubelet"
chmod 0755 "${DETECT_KUBELET_BIN}/kubelet"
k8s_bin_prof="$(sh -eu -c ". \"${INSTALL_LIB}\"; PATH=\"${DETECT_KUBELET_BIN}\"; HALDIR_DETECT_ROOT=\"${DETECT_EMPTY}\"; PROFILE=auto; resolve_profile; printf '%s' \"\$PROFILE\"")"
[[ "${k8s_bin_prof}" == "k8s" ]] || fail "expected kubelet in PATH to resolve auto profile to k8s, got '${k8s_bin_prof}'"

default_prof="$(sh -eu -c ". \"${INSTALL_LIB}\"; PATH=\"${DETECT_EMPTY}\"; HALDIR_DETECT_ROOT=\"${DETECT_EMPTY}\"; PROFILE=auto; resolve_profile; printf '%s' \"\$PROFILE\"")"
[[ "${default_prof}" == "default" ]] || fail "expected empty root/PATH to resolve auto profile to default, got '${default_prof}'"
pass "--profile auto detection (wordpress html/var-www/srv, k8s dir/kubelet, default fallback) + --dry-run"

# 14c. --print-proxy for all 6 proxies, security invariants, byte-for-byte repo sync, and invalid proxy rejection.
nginx_snip="$("${INSTALL_SH}" --print-proxy nginx)"
for token in \
    'location = /_haldir/check' \
    '127.0.0.1:9091' \
    '$upstream_http_x_haldir_action' \
    '$upstream_http_link' \
    '$upstream_http_x_request_id' \
    'add_header Link $haldir_link always;' \
    'add_header X-Request-Id $haldir_req_id always;' \
    'location @haldir_denied' \
    'proxy_buffering off;' \
    '127.0.0.1:8080' \
    'error_page 500 502 503 504 = @haldir_no_answer;' \
    'proxy_intercept_errors on;' \
    'location @haldir_no_answer' \
    'proxy_set_header X-Original-Method $request_method;' \
    'map $http_upgrade $haldir_upgrade {' \
    'proxy_set_header Upgrade $haldir_upgrade;' \
    'proxy_set_header Connection $haldir_connection;' \
    'return 403'
do
    grep -qF -- "${token}" <<<"${nginx_snip}" || fail "--print-proxy nginx missing '${token}'"
done
if grep -qF '$http_x_haldir_action' <<<"${nginx_snip}"; then
    fail "--print-proxy nginx must NEVER reference client-spoofable \$http_x_haldir_action"
fi

caddy_snip="$("${INSTALL_SH}" --print-proxy caddy)"
for token in '@haldir_check' 'forward_auth @haldir_check 127.0.0.1:9091' 'uri /_haldir/check' 'copy_headers Link X-Request-Id' '+Link {http.request.header.Link}' '?X-Request-Id {http.request.header.X-Request-Id}' 'X-Original-URI {uri}' 'header_up X-Original-Method {method}' '{client_ip}' '@tarpit' 'flush_interval -1' '127.0.0.1:8080' '@blocked' '403' 'handle_errors' 'vars haldir_state asking' 'vars haldir_state answered' 'response_header_timeout 250ms' 'request_header @haldir_ws Connection Upgrade' 'request_header @haldir_not_ws -Connection'; do
    grep -qF -- "${token}" <<<"${caddy_snip}" || fail "--print-proxy caddy missing '${token}'"
done

traefik_snip="$("${INSTALL_SH}" --print-proxy traefik)"
for token in '127.0.0.1:9091/_haldir/check?tarpit_status=418' 'authResponseHeaders:' '- "X-Request-Id"' 'haldir-tarpit-svc' '127.0.0.1:8080' 'does NOT fail open' 'X-Real-IP: ""' 'X-Original-URI: ""' 'X-Original-Method: ""' 'app-websocket-router:' 'Connection: "Upgrade"'; do
    grep -qF -- "${token}" <<<"${traefik_snip}" || fail "--print-proxy traefik missing '${token}'"
done
if grep -qF -- '- "Link"' <<<"${traefik_snip}"; then
    fail "--print-proxy traefik must not copy Link via forwardAuth.authResponseHeaders"
fi

envoy_snip="$("${INSTALL_SH}" --print-proxy envoy)"
for token in 'failure_mode_allow: true' 'envoy.filters.http.ext_authz' 'http://127.0.0.1:9091' 'path_prefix: /_haldir/check' 'allowed_upstream_headers:' 'allowed_client_headers_on_success:' 'exact: link' 'exact: x-request-id' 'port_value: 9091' 'port_value: 8080' 'upgrade_type: websocket'; do
    grep -qF -- "${token}" <<<"${envoy_snip}" || fail "--print-proxy envoy missing '${token}'"
done
if grep -qE 'allowed_client_headers:|exact:[[:space:]]*x-haldir-(decision|action)' <<<"${envoy_snip}"; then
    fail "--print-proxy envoy must NEVER expose x-haldir-* headers via allowed_client_headers"
fi

haproxy_snip="$("${INSTALL_SH}" --print-proxy haproxy)"
for token in '127.0.0.1:9091' '127.0.0.1:8080' 'send-proxy-v2 check check-send-proxy' 'deny_status 403' 'http-response add-header Link' 'http-response set-header X-Request-Id' 'httpclient.retries 0' 'http-reuse never' '#lua core.register_action("haldir_check"' 'headers["x-original-method"] = { txn.sf:method() }' 'http-request set-header Connection Upgrade if' 'timeout tunnel  1h'; do
    grep -qF -- "${token}" <<<"${haproxy_snip}" || fail "--print-proxy haproxy missing '${token}'"
done

k8s_snip="$("${INSTALL_SH}" --print-proxy k8s)"
for token in ':9091/_haldir/check' 'auth_request /_haldir/check;' 'internal;' 'nginx.ingress.kubernetes.io/proxy-buffering: "off"' 'proxy_set_header X-Original-URI $request_uri;' 'proxy_set_header X-Haldir-Client-IP $remote_addr;' '$upstream_http_x_haldir_action' '$upstream_http_link' '$upstream_http_x_request_id' 'add_header Link $haldir_link always;' 'add_header X-Request-Id $haldir_req_id always;' 'proxy_buffering off;' ':8080' '@haldir_denied' 'error_page 500 502 503 504 = @haldir_no_answer;' 'location @haldir_no_answer' 'proxy_set_header X-Original-Method $request_method;'; do
    grep -qF -- "${token}" <<<"${k8s_snip}" || fail "--print-proxy k8s missing '${token}'"
done
if grep -qF '$http_x_haldir_action' <<<"${k8s_snip}"; then
    fail "--print-proxy k8s must NEVER reference client-spoofable \$http_x_haldir_action"
fi

apache_snip="$("${INSTALL_SH}" --print-proxy apache)"
for token in 'ProxyPreserveHost On' 'RequestHeader unset Connection' 'RequestHeader unset X-JA4' 'RequestHeader set X-Haldir-Client-IP' 'http://127.0.0.1:8080/' 'flushpackets=on' 'status=+H' 'Proxy100Continue Off' 'upgrade=websocket'; do
    grep -qF -- "${token}" <<<"${apache_snip}" || fail "--print-proxy apache missing '${token}'"
done

for pair in \
    "nginx:nginx.conf" \
    "caddy:Caddyfile" \
    "apache:apache2.conf" \
    "traefik:traefik.yml" \
    "envoy:envoy.yaml" \
    "haproxy:haproxy.cfg" \
    "k8s:k8s-ingress.yaml"
do
    pname="${pair%%:*}"
    pfile="${pair##*:}"
    rendered_file="${TMP_ROOT}/sync-${pname}"
    "${INSTALL_SH}" --print-proxy "${pname}" > "${rendered_file}"
    if grep -qiF 'x-api-schema-ref' "${rendered_file}"; then
        fail "--print-proxy ${pname} leaked legacy X-Api-Schema-Ref header"
    fi
    cmp -s "${rendered_file}" "${REPO_ROOT}/deploy/proxies/${pfile}" \
        || fail "--print-proxy ${pname} drifted from deploy/proxies/${pfile}"
done

for bad_print in bogus all none auto; do
    if "${INSTALL_SH}" --print-proxy "${bad_print}" >/dev/null 2>&1; then
        fail "expected --print-proxy '${bad_print}' to fail"
    fi
done
if "${INSTALL_SH}" --dry-run --proxy bogus --version 0.1.0 >/dev/null 2>&1; then
    fail "expected --proxy bogus to fail"
fi
pass "--print-proxy verified for all 7 proxies (nginx/caddy/apache/traefik/envoy/haproxy/k8s) and rejected bogus values"

# 14d. --proxy all --proxy-out <tmpdir> (dry-run + offline), single/none, and detect_proxy().
PROXY_ALL_DIR="${TMP_ROOT}/proxy-all-dry"
proxy_all_out="$("${INSTALL_SH}" --dry-run --proxy all --proxy-out "${PROXY_ALL_DIR}" --version 0.1.0)"
grep -qF "7 snippets" <<<"${proxy_all_out}" || fail "--proxy all --proxy-out missing '7 snippets' step"
for pname in nginx caddy apache traefik envoy haproxy k8s; do
    pfile="${PROXY_ALL_DIR}/${pname}.conf"
    [[ -s "${pfile}" ]] || fail "missing or empty proxy snippet '${pfile}'"
    expected_file="${TMP_ROOT}/expected-${pname}.conf"
    "${INSTALL_SH}" --print-proxy "${pname}" > "${expected_file}"
    cmp -s "${pfile}" "${expected_file}" || fail "written snippet '${pfile}' differs from --print-proxy ${pname}"
done

PROXY_OFFLINE_OUT="${TMP_ROOT}/proxy-all-offline"
HALDIR_DOWNLOAD_BASE="https://invalid.invalid" \
    "${INSTALL_SH}" --offline-dir "${OFFLINE_GOOD}" --proxy all --proxy-out "${PROXY_OFFLINE_OUT}" \
    --no-modify-path --bin-dir "${TMP_ROOT}/proxy-offline-bin" >/dev/null
for pname in nginx caddy apache traefik envoy haproxy k8s; do
    [[ -s "${PROXY_OFFLINE_OUT}/${pname}.conf" ]] || fail "offline --proxy all missing '${pname}.conf'"
done

PROXY_SINGLE_DIR="${TMP_ROOT}/proxy-single"
"${INSTALL_SH}" --dry-run --proxy nginx --proxy-out "${PROXY_SINGLE_DIR}" --version 0.1.0 >/dev/null
[[ -s "${PROXY_SINGLE_DIR}/nginx.conf" ]] || fail "--proxy nginx --proxy-out did not write nginx.conf"
[[ ! -e "${PROXY_SINGLE_DIR}/caddy.conf" ]] || fail "--proxy nginx --proxy-out unexpectedly wrote caddy.conf"

# An operator's own changes to a snippet survive the next run.
echo '# our server_name' >> "${PROXY_SINGLE_DIR}/nginx.conf"
cp "${PROXY_SINGLE_DIR}/nginx.conf" "${TMP_ROOT}/nginx-of-the-operator"
"${INSTALL_SH}" --dry-run --proxy nginx --proxy-out "${PROXY_SINGLE_DIR}" --version 0.1.0 >/dev/null 2>"${TMP_ROOT}/proxy-kept"
cmp -s "${PROXY_SINGLE_DIR}/nginx.conf" "${TMP_ROOT}/nginx-of-the-operator" || fail "a second run overwrote a changed proxy snippet"
cmp -s "${PROXY_SINGLE_DIR}/nginx.conf.new" "${TMP_ROOT}/expected-nginx.conf" || fail "the snippet of the new version is missing"
grep -qF "Kept ${PROXY_SINGLE_DIR}/nginx.conf" "${TMP_ROOT}/proxy-kept" || fail "nobody was told about the kept snippet"

PROXY_NONE_DIR="${TMP_ROOT}/proxy-none"
"${INSTALL_SH}" --dry-run --proxy none --proxy-out "${PROXY_NONE_DIR}" --version 0.1.0 >/dev/null
[[ ! -e "${PROXY_NONE_DIR}/nginx.conf" ]] || fail "--proxy none --proxy-out unexpectedly wrote nginx.conf"

for pair in "nginx:nginx" "caddy:caddy" "apache2:apache" "httpd:apache" "traefik:traefik" "haproxy:haproxy" "envoy:envoy" "kubectl:k8s" "kubelet:k8s"; do
    cmd_name="${pair%%:*}"
    exp_proxy="${pair##*:}"
    stub_dir="${TMP_ROOT}/stub-${cmd_name}"
    mkdir -p "${stub_dir}"
    printf '#!/bin/sh\nexit 0\n' > "${stub_dir}/${cmd_name}"
    chmod 0755 "${stub_dir}/${cmd_name}"
    got_proxy="$(sh -eu -c ". \"${INSTALL_LIB}\"; PATH=\"${stub_dir}\"; HALDIR_DETECT_ROOT=\"${DETECT_EMPTY}\"; detect_proxy")"
    [[ "${got_proxy}" == "${exp_proxy}" ]] || fail "detect_proxy with '${cmd_name}' returned '${got_proxy}', expected '${exp_proxy}'"
done
# AUDIT-06: caddy precedes nginx (matching stack_detect.rs), and config files/dirs detect proxies when PATH is empty.
stub_both="${TMP_ROOT}/stub-caddy-nginx"
mkdir -p "${stub_both}"
for c in caddy nginx; do
    printf '#!/bin/sh\nexit 0\n' > "${stub_both}/${c}"
    chmod 0755 "${stub_both}/${c}"
done
got_prec="$(sh -eu -c ". \"${INSTALL_LIB}\"; PATH=\"${stub_both}\"; HALDIR_DETECT_ROOT=\"${DETECT_EMPTY}\"; detect_proxy")"
[[ "${got_prec}" == "caddy" ]] || fail "detect_proxy with both caddy and nginx returned '${got_prec}', expected 'caddy'"

for pair in \
    "etc/caddy/Caddyfile:file:caddy" \
    "etc/nginx/nginx.conf:file:nginx" \
    "etc/apache2/apache2.conf:file:apache" \
    "etc/httpd/conf/httpd.conf:file:apache" \
    "etc/traefik:dir:traefik" \
    "etc/haproxy/haproxy.cfg:file:haproxy" \
    "etc/envoy:dir:envoy" \
    "etc/kubernetes:dir:k8s"
do
    rel_path="${pair%%:*}"
    rest="${pair#*:}"
    kind="${rest%%:*}"
    exp_proxy="${rest##*:}"
    cfg_root="${TMP_ROOT}/detect-proxy-${exp_proxy}-$(echo "${rel_path}" | tr '/.' '__')"
    if [[ "${kind}" == "dir" ]]; then
        mkdir -p "${cfg_root}/${rel_path}"
    else
        mkdir -p "$(dirname "${cfg_root}/${rel_path}")"
        : > "${cfg_root}/${rel_path}"
    fi
    got_cfg_proxy="$(sh -eu -c ". \"${INSTALL_LIB}\"; PATH=\"${DETECT_EMPTY}\"; HALDIR_DETECT_ROOT=\"${cfg_root}\"; detect_proxy")"
    [[ "${got_cfg_proxy}" == "${exp_proxy}" ]] || fail "detect_proxy with '${rel_path}' returned '${got_cfg_proxy}', expected '${exp_proxy}'"
done
got_none="$(sh -eu -c ". \"${INSTALL_LIB}\"; PATH=\"${DETECT_EMPTY}\"; HALDIR_DETECT_ROOT=\"${DETECT_EMPTY}\"; detect_proxy")"
[[ "${got_none}" == "none" ]] || fail "detect_proxy with empty PATH returned '${got_none}', expected 'none'"

# AUDIT-06: provision_systemd with --auto omits --profile unless explicitly set.
AUTO_INIT_DIR="${TMP_ROOT}/auto-init-test"
mkdir -p "${AUTO_INIT_DIR}/bin" "${AUTO_INIT_DIR}/etc" "${AUTO_INIT_DIR}/data"
cat > "${AUTO_INIT_DIR}/bin/haldir" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" > "${HALDIR_RECORD_ARGS}"
exit 0
EOF
chmod 0755 "${AUTO_INIT_DIR}/bin/haldir"
AUTO_STUBS="id() { echo 0; }; systemctl() { :; }; ensure_systemd_user() { :; }; chown() { :; }; chmod() { :; }; install() { :; }; write_proxy_snippets() { :; }; write_systemd_unit() { :; }; sync_nftables_dropin() { :; }; remove_nftables_table() { :; }; check_systemd_health() { :; }; TARGET_OS=linux; TARGET_BIN=\"${AUTO_INIT_DIR}/bin/haldir\"; SYSTEMD_CONFIG_DIR=\"${AUTO_INIT_DIR}/etc\"; SYSTEMD_CONFIG=\"${AUTO_INIT_DIR}/etc/haldir.toml\"; SYSTEMD_DATA_DIR=\"${AUTO_INIT_DIR}/data\"; SYSTEMD_UNIT=\"${AUTO_INIT_DIR}/haldir.service\""
HALDIR_RECORD_ARGS="${AUTO_INIT_DIR}/args-auto" sh -eu -c ". \"${INSTALL_LIB}\"; ${AUTO_STUBS}; provision_systemd" sh --auto --systemd --bin-dir "${AUTO_INIT_DIR}/bin" >/dev/null
auto_args="$(cat "${AUTO_INIT_DIR}/args-auto")"
if grep -q -- '--profile' <<<"${auto_args}"; then
    fail "provision_systemd --auto passed --profile unexpectedly: ${auto_args}"
fi
grep -q -- 'init --auto ' <<<"${auto_args}" || fail "provision_systemd --auto missed 'init --auto': ${auto_args}"
HALDIR_RECORD_ARGS="${AUTO_INIT_DIR}/args-explicit" sh -eu -c ". \"${INSTALL_LIB}\"; ${AUTO_STUBS}; provision_systemd" sh --auto --profile wordpress --systemd --bin-dir "${AUTO_INIT_DIR}/bin" >/dev/null
explicit_args="$(cat "${AUTO_INIT_DIR}/args-explicit")"
grep -q -- '--profile wordpress' <<<"${explicit_args}" || fail "provision_systemd --auto --profile wordpress did not pass --profile: ${explicit_args}"
pass "--proxy all --proxy-out, detect_proxy() parity with stack_detect.rs, and --auto init --profile omission"

# 14e. Zero-friction PATH hint and --systemd Next-Steps UX.
PATH_HINT_HOME="${TMP_ROOT}/path-hint-home"
mkdir -p "${PATH_HINT_HOME}"
PATH_HINT_BIN="${PATH_HINT_HOME}/.haldir/bin"
path_hint_out="$(HOME="${PATH_HINT_HOME}" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --no-modify-path --bin-dir "${PATH_HINT_BIN}")"
python3 - "${path_hint_out}" <<'PY'
import sys
lines = [line.rstrip() for line in sys.argv[1].splitlines()]
want_export = '  export PATH="$HOME/.haldir/bin:$PATH"   # or open a new shell'
want_demo = '  haldir top --demo'
try:
    idx = lines.index(want_export)
except ValueError:
    sys.stderr.write(f"missing exact PATH export hint line in output:\n{sys.argv[1]}\n")
    sys.exit(1)
if idx + 1 >= len(lines) or lines[idx + 1] != want_demo:
    got = lines[idx + 1] if idx + 1 < len(lines) else "<EOF>"
    sys.stderr.write(f"expected '{want_demo}' immediately after PATH hint, got {got!r}\n")
    sys.exit(1)
PY

in_path_out="$(PATH="${PATH_HINT_BIN}:${PATH}" HOME="${PATH_HINT_HOME}" HALDIR_DOWNLOAD_BASE="${BASE_URL}" \
    "${INSTALL_SH}" --version 0.1.0 --no-modify-path --bin-dir "${PATH_HINT_BIN}")"
if grep -qF 'export PATH=' <<<"${in_path_out}"; then
    fail "Next steps printed export PATH= even though BIN_DIR was already in PATH"
fi

systemd_next="$(sh -eu -c ". \"${INSTALL_LIB}\"; DO_SYSTEMD=1; QUIET=0; PROXY_WRITTEN_COUNT=1; PROXY_WRITTEN_DIR=/etc/haldir/proxies; PROXY_WRITTEN_LIST=nginx; print_next_steps")"
for token in \
    '/etc/haldir/proxies/nginx.conf' \
    'sudo systemctl status haldir' \
    'sudo systemctl reload haldir' \
    'haldir top' \
    'haldir report'
do
    grep -qF -- "${token}" <<<"${systemd_next}" || fail "--systemd Next steps missing '${token}'"
done
pass "Zero-friction PATH hint (immediate haldir top --demo) and --systemd proxy Next steps UX"

# 14f. check_systemd_health probes /healthz first and falls back to /metrics.
HEALTH_PORT_FILE="${TMP_ROOT}/health.port"
HEALTH_MODE_FILE="${TMP_ROOT}/health.mode"
printf 'healthz' > "${HEALTH_MODE_FILE}"
python3 - "${HEALTH_PORT_FILE}" "${HEALTH_MODE_FILE}" <<'PY' &
import http.server, sys

port_file, mode_file = sys.argv[1], sys.argv[2]

class HealthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        mode = open(mode_file).read().strip()
        if mode == "foreign":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"prometheus_build_info 1\n")
            return
        if self.path == "/healthz" and mode == "healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
            return
        if self.path == "/metrics":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"haldir_runtime_up 1\n")
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):
        pass

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HealthHandler)
with open(port_file, "w") as fh:
    fh.write(str(httpd.server_address[1]))
httpd.serve_forever()
PY
HEALTH_PID=$!
for _ in $(seq 1 50); do
    [[ -s "${HEALTH_PORT_FILE}" ]] && break
    sleep 0.05
done
[[ -s "${HEALTH_PORT_FILE}" ]] || fail "loopback health server failed to start"
HEALTH_PORT="$(cat "${HEALTH_PORT_FILE}")"
HEALTH_CFG="${TMP_ROOT}/health.toml"
cat > "${HEALTH_CFG}" <<EOF
[http]
admin_listen_addr = "127.0.0.1:${HEALTH_PORT}"
EOF

healthz_out="$(sh -eu -c ". \"${INSTALL_LIB}\"; QUIET=0; check_systemd_health \"${HEALTH_CFG}\"")"
grep -qF "/healthz)" <<<"${healthz_out}" || fail "check_systemd_health did not prefer /healthz: ${healthz_out}"

# A failed probe fails the install, so a proxy setting or other valid TOML must not cause one.
printf "[http] # control plane\nadmin_listen_addr = '127.0.0.1:%s'\n" "${HEALTH_PORT}" > "${TMP_ROOT}/health-literal.toml"
literal_out="$(http_proxy="http://127.0.0.1:1" sh -eu -c ". \"${INSTALL_LIB}\"; QUIET=0; sleep() { :; }; check_systemd_health \"${TMP_ROOT}/health-literal.toml\"" 2>&1)"
grep -qF "/healthz)" <<<"${literal_out}" || fail "healthy service reported as down: ${literal_out}"

printf 'metrics_only' > "${HEALTH_MODE_FILE}"
metrics_fb_out="$(sh -eu -c ". \"${INSTALL_LIB}\"; QUIET=0; check_systemd_health \"${HEALTH_CFG}\"")"
grep -qF "/metrics)" <<<"${metrics_fb_out}" || fail "check_systemd_health did not fall back to /metrics: ${metrics_fb_out}"

# Prometheus listens on 9090 by default: its 200 answers must not pass for a running Haldir.
printf 'foreign' > "${HEALTH_MODE_FILE}"
foreign_out="$(sh -eu -c ". \"${INSTALL_LIB}\"; QUIET=0; sleep() { :; }; check_systemd_health \"${HEALTH_CFG}\"" 2>&1)"
if grep -qF "haldir.service active" <<<"${foreign_out}"; then
    fail "check_systemd_health accepted another service on the admin port: ${foreign_out}"
fi
# AUDIT-08: --doctor metrics probe uses probe_http_ok (--noproxy + haldir_runtime_up check).
DOC_METRICS_CFG="${TMP_ROOT}/doctor-metrics.toml"
cat > "${DOC_METRICS_CFG}" <<EOF
mode = "standalone"
[http]
admin_listen_addr = "127.0.0.1:${HEALTH_PORT}"
EOF
doc_foreign_out="$(http_proxy="http://127.0.0.1:1" "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${DOC_METRICS_CFG}")"
grep -qF "not reachable" <<<"${doc_foreign_out}" || fail "--doctor accepted foreign 200 service on metrics port: ${doc_foreign_out}"
printf 'metrics_only' > "${HEALTH_MODE_FILE}"
doc_real_out="$(http_proxy="http://127.0.0.1:1" "${INSTALL_SH}" --doctor --bin-dir "${DOC_BIN}" --config "${DOC_METRICS_CFG}")"
grep -qF "reachable (http://127.0.0.1:${HEALTH_PORT}/metrics)" <<<"${doc_real_out}" || fail "--doctor failed metrics probe with http_proxy set: ${doc_real_out}"
kill "${HEALTH_PID}" 2>/dev/null || true
wait "${HEALTH_PID}" 2>/dev/null || true
HEALTH_PID=""
pass "check_systemd_health and --doctor probe /healthz & /metrics with haldir_runtime_up body check and proxy bypass"

# 14g. A service that never answers is a failed install: JSON status, stderr and exit code all say so.
# Only the parts that need root and systemd are replaced; the health probe and main are the real ones.
UNHEALTHY_BIN="${TMP_ROOT}/unhealthy-bin"
run_unhealthy() {
    local setup="$1"
    shift
    sh -eu -c ". \"${INSTALL_LIB}\"; sleep() { :; }; ${setup}" sh --systemd --bin-dir "${UNHEALTHY_BIN}" "$@" \
        2>"${TMP_ROOT}/unhealthy.err"
}
INSTALL_SETUP="provision_systemd() { check_systemd_health \"${HEALTH_CFG}\"; }; main"
rc=0
unhealthy_json="$(run_unhealthy "${INSTALL_SETUP}" --offline-dir "${OFFLINE_GOOD}" --json)" || rc=$?
[[ "${rc}" -eq 1 ]] || fail "--systemd --json with a dead service exited ${rc}: ${unhealthy_json}"
assert_json_payload "unhealthy --systemd --json" "${unhealthy_json}" \
    "status=error" "action=offline_install" "version=haldir 0.1.0" "systemd=true" "prefix:error:haldir.service did not answer"
grep -qF "haldir.service did not answer" "${TMP_ROOT}/unhealthy.err" || fail "--json hid the unhealthy service from stderr"
rc=0
run_unhealthy "${INSTALL_SETUP}" --offline-dir "${OFFLINE_GOOD}" >/dev/null || rc=$?
[[ "${rc}" -eq 1 ]] || fail "--systemd with a dead service exited ${rc}, expected 1"

cp "${UNHEALTHY_BIN}/haldir" "${UNHEALTHY_BIN}/haldir.prev"
rc=0
unhealthy_json="$(run_unhealthy "id() { echo 0; }; systemctl() { :; }; detect_platform; TARGET_OS=linux; SYSTEMD_CONFIG=\"${HEALTH_CFG}\"; do_rollback" --rollback --json)" || rc=$?
[[ "${rc}" -eq 1 ]] || fail "--rollback --systemd --json with a dead service exited ${rc}: ${unhealthy_json}"
assert_json_payload "unhealthy --rollback --json" "${unhealthy_json}" "status=error" "action=rollback" "systemd=true"

# Without an admin listener, or without curl and wget, systemd is asked instead of failing the install.
NO_HTTP_CFG="${TMP_ROOT}/no-http.toml"
printf '[http]\nenabled = false\n\n[ssh]\nenabled = true\n' > "${NO_HTTP_CFG}"
NO_CLIENT_PATH="${TMP_ROOT}/no-http-client"
mkdir -p "${NO_CLIENT_PATH}"
ln -s "$(command -v awk)" "${NO_CLIENT_PATH}/awk"
for probe in "check_systemd_health \"${NO_HTTP_CFG}\"" "PATH=\"${NO_CLIENT_PATH}\"; check_systemd_health \"${HEALTH_CFG}\""; do
    state="$(run_unhealthy "systemctl() { [ \"\$1\" = is-active ]; }; ${probe}; printf '%s' \"\$SERVICE_UNHEALTHY\"" --quiet)"
    [[ "${state}" == "0" ]] || fail "active unit without a probe target reported as unhealthy (${probe})"
    state="$(run_unhealthy "systemctl() { return 3; }; ${probe}; printf '%s' \"\$SERVICE_UNHEALTHY\"" --quiet)"
    [[ "${state}" == "1" ]] || fail "inactive unit without a probe target reported as healthy (${probe})"
done
pass "a service that does not come up fails --systemd and --rollback with status error and exit code 1"

# `systemctl mask` makes the unit a link to /dev/null. Written through it, the unit gave the device the
# mode 0644, and no program without root could write to /dev/null any more. The user step ends the run
# here, so that a missing check cannot harm the machine of the test.
ln -s /dev/null "${TMP_ROOT}/masked.service"
masked="$(run_unhealthy "id() { echo 0; }; systemctl() { :; }; ensure_systemd_user() { echo went-on; exit 1; }; TARGET_OS=linux; SYSTEMD_UNIT=\"${TMP_ROOT}/masked.service\"; provision_systemd" 2>&1)" || true
[[ "${masked}" != *went-on* ]] || fail "--systemd writes the unit of a masked service"
grep -qF 'systemctl unmask haldir.service' "${TMP_ROOT}/unhealthy.err" || fail "--systemd does not explain a masked service: $(cat "${TMP_ROOT}/unhealthy.err")"
pass "--systemd refuses a masked service and leaves /dev/null alone"

# 14h. Only the nftables firewall backend gets CAP_NET_ADMIN, from a drop-in that leaves the unit alone.
NFT_DIR="${TMP_ROOT}/nft-dropin"
NFT_CONF="${NFT_DIR}/haldir.service.d/40-nftables.conf"
NFT_VARS="SYSTEMD_UNIT=\"${NFT_DIR}/haldir.service\"; SYSTEMD_NFT_DROPIN=\"${NFT_CONF}\"; SYSTEMD_CONFIG=\"${NFT_DIR}/haldir.toml\"; QUIET=0"
mkdir -p "${NFT_DIR}"
# As root, --uninstall removes the table of Haldir: never the one of the machine that runs this test.
nft_run() { sh -eu -c ". \"${INSTALL_LIB}\"; ${NFT_VARS}; nft() { return 1; }; $1"; }
enforce_cfg() { printf '[http]\nenabled = true\n\n[enforce] # drivers\n%b\n[storage]\nsqlite_path = "x"\n' "$1" > "${NFT_DIR}/haldir.toml"; }
enforce_cfg 'firewall_backend = "nftables" # OS firewall\nfirewall_dry_run = false\n'
nft_run "sync_nftables_dropin \"${NFT_DIR}/haldir.toml\"" >/dev/null
for key in 'AmbientCapabilities=CAP_NET_ADMIN' 'CapabilityBoundingSet=CAP_NET_ADMIN' 'RestrictAddressFamilies=AF_NETLINK' 'PrivateUsers=false'; do
    grep -qxF "${key}" "${NFT_CONF}" || fail "nftables drop-in misses '${key}'"
done
rendered="$(nft_run "show_rendered_units")"
grep -qF "Rendered systemd drop-in (${NFT_CONF})" <<<"${rendered}" || fail "--dry-run hides the nftables drop-in"
if grep -q 'CAP_NET_ADMIN\|AF_NETLINK' <<<"${unit_out}"; then
    fail "the default unit grants more than before"
fi
for other in '' 'firewall_backend = "none"\n' 'firewall_backend = "nftables"\n' 'firewall_backend = "nftables"\nfirewall_dry_run = true\n' '# firewall_backend = "nftables"\nfirewall_dry_run = false\n' '[other]\nfirewall_backend = "nftables"\nfirewall_dry_run = false\n'; do
    mkdir -p "${NFT_CONF%/*}"
    : > "${NFT_CONF}"
    enforce_cfg "${other}"
    nft_run "sync_nftables_dropin \"${NFT_DIR}/haldir.toml\"" >/dev/null
    [[ ! -e "${NFT_CONF}" ]] || fail "drop-in left in place for: ${other}"
done
: > "${NFT_CONF}"
nft_run "id() { echo 0; }; systemctl() { :; }; DO_SYSTEMD=1; TARGET_BIN=\"${NFT_DIR}/haldir\"; PREV_BIN=\"${NFT_DIR}/haldir.prev\"; do_uninstall" >/dev/null
[[ ! -e "${NFT_CONF}" ]] || fail "--uninstall --systemd left the nftables drop-in behind"

# The installer replaces the unit. Changes somebody made in it must not be lost without a word.
UNIT_FILE="${NFT_DIR}/haldir.service"
first="$(nft_run write_systemd_unit 2>&1)"
[[ -z "${first}" && ! -e "${UNIT_FILE}.prev" ]] || fail "a first unit was reported as replaced: ${first}"
cp "${UNIT_FILE}" "${TMP_ROOT}/stock.service"
sed 's#^ReadWritePaths=.*#& /srv/haldir#' "${UNIT_FILE}" > "${TMP_ROOT}/changed.service"
cp "${TMP_ROOT}/changed.service" "${UNIT_FILE}"
# The second run finds the unit it wrote itself, and must not replace the kept file by that.
for attempt in 1 2; do
    nft_run write_systemd_unit >"${TMP_ROOT}/unit-${attempt}.out" 2>&1
    cmp -s "${UNIT_FILE}" "${TMP_ROOT}/stock.service" || fail "run ${attempt} did not write the unit"
    cmp -s "${UNIT_FILE}.prev" "${TMP_ROOT}/changed.service" || fail "run ${attempt} lost the changes made in the unit"
done
grep -qF "${UNIT_FILE}.prev" "${TMP_ROOT}/unit-1.out" || fail "the installer does not name the kept unit"
[[ ! -s "${TMP_ROOT}/unit-2.out" ]] || fail "an unchanged unit was reported as replaced"
nft_run "id() { echo 0; }; systemctl() { :; }; DO_SYSTEMD=1; TARGET_BIN=\"${NFT_DIR}/haldir\"; PREV_BIN=\"${NFT_DIR}/haldir.prev\"; do_uninstall" >/dev/null
[[ ! -e "${UNIT_FILE}" && ! -e "${UNIT_FILE}.prev" ]] || fail "--uninstall --systemd left a unit behind"
pass "a changed unit is kept beside the new one"

# Bans in the kernel outlive the daemon, and nothing can lift them once it is gone. Real nft, in a network
# namespace of its own. The namespace makes a table of the host firewall too, which has to stay.
if unshare -rn nft list tables >/dev/null 2>&1; then
    cat > "${TMP_ROOT}/uninstall-nft.sh" <<EOS
. "${INSTALL_LIB}"; ${NFT_VARS}
nft 'table inet haldir { set blocked_v4 { type ipv4_addr; flags timeout; elements = { 192.0.2.7 timeout 1h }; }; }
table inet filter { }'
id() { echo 0; }; systemctl() { :; }
DO_SYSTEMD=1; TARGET_BIN="${NFT_DIR}/haldir"; PREV_BIN="${NFT_DIR}/haldir.prev"
do_uninstall >&2
nft list tables
EOS
    tables="$(unshare -rn sh -eu "${TMP_ROOT}/uninstall-nft.sh" 2>"${TMP_ROOT}/uninstall-nft.err")" || fail "uninstall with nft: $(cat "${TMP_ROOT}/uninstall-nft.err")"
    [[ "${tables}" == "table inet filter" ]] || fail "tables after --uninstall --systemd: ${tables}"
    pass "--uninstall --systemd takes the bans out of the kernel"
else
    echo "SKIP: no nft in a network namespace of its own: bans in the kernel after --uninstall not tested"
fi

printf 'ExecStart=%s run --config x\n' "${NFT_DIR}/haldir" > "${NFT_DIR}/haldir.service"
left="$(nft_run "SYSTEMD_UNIT=\"${NFT_DIR}/haldir.service\"; DO_SYSTEMD=0; TARGET_BIN=\"${NFT_DIR}/haldir\"; PREV_BIN=\"${NFT_DIR}/haldir.prev\"; do_uninstall" 2>&1)"
grep -q 'cannot start without' <<<"${left}" || fail "--uninstall without --systemd says nothing about the service it leaves behind: ${left}"
pass "CAP_NET_ADMIN only from a drop-in for the nftables backend"

# 14i. AUDIT-05 (macOS fail-fast without HALDIR_DOWNLOAD_BASE) & AUDIT-12 (BusyBox wget detection).
STUB_DARWIN="${TMP_ROOT}/stub-darwin"
mkdir -p "${STUB_DARWIN}"
cat > "${STUB_DARWIN}/uname" <<'EOF'
#!/bin/sh
case "${1:-}" in
    -s) echo Darwin ;;
    -m) echo arm64 ;;
    *) /usr/bin/uname "$@" ;;
esac
EOF
chmod 0755 "${STUB_DARWIN}/uname"
if env -u HALDIR_DOWNLOAD_BASE PATH="${STUB_DARWIN}:${PATH}" \
    "${INSTALL_SH}" --no-modify-path --bin-dir "${TMP_ROOT}/darwin-fail-bin" >/dev/null 2>"${TMP_ROOT}/darwin-fail.err"; then
    fail "expected Darwin release download without HALDIR_DOWNLOAD_BASE to fail fast"
fi
grep -qF -- "--from-source" "${TMP_ROOT}/darwin-fail.err" || fail "Darwin fail-fast error did not suggest --from-source: $(cat "${TMP_ROOT}/darwin-fail.err")"
darwin_json_rc=0
darwin_json="$(env -u HALDIR_DOWNLOAD_BASE PATH="${STUB_DARWIN}:${PATH}" \
    "${INSTALL_SH}" --no-modify-path --bin-dir "${TMP_ROOT}/darwin-fail-bin" --json 2>/dev/null)" || darwin_json_rc=$?
[[ "${darwin_json_rc}" -ne 0 ]] || fail "expected Darwin --json fail-fast to exit non-zero"
assert_json_payload "darwin fail-fast --json" "${darwin_json}" "status=error" "prefix:error:prebuilt GitHub Releases target Linux only"

STUB_BB="${TMP_ROOT}/stub-busybox-wget"
mkdir -p "${STUB_BB}"
for tool in grep awk tr tail; do
    ln -s "$(command -v "${tool}")" "${STUB_BB}/${tool}"
done
cat > "${STUB_BB}/wget" <<'EOF'
#!/bin/sh
echo "BusyBox v1.36.1 multi-call binary." >&2
exit 1
EOF
chmod 0755 "${STUB_BB}/wget"
if sh -eu -c ". \"${INSTALL_LIB}\"; PATH=\"${STUB_BB}\"; ALLOW_HTTP=0; fetch_file https://example.invalid/a \"${TMP_ROOT}/bb.out\"" >/dev/null 2>"${TMP_ROOT}/bb-fetch.err"; then
    fail "expected BusyBox wget fetch_file to fail cleanly"
fi
grep -qF "curl or GNU wget is required for HTTPS-only release downloads" "${TMP_ROOT}/bb-fetch.err" \
    || fail "unexpected BusyBox wget fetch_file error: $(cat "${TMP_ROOT}/bb-fetch.err")"
if sh -eu -c ". \"${INSTALL_LIB}\"; PATH=\"${STUB_BB}\"; ALLOW_HTTP=0; resolve_tag latest" >/dev/null 2>"${TMP_ROOT}/bb-tag.err"; then
    fail "expected BusyBox wget resolve_tag to fail cleanly"
fi
grep -qF "curl or GNU wget is required for HTTPS-only release downloads" "${TMP_ROOT}/bb-tag.err" \
    || fail "unexpected BusyBox wget resolve_tag error: $(cat "${TMP_ROOT}/bb-tag.err")"
pass "Darwin fail-fast on default GitHub Releases and BusyBox wget rejection verified"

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
