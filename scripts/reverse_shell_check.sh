#!/bin/bash
#
# Test driver for the reverse_shell detector (TRC-1032).
#
#   unit  - runs the Go unit tests of the detectors module
#   live  - starts Tracee, fires real reverse shells at a local listener and
#           checks which detection methods were reported
#
# Usage: scripts/reverse_shell_check.sh [--unit|--live|--all] [options]

set -u -o pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=$(cd "${SCRIPT_DIR}/.." && pwd)

MODE=""
PORT=4444
TRACEE_BIN="${REPO_DIR}/dist/tracee"
WORKDIR="/tmp/tracee-revshell"
HEALTHZ_PORT=3399
START_TIMEOUT=60
KEEP=0
FLUSH_WAIT=3

#
# Output helpers
#

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
    C_GREEN=$'\033[32m'; C_RED=$'\033[31m'; C_YELLOW=$'\033[33m'; C_BLUE=$'\033[34m'
else
    C_RESET=""; C_BOLD=""; C_DIM=""; C_GREEN=""; C_RED=""; C_YELLOW=""; C_BLUE=""
fi

MARK_PASS="${C_GREEN}✔${C_RESET}"
MARK_FAIL="${C_RED}✘${C_RESET}"
MARK_SKIP="${C_YELLOW}⊘${C_RESET}"

header() {
    printf '\n%s%s%s\n' "${C_BOLD}${C_BLUE}" "$1" "${C_RESET}"
    printf '%s%s%s\n' "${C_DIM}" "$(printf '─%.0s' $(seq 1 72))" "${C_RESET}"
}

note() { printf '%s  %s%s\n' "${C_DIM}" "$1" "${C_RESET}"; }
fail() { printf '%s%s%s\n' "${C_RED}" "$1" "${C_RESET}" >&2; }

usage() {
    cat << EOF
Usage: $0 [MODE] [OPTIONS]

Modes:
  --unit              Run the detector unit tests (default, no root needed)
  --live              Fire real reverse shells at a listener and check the events
  --all               Both

Options:
  --port N            Listener port for the live checks (default: ${PORT})
  --tracee PATH       Tracee binary (default: ${TRACEE_BIN})
  --workdir PATH      Tracee working directory (default: ${WORKDIR})
  --healthz-port N    Healthz port used while waiting for Tracee (default: ${HEALTHZ_PORT})
  --start-timeout N   Seconds to wait for Tracee to become ready (default: ${START_TIMEOUT})
  --flush-wait N      Seconds to wait for events after each payload (default: ${FLUSH_WAIT})
  --keep              Keep the Tracee output and payload files
  -h, --help          Show this help

The live checks need root (Tracee attaches eBPF programs) and a built binary:
  make tracee && sudo $0 --live
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --unit) MODE="unit"; shift ;;
        --live) MODE="live"; shift ;;
        --all) MODE="all"; shift ;;
        --port) PORT="$2"; shift 2 ;;
        --tracee) TRACEE_BIN="$2"; shift 2 ;;
        --workdir) WORKDIR="$2"; shift 2 ;;
        --healthz-port) HEALTHZ_PORT="$2"; shift 2 ;;
        --start-timeout) START_TIMEOUT="$2"; shift 2 ;;
        --flush-wait) FLUSH_WAIT="$2"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) fail "unknown option: $1"; usage >&2; exit 2 ;;
    esac
done
MODE="${MODE:-unit}"

#
# Unit tests
#

run_unit_tests() {
    header "unit tests - detectors module"

    local log="${TMPDIR:-/tmp}/revshell-unit.$$.log"
    (cd "${REPO_DIR}/detectors" && go test -count=1 -v -run ReverseShell ./...) > "${log}" 2>&1
    local status=$?

    # Pretty print the "--- PASS/FAIL/SKIP: name (duration)" lines, keeping the
    # indentation go test uses for subtests.
    awk -v pass="${MARK_PASS}" -v failed="${MARK_FAIL}" -v skip="${MARK_SKIP}" \
        -v dim="${C_DIM}" -v reset="${C_RESET}" '
        /^[[:space:]]*--- (PASS|FAIL|SKIP):/ {
            indent = ""
            line = $0
            while (substr(line, 1, 4) == "    ") { indent = indent "  "; line = substr(line, 5) }
            status = $0; sub(/^[[:space:]]*--- /, "", status); sub(/:.*/, "", status)
            name = $0; sub(/^[[:space:]]*--- (PASS|FAIL|SKIP): /, "", name); sub(/ \(.*/, "", name)
            duration = $0; sub(/^.*\(/, "(", duration)
            mark = (status == "PASS") ? pass : (status == "FAIL") ? failed : skip
            printf "  %s%s %s %s%s%s\n", indent, mark, name, dim, duration, reset
            next
        }
        /^(ok|FAIL|---)[[:space:]]/ { next }
    ' "${log}"

    local passed failed skipped
    passed=$(grep -c -- "--- PASS:" "${log}")
    failed=$(grep -c -- "--- FAIL:" "${log}")
    skipped=$(grep -c -- "--- SKIP:" "${log}")

    if [ "${passed}" -eq 0 ] && [ "${status}" -ne 0 ]; then
        fail "go test failed before running any test:"
        sed 's/^/    /' "${log}" >&2
    fi

    printf '\n  %s%d passed%s, %s%d failed%s, %d skipped\n' \
        "${C_GREEN}" "${passed}" "${C_RESET}" \
        "$([ "${failed}" -gt 0 ] && printf '%s' "${C_RED}")" "${failed}" "${C_RESET}" \
        "${skipped}"

    [ "${KEEP}" -eq 1 ] && note "log: ${log}" || rm -f "${log}"
    return "${status}"
}

#
# Live checks
#

# Payloads are written to files so that the quoting stays readable.
write_payloads() {
    local dir="$1"
    mkdir -p "${dir}"

    cat > "${dir}/listener.py" << 'EOF'
# Accepts connections on 127.0.0.1 for a few seconds and drains them, so that a
# reverse shell has something to attach to.
import socket, sys, time

port, seconds = int(sys.argv[1]), float(sys.argv[2])
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port))
server.listen(8)

deadline = time.time() + seconds
while time.time() < deadline:
    server.settimeout(max(0.2, deadline - time.time()))
    try:
        conn, _ = server.accept()
    except OSError:
        continue
    conn.settimeout(0.5)
    try:
        conn.recv(4096)
    except OSError:
        pass
EOF

    cat > "${dir}/bash_dev_tcp.sh" << EOF
bash -i >& /dev/tcp/127.0.0.1/${PORT} 0>&1
EOF

    cat > "${dir}/bash_exec_fd.sh" << EOF
exec 3<>/dev/tcp/127.0.0.1/${PORT}
sh <&3 >&3 2>&3
EOF

    cat > "${dir}/python_dup2_exec.sh" << EOF
python3 -c 'import socket,os
s=socket.create_connection(("127.0.0.1",${PORT}))
[os.dup2(s.fileno(),fd) for fd in (0,1,2)]
os.execv("/bin/sh",["sh","-i"])'
EOF

    cat > "${dir}/python_pty_spawn.sh" << EOF
python3 -c 'import socket,os,pty
s=socket.create_connection(("127.0.0.1",${PORT}))
[os.dup2(s.fileno(),fd) for fd in (0,1,2)]
pty.spawn("/bin/bash")'
EOF

    cat > "${dir}/socat_pty.sh" << EOF
socat TCP:127.0.0.1:${PORT} EXEC:/bin/bash,pty,stderr
EOF

    cat > "${dir}/mkfifo_relay.sh" << EOF
fifo=\$(mktemp -u)
mkfifo "\${fifo}"
cat "\${fifo}" | /bin/sh -i 2>&1 | nc 127.0.0.1 ${PORT} > "\${fifo}"
rm -f "\${fifo}"
EOF

    cat > "${dir}/plain_connect.sh" << EOF
python3 -c 'import socket
s=socket.create_connection(("127.0.0.1",${PORT}))
s.sendall(b"hello")
s.close()'
EOF

    cat > "${dir}/health_check.sh" << EOF
bash -c 'echo > /dev/tcp/127.0.0.1/${PORT}'
EOF
}

# methods_since prints the detection methods reported after a byte offset.
methods_since() {
    local file="$1" offset="$2"
    [ -f "${file}" ] || return 0

    tail -c "+$((offset + 1))" "${file}" | python3 -c '
import json, sys

# Walk the event generically: the JSON shape of data fields differs between
# Tracee versions, but a field always carries its name next to its value.
SKIP_KEYS = ("detectedFrom", "detected_from", "threat")


def walk(node, found):
    if isinstance(node, dict):
        if node.get("name") == "detection_method":
            # Tracee writes {"name": ..., "str": ...}; older shapes nest the
            # value under "value", so both are accepted here.
            value = node.get("value")
            if isinstance(value, dict):
                value = next((v for v in value.values() if isinstance(v, str)), None)
            if not isinstance(value, str):
                value = next((v for k, v in node.items()
                              if k != "name" and isinstance(v, str)), None)
            if isinstance(value, str):
                found.add(value)
        for key, child in node.items():
            if key not in SKIP_KEYS:
                walk(child, found)
    elif isinstance(node, list):
        for child in node:
            walk(child, found)

methods = set()
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        event = json.loads(line)
    except ValueError:
        continue
    if event.get("name") == "reverse_shell" or event.get("eventName") == "reverse_shell":
        walk(event, methods)

print(",".join(sorted(methods)))
'
}

# events_since counts events of a given name reported after a byte offset.
events_since() {
    local file="$1" offset="$2" name="$3"
    [ -f "${file}" ] || { echo 0; return; }

    tail -c "+$((offset + 1))" "${file}" | grep -c "\"${name}\"" || true
}

file_size() {
    [ -f "$1" ] && stat -c %s "$1" || echo 0
}

LIVE_PASSED=0
LIVE_FAILED=0
LIVE_SKIPPED=0

# run_live_case <payload> <description> <required command> <expectation> [accepted methods...]
#   expectation "detect" - at least one of the accepted methods must be reported
#   expectation "none"   - no detection at all is expected
run_live_case() {
    local payload="$1" description="$2" requirement="$3" expectation="$4"; shift 4
    local accepted=("$@")

    local script="${PAYLOAD_DIR}/${payload}.sh"
    if ! command -v "${requirement}" > /dev/null 2>&1; then
        printf '  %s  %-42s %s%s not installed%s\n' \
            "${MARK_SKIP}" "${description}" "${C_DIM}" "${requirement}" "${C_RESET}"
        LIVE_SKIPPED=$((LIVE_SKIPPED + 1))
        return 0
    fi

    local offset
    offset=$(file_size "${EVENTS_FILE}")

    python3 "${PAYLOAD_DIR}/listener.py" "${PORT}" 8 > /dev/null 2>&1 &
    local listener=$!
    sleep 0.3

    timeout 4 bash "${script}" > /dev/null 2>&1
    sleep "${FLUSH_WAIT}"
    kill "${listener}" 2> /dev/null
    wait "${listener}" 2> /dev/null

    local methods old_signature
    methods=$(methods_since "${EVENTS_FILE}" "${offset}")
    old_signature=$(events_since "${EVENTS_FILE}" "${offset}" "stdio_over_socket")

    local ok=0
    if [ "${expectation}" = "none" ]; then
        [ -z "${methods}" ] && ok=1
    else
        local method
        for method in "${accepted[@]}"; do
            case ",${methods}," in
                *",${method},"*) ok=1 ;;
            esac
        done
    fi

    local detail
    if [ -n "${methods}" ]; then
        detail="${methods//,/, }"
    else
        detail="no detection"
    fi

    local trc101="no"
    [ "${old_signature}" -gt 0 ] && trc101="yes"

    if [ "${ok}" -eq 1 ]; then
        printf '  %s  %-42s %s %sTRC-101: %s%s\n' \
            "${MARK_PASS}" "${description}" "${detail}" "${C_DIM}" "${trc101}" "${C_RESET}"
        LIVE_PASSED=$((LIVE_PASSED + 1))
    else
        printf '  %s  %-42s %s %s(expected %s)%s\n' \
            "${MARK_FAIL}" "${description}" "${detail}" "${C_DIM}" "${accepted[*]:-none}" "${C_RESET}"
        LIVE_FAILED=$((LIVE_FAILED + 1))
    fi
}

live_cleanup() {
    "${SCRIPT_DIR}/tracee_stop.sh" --workdir "${WORKDIR}" > /dev/null 2>&1
    if [ "${KEEP}" -eq 0 ]; then
        rm -rf "${PAYLOAD_DIR}"
    fi
}

run_live_checks() {
    header "live checks - real reverse shells on port ${PORT}"

    if [ "$(id -u)" -ne 0 ]; then
        fail "the live checks need root: sudo $0 --live"
        return 2
    fi
    if [ ! -x "${TRACEE_BIN}" ]; then
        fail "tracee binary not found at ${TRACEE_BIN} - build it with: make tracee"
        return 2
    fi

    PAYLOAD_DIR="${WORKDIR}/payloads"
    EVENTS_FILE="${WORKDIR}/events.json"

    # tracee_start.sh daemonizes tracee with setsid, so an instance left behind by
    # an interrupted run keeps running and blocks the next start.
    local running
    running=$(pgrep -x -d' ' tracee 2> /dev/null)
    if [ -n "${running}" ]; then
        fail "tracee is already running (PID: ${running% })"
        fail "stop it first: ${SCRIPT_DIR}/tracee_stop.sh --workdir ${WORKDIR}"
        return 2
    fi

    # Arm the trap before starting, so an interrupt during startup still stops
    # the daemonized tracee instead of orphaning it.
    trap live_cleanup EXIT INT TERM

    note "starting tracee, up to ${START_TIMEOUT}s (events: ${EVENTS_FILE})"
    if ! "${SCRIPT_DIR}/tracee_start.sh" \
        --bin "${TRACEE_BIN}" \
        --workdir "${WORKDIR}" \
        --healthz-port "${HEALTHZ_PORT}" \
        --timeout "${START_TIMEOUT}" \
        -- -e reverse_shell,stdio_over_socket 2>&1 | sed "s/^/    ${C_DIM}/;s/$/${C_RESET}/"; then
        fail "tracee failed to start - see ${WORKDIR}/log.json"
        return 2
    fi

    write_payloads "${PAYLOAD_DIR}"
    printf '\n'

    run_live_case bash_dev_tcp "bash /dev/tcp one-liner" bash detect \
        shell_socket_connect socket_on_stdio_fd
    run_live_case bash_exec_fd "bash exec fd, sh on the socket" bash detect \
        exec_with_socket_stdio socket_on_stdio_fd shell_socket_connect
    run_live_case python_dup2_exec "python dup2 + exec /bin/sh" python3 detect \
        socket_on_stdio_fd exec_with_socket_stdio
    run_live_case python_pty_spawn "python pty.spawn relay" python3 detect \
        relay_tool_spawned_shell socket_on_stdio_fd
    run_live_case socat_pty "socat EXEC:/bin/bash,pty" socat detect \
        relay_tool_spawned_shell exec_with_socket_stdio
    run_live_case health_check "bash /dev/tcp health check (known FP)" bash detect \
        shell_socket_connect
    run_live_case plain_connect "plain outbound connection (control)" python3 none
    run_live_case mkfifo_relay "mkfifo + nc relay (known gap)" nc none

    printf '\n  %s%d detected as expected%s, %s%d unexpected%s, %d skipped\n' \
        "${C_GREEN}" "${LIVE_PASSED}" "${C_RESET}" \
        "$([ "${LIVE_FAILED}" -gt 0 ] && printf '%s' "${C_RED}")" "${LIVE_FAILED}" "${C_RESET}" \
        "${LIVE_SKIPPED}"
    note "known gap and known FP rows are expectations, not detector bugs"

    [ "${LIVE_FAILED}" -eq 0 ]
}

#
# Main
#

STATUS=0

# run_mode keeps the worst outcome: 0 = as expected, 1 = unexpected result,
# 2 = could not run at all (no root, no binary).
run_mode() {
    "$1" && return 0
    local result=$?
    [ "${result}" -gt "${STATUS}" ] && STATUS="${result}"
    return 0
}

case "${MODE}" in
    unit) run_mode run_unit_tests ;;
    live) run_mode run_live_checks ;;
    all)
        run_mode run_unit_tests
        run_mode run_live_checks
        ;;
esac

header "result"
case "${STATUS}" in
    0) printf '  %s everything behaved as expected\n\n' "${MARK_PASS}" ;;
    2) printf '  %s could not run - see the message above\n\n' "${MARK_SKIP}" ;;
    *) printf '  %s something did not behave as expected\n\n' "${MARK_FAIL}" ;;
esac

exit "${STATUS}"
