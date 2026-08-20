package detectors

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aquasecurity/tracee/api/v1beta1"
	"github.com/aquasecurity/tracee/api/v1beta1/datastores"
	"github.com/aquasecurity/tracee/api/v1beta1/detection"
)

func init() {
	register(&ReverseShell{})
}

// Inode mode bits used to classify the stdin file of an exec'ing process.
const (
	sIFMT   uint32 = 0o170000 // file type mask
	sIFSOCK uint32 = 0o140000 // socket
)

// reverseShellRule identifies which detection rule fired. Values are a bitmask
// so that a single process instance is reported at most once per rule.
type reverseShellRule uint8

const (
	ruleExecSocketStdio reverseShellRule = 1 << iota
	ruleSocketOnStdio
	ruleShellConnect
	ruleRelaySpawnedShell
)

func (r reverseShellRule) String() string {
	switch r {
	case ruleExecSocketStdio:
		return "exec_with_socket_stdio"
	case ruleSocketOnStdio:
		return "socket_on_stdio_fd"
	case ruleShellConnect:
		return "shell_socket_connect"
	case ruleRelaySpawnedShell:
		return "relay_tool_spawned_shell"
	}
	return "unknown"
}

// reverseShellConn is the last outbound internet connection seen for a process.
type reverseShellConn struct {
	ip   string
	port uint32
	seen time.Time
}

// reverseShellProc holds the per-process state needed to correlate a network
// connection with a later I/O redirection or shell execution.
type reverseShellProc struct {
	conn     *reverseShellConn
	reported reverseShellRule
	lastSeen time.Time
}

// reverseShellKey identifies a process instance. The process tree entity ID is
// preferred; the host PID is only used when the entity ID is unavailable.
type reverseShellKey struct {
	entity  uint32
	hostPid uint32
}

// ReverseShell detects reverse (and bind) shells from four independent angles:
//
//  1. exec_with_socket_stdio: a shell/interpreter is executed while its stdin
//     is a socket - the shape left behind by `nc -e`, `socat ... EXEC:`, and by
//     any payload that redirects stdio before exec'ing a shell (bind shells
//     included, since an accepted socket looks the same).
//  2. socket_on_stdio_fd: an internet socket ends up on fd 0, 1 or 2.
//  3. shell_socket_connect: a shell process opens an outbound connection itself,
//     which is what `bash -i >& /dev/tcp/host/port 0>&1` looks like in the kernel.
//  4. relay_tool_spawned_shell: a relay tool (socat, nc, python, ...) connects
//     out and then spawns a shell, which covers pty-relayed shells where the
//     shell's stdio is a terminal instead of the socket.
//
// Rules 3 and 4 need cross-event correlation, so the detector keeps a small,
// TTL-bounded map of recent outbound connections per process.
type ReverseShell struct {
	logger    detection.Logger
	processes datastores.ProcessStore
	threat    *v1beta1.Threat

	mu        sync.Mutex
	tracked   map[reverseShellKey]*reverseShellProc
	lastPrune time.Time

	shells             map[string]bool
	relayTools         map[string]bool
	ignoredExecParents map[string]bool

	connectWindow      time.Duration
	maxTracked         int
	detectShellConnect bool
	detectRelayShell   bool
}

func (d *ReverseShell) GetDefinition() detection.DetectorDefinition {
	return detection.DetectorDefinition{
		ID: "TRC-1032",
		Requirements: detection.DetectorRequirements{
			Events: []detection.EventRequirement{
				{
					Name:       "sched_process_exec",
					Dependency: detection.DependencyRequired,
				},
				{
					Name:       "security_socket_connect",
					Dependency: detection.DependencyRequired,
				},
				{
					Name:       "socket_dup",
					Dependency: detection.DependencyRequired,
				},
			},
			DataStores: []detection.DataStoreRequirement{
				{
					// Only needed to resolve the parent of an exec'ing process
					// (relay_tool_spawned_shell). The other rules work without it.
					Name:       detection.DataStoreProcess,
					Dependency: detection.DependencyOptional,
				},
			},
		},
		ProducedEvent: v1beta1.EventDefinition{
			Name:        "reverse_shell",
			Description: "Reverse shell activity detected",
			Version:     &v1beta1.Version{Major: 1, Minor: 0, Patch: 0},
			Fields: []*v1beta1.EventField{
				{Name: "detection_method", Type: "string"},
				{Name: "remote_ip", Type: "string"},
				{Name: "remote_port", Type: "u32"},
				{Name: "file_descriptor", Type: "s32"},
				{Name: "binary_path", Type: "string"},
				{Name: "parent_comm", Type: "string"},
				{Name: "stdin_path", Type: "string"},
			},
		},
		ThreatMetadata: &v1beta1.Threat{
			Name:        "Reverse shell detected",
			Description: "A process is running an interactive shell over a network socket. Adversaries use reverse shells to obtain interactive control of a compromised host from the outside, since an outbound connection usually passes firewalls that would block an inbound one.",
			Severity:    v1beta1.Severity_HIGH,
			Mitre: &v1beta1.Mitre{
				Tactic:    &v1beta1.MitreTactic{Name: "Execution"},
				Technique: &v1beta1.MitreTechnique{Id: "T1059.004", Name: "Unix Shell"},
			},
			Properties: map[string]string{"Category": "execution"},
		},
		AutoPopulate: detection.AutoPopulateFields{
			Threat:          true,
			DetectedFrom:    true,
			ProcessAncestry: true,
		},
	}
}

func (d *ReverseShell) Init(params detection.DetectorParams) error {
	d.logger = params.Logger
	if params.DataStores != nil {
		d.processes = params.DataStores.Processes()
	}
	if params.Config == nil {
		params.Config = detection.NewEmptyDetectorConfig()
	}

	d.threat = d.GetDefinition().ThreatMetadata
	d.tracked = make(map[reverseShellKey]*reverseShellProc)

	d.shells = d.stringSet(
		"ash", "bash", "busybox", "csh", "dash", "fish", "ksh", "sh", "tcsh", "zsh",
	)
	// Programs an attacker uses to bridge a socket and a shell. They are treated
	// both as suspicious exec targets and as suspicious shell parents.
	d.relayTools = d.stringSet(
		"awk", "lua", "nc", "nc.openbsd", "nc.traditional", "ncat", "netcat", "node",
		"perl", "php", "python", "python2", "python3", "ruby", "script", "socat",
		"socat1", "telnet",
	)
	// Socket-activated services legitimately exec with a socket on stdin.
	d.ignoredExecParents = d.stringSet("inetd", "systemd", "xinetd")

	for _, name := range d.csvConfig(params.Config, "extra_shells") {
		d.shells[name] = true
	}
	for _, name := range d.csvConfig(params.Config, "extra_relay_tools") {
		d.relayTools[name] = true
	}
	if parents := d.csvConfig(params.Config, "ignore_exec_parents"); len(parents) > 0 {
		d.ignoredExecParents = d.stringSet(parents...)
	}

	d.connectWindow = time.Duration(params.Config.GetInt("connect_window_seconds", 60)) * time.Second
	d.maxTracked = params.Config.GetInt("max_tracked_processes", 8192)
	d.detectShellConnect = params.Config.GetBool("detect_shell_connect", true)
	d.detectRelayShell = params.Config.GetBool("detect_relay_shell", true)

	d.logger.Debugw("ReverseShell detector initialized",
		"connect_window", d.connectWindow,
		"max_tracked", d.maxTracked,
		"detect_shell_connect", d.detectShellConnect,
		"detect_relay_shell", d.detectRelayShell,
		"process_store", d.processes != nil)

	return nil
}

func (d *ReverseShell) OnEvent(ctx context.Context, event *v1beta1.Event) ([]detection.DetectorOutput, error) {
	switch event.Name {
	case "security_socket_connect":
		return d.onSocketConnect(event), nil
	case "socket_dup":
		return d.onSocketDup(event), nil
	case "sched_process_exec":
		return d.onProcessExec(event), nil
	}
	return nil, nil
}

func (d *ReverseShell) Close() error {
	d.mu.Lock()
	d.tracked = make(map[reverseShellKey]*reverseShellProc)
	d.mu.Unlock()

	d.logger.Debugw("ReverseShell detector closed")
	return nil
}

// onSocketConnect records the outbound connection for later correlation and
// reports shells that open network connections on their own.
func (d *ReverseShell) onSocketConnect(event *v1beta1.Event) []detection.DetectorOutput {
	ip, port, ok := d.remoteEndpoint(event)
	if !ok {
		return nil
	}
	now := d.eventTime(event)

	d.mu.Lock()
	defer d.mu.Unlock()

	state := d.stateLocked(d.processKey(event), now)
	state.conn = &reverseShellConn{ip: ip, port: port, seen: now}

	// A socket connected directly onto stdin/stdout/stderr is already a
	// redirected shell, regardless of which program did it.
	sockfd, _ := v1beta1.GetData[int32](event, "sockfd")
	if d.isStdioFd(sockfd) {
		if !d.markLocked(state, ruleSocketOnStdio) {
			return nil
		}
		return d.detect(ruleSocketOnStdio, v1beta1.Severity_HIGH,
			v1beta1.NewStringValue("remote_ip", ip),
			v1beta1.NewUInt32Value("remote_port", port),
			v1beta1.NewInt32Value("file_descriptor", sockfd),
		)
	}

	if !d.detectShellConnect {
		return nil
	}
	comm := v1beta1.GetProcessThreadName(event)
	if !d.shells[comm] {
		return nil
	}
	if !d.markLocked(state, ruleShellConnect) {
		return nil
	}

	// Shells have no reason to speak TCP/UDP themselves - this is bash's
	// /dev/tcp (or /dev/udp) redirection, the most common reverse shell one-liner.
	return d.detect(ruleShellConnect, v1beta1.Severity_MEDIUM,
		v1beta1.NewStringValue("remote_ip", ip),
		v1beta1.NewUInt32Value("remote_port", port),
		v1beta1.NewStringValue("binary_path", v1beta1.GetProcessExecutablePath(event)),
	)
}

// onSocketDup reports duplication of an internet socket onto stdin/stdout/stderr.
func (d *ReverseShell) onSocketDup(event *v1beta1.Event) []detection.DetectorOutput {
	newfd, err := v1beta1.GetDataSafe[int32](event, "newfd")
	if err != nil || !d.isStdioFd(newfd) {
		return nil
	}

	now := d.eventTime(event)

	d.mu.Lock()
	defer d.mu.Unlock()

	state := d.stateLocked(d.processKey(event), now)

	ip, port, ok := d.remoteEndpoint(event)
	if !ok {
		switch d.remoteFamily(event) {
		case v1beta1.SaFamilyT_AF_INET, v1beta1.SaFamilyT_AF_INET6, v1beta1.SaFamilyT_SA_FAMILY_T_UNSPEC:
			// Internet socket with an unreadable peer, or no peer in the event at
			// all: fall back to a recent outbound connection of this process.
			conn := d.freshConnLocked(state, now)
			if conn == nil {
				return nil
			}
			ip, port = conn.ip, conn.port
		default:
			// Unix sockets on stdio are normal (systemd wires service output to
			// journald that way), so they are never reported.
			return nil
		}
	}

	if !d.markLocked(state, ruleSocketOnStdio) {
		return nil
	}

	oldfd, _ := v1beta1.GetData[int32](event, "oldfd")
	d.logger.Debugw("Socket duplicated onto stdio",
		"ip", ip, "port", port, "oldfd", oldfd, "newfd", newfd)

	return d.detect(ruleSocketOnStdio, v1beta1.Severity_HIGH,
		v1beta1.NewStringValue("remote_ip", ip),
		v1beta1.NewUInt32Value("remote_port", port),
		v1beta1.NewInt32Value("file_descriptor", newfd),
		v1beta1.NewStringValue("binary_path", v1beta1.GetProcessExecutablePath(event)),
	)
}

// onProcessExec reports shells executed with a socket on stdin, and shells
// spawned by a relay tool that just connected out.
func (d *ReverseShell) onProcessExec(event *v1beta1.Event) []detection.DetectorOutput {
	binaryPath, _ := v1beta1.GetData[string](event, "pathname")
	if binaryPath == "" {
		binaryPath = v1beta1.GetProcessExecutablePath(event)
	}
	name := filepath.Base(binaryPath)
	if name == "." || name == "/" {
		name = v1beta1.GetProcessThreadName(event)
	}
	prevComm, _ := v1beta1.GetData[string](event, "prev_comm")
	stdinPath, _ := v1beta1.GetData[string](event, "stdin_path")
	now := d.eventTime(event)

	isShell := d.shells[name]
	isRelayTool := d.relayTools[name]

	d.mu.Lock()
	defer d.mu.Unlock()

	state := d.stateLocked(d.processKey(event), now)

	if (isShell || isRelayTool) && d.stdinIsSocket(event) && !d.ignoredExecParents[prevComm] {
		if !d.markLocked(state, ruleExecSocketStdio) {
			return nil
		}

		data := []*v1beta1.EventValue{
			v1beta1.NewStringValue("binary_path", binaryPath),
			v1beta1.NewStringValue("parent_comm", prevComm),
			v1beta1.NewStringValue("stdin_path", stdinPath),
		}
		// The connection is usually made by the very process that execs the
		// shell (`nc -e`), so its peer is often already known.
		if conn := d.freshConnLocked(state, now); conn != nil {
			data = append(data,
				v1beta1.NewStringValue("remote_ip", conn.ip),
				v1beta1.NewUInt32Value("remote_port", conn.port))
		}

		d.logger.Debugw("Shell executed with a socket as stdin",
			"binary", binaryPath, "parent", prevComm)

		return d.detect(ruleExecSocketStdio, v1beta1.Severity_HIGH, data...)
	}

	if !d.detectRelayShell || !isShell || !d.relayTools[prevComm] {
		return nil
	}

	// A pty-relayed shell (`socat TCP:host:port EXEC:bash,pty`) has a terminal
	// on its stdio, not the socket. What gives it away is the parent: it
	// connected out moments ago and is now running a shell.
	conn := d.freshConnLocked(d.parentStateLocked(event), now)
	if conn == nil {
		return nil
	}
	if !d.markLocked(state, ruleRelaySpawnedShell) {
		return nil
	}

	d.logger.Debugw("Shell spawned by a process holding a network connection",
		"binary", binaryPath, "parent", prevComm, "ip", conn.ip, "port", conn.port)

	return d.detect(ruleRelaySpawnedShell, v1beta1.Severity_MEDIUM,
		v1beta1.NewStringValue("binary_path", binaryPath),
		v1beta1.NewStringValue("parent_comm", prevComm),
		v1beta1.NewStringValue("stdin_path", stdinPath),
		v1beta1.NewStringValue("remote_ip", conn.ip),
		v1beta1.NewUInt32Value("remote_port", conn.port),
	)
}

// detect builds a single output, overriding the threat severity per rule.
func (d *ReverseShell) detect(rule reverseShellRule, severity v1beta1.Severity, data ...*v1beta1.EventValue) []detection.DetectorOutput {
	properties := make(map[string]string, len(d.threat.Properties)+1)
	for key, value := range d.threat.Properties {
		properties[key] = value
	}
	properties["detection_method"] = rule.String()

	threat := &v1beta1.Threat{
		Name:        d.threat.Name,
		Description: d.threat.Description,
		Severity:    severity,
		Mitre:       d.threat.Mitre,
		Properties:  properties,
	}

	return []detection.DetectorOutput{
		{
			Data:   append([]*v1beta1.EventValue{v1beta1.NewStringValue("detection_method", rule.String())}, data...),
			Threat: threat,
		},
	}
}

// stateLocked returns the tracked state of a process, creating it if needed.
func (d *ReverseShell) stateLocked(key reverseShellKey, now time.Time) *reverseShellProc {
	d.pruneLocked(now)

	state, found := d.tracked[key]
	if !found {
		state = &reverseShellProc{}
		d.tracked[key] = state
	}
	state.lastSeen = now
	return state
}

// parentStateLocked returns the tracked state of the parent of the event's
// process, or nil when the process tree is unavailable or the parent is unknown.
func (d *ReverseShell) parentStateLocked(event *v1beta1.Event) *reverseShellProc {
	if d.processes == nil {
		return nil
	}
	entity := v1beta1.GetProcessEntityId(event)
	if entity == 0 {
		return nil
	}
	info, err := d.processes.GetProcess(entity)
	if err != nil || info == nil {
		return nil
	}
	if info.ParentUniqueId != 0 {
		return d.tracked[reverseShellKey{entity: info.ParentUniqueId}]
	}
	return d.tracked[reverseShellKey{hostPid: info.HostPpid}]
}

// freshConnLocked returns the process' last outbound connection if it happened
// within the correlation window.
func (d *ReverseShell) freshConnLocked(state *reverseShellProc, now time.Time) *reverseShellConn {
	if state == nil || state.conn == nil {
		return nil
	}
	if now.Sub(state.conn.seen) > d.connectWindow {
		return nil
	}
	return state.conn
}

// markLocked records that a rule fired for a process, returning false when it
// was already reported (a shell redirects all three fds, one finding is enough).
func (d *ReverseShell) markLocked(state *reverseShellProc, rule reverseShellRule) bool {
	if state.reported&rule != 0 {
		return false
	}
	state.reported |= rule
	return true
}

// pruneLocked drops state of processes that went quiet, and enforces the cap.
func (d *ReverseShell) pruneLocked(now time.Time) {
	overCap := len(d.tracked) > d.maxTracked
	if !overCap && now.Sub(d.lastPrune) < d.connectWindow {
		return
	}
	d.lastPrune = now

	for key, state := range d.tracked {
		if now.Sub(state.lastSeen) > d.connectWindow {
			delete(d.tracked, key)
		}
	}
	// Still over the cap: shed arbitrary entries rather than grow without bound.
	for key := range d.tracked {
		if len(d.tracked) <= d.maxTracked {
			break
		}
		delete(d.tracked, key)
	}
}

// processKey identifies the process instance an event belongs to.
func (d *ReverseShell) processKey(event *v1beta1.Event) reverseShellKey {
	if entity := v1beta1.GetProcessEntityId(event); entity != 0 {
		return reverseShellKey{entity: entity}
	}
	return reverseShellKey{hostPid: v1beta1.GetProcessHostPid(event)}
}

// remoteEndpoint extracts an internet peer from the event's remote_addr field.
func (d *ReverseShell) remoteEndpoint(event *v1beta1.Event) (string, uint32, bool) {
	sockAddr := d.remoteSockAddr(event)
	if sockAddr == nil {
		return "", 0, false
	}

	var ip string
	var port uint32
	switch sockAddr.SaFamily {
	case v1beta1.SaFamilyT_AF_INET:
		ip, port = sockAddr.SinAddr, sockAddr.SinPort
	case v1beta1.SaFamilyT_AF_INET6:
		ip, port = sockAddr.Sin6Addr, sockAddr.Sin6Port
	default:
		return "", 0, false
	}

	// Port 0 or an unspecified address means the socket is not connected to a peer.
	if port == 0 {
		return "", 0, false
	}
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsUnspecified() {
		return "", 0, false
	}

	return ip, port, true
}

func (d *ReverseShell) remoteFamily(event *v1beta1.Event) v1beta1.SaFamilyT {
	if sockAddr := d.remoteSockAddr(event); sockAddr != nil {
		return sockAddr.SaFamily
	}
	return v1beta1.SaFamilyT_SA_FAMILY_T_UNSPEC
}

func (d *ReverseShell) remoteSockAddr(event *v1beta1.Event) *v1beta1.SockAddr {
	for _, field := range event.Data {
		if field.Name != "remote_addr" {
			continue
		}
		if value, ok := field.Value.(*v1beta1.EventValue_Sockaddr); ok {
			return value.Sockaddr
		}
		return nil
	}
	return nil
}

// stdinIsSocket reports whether fd 0 of the exec'ing process is a socket.
func (d *ReverseShell) stdinIsSocket(event *v1beta1.Event) bool {
	if mode, found := v1beta1.GetData[uint32](event, "stdin_type"); found {
		return mode&sIFMT == sIFSOCK
	}
	// Tracee may hand over an already decoded inode mode ("S_IFSOCK").
	if mode, found := v1beta1.GetData[string](event, "stdin_type"); found {
		return strings.Contains(mode, "S_IFSOCK")
	}
	return false
}

func (d *ReverseShell) isStdioFd(fd int32) bool {
	return fd >= 0 && fd <= 2
}

// eventTime returns the event timestamp, so that correlation windows also hold
// when events are replayed rather than streamed live.
func (d *ReverseShell) eventTime(event *v1beta1.Event) time.Time {
	if ts := event.GetTimestamp(); ts != nil {
		if t := ts.AsTime(); !t.IsZero() {
			return t
		}
	}
	return time.Now()
}

func (d *ReverseShell) stringSet(values ...string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}

// csvConfig reads a comma separated configuration value.
func (d *ReverseShell) csvConfig(config detection.DetectorConfig, key string) []string {
	if config == nil || !config.Has(key) {
		return nil
	}

	var values []string
	for _, value := range strings.Split(config.GetString(key, ""), ",") {
		if value = strings.TrimSpace(value); value != "" {
			values = append(values, value)
		}
	}
	return values
}
