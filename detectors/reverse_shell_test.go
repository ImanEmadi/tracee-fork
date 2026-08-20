package detectors

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/aquasecurity/tracee/api/v1beta1"
	"github.com/aquasecurity/tracee/api/v1beta1/datastores"
	"github.com/aquasecurity/tracee/api/v1beta1/detection"
	"github.com/aquasecurity/tracee/detectors/testutil"
)

const (
	testSocketMode  uint32 = 0o140000 // S_IFSOCK
	testCharDevMode uint32 = 0o020000 // S_IFCHR
)

// mockProcessStore resolves parents for the relay tool correlation rule.
type mockProcessStore struct {
	processes map[uint32]*datastores.ProcessInfo
}

func (m *mockProcessStore) Name() string                             { return "process" }
func (m *mockProcessStore) GetHealth() *datastores.HealthInfo        { return nil }
func (m *mockProcessStore) GetMetrics() *datastores.DataStoreMetrics { return nil }
func (m *mockProcessStore) GetProcess(entityId uint32) (*datastores.ProcessInfo, error) {
	if info, found := m.processes[entityId]; found {
		return info, nil
	}
	return nil, datastores.ErrNotFound
}

func (m *mockProcessStore) GetChildProcesses(entityId uint32) ([]*datastores.ProcessInfo, error) {
	return nil, nil
}

func (m *mockProcessStore) GetAncestry(entityId uint32, maxDepth int) ([]*datastores.ProcessInfo, error) {
	return nil, nil
}

// mockRegistryWithProcesses is a datastore registry exposing only a process store.
type mockRegistryWithProcesses struct {
	testutil.MockDataStoreRegistry
	processes datastores.ProcessStore
}

func (m *mockRegistryWithProcesses) Processes() datastores.ProcessStore { return m.processes }

func newReverseShellDetector(t *testing.T, processes datastores.ProcessStore) *ReverseShell {
	t.Helper()

	detector := &ReverseShell{}
	params := detection.DetectorParams{
		Logger: &testutil.MockLogger{},
		Config: detection.NewEmptyDetectorConfig(),
	}
	if processes != nil {
		params.DataStores = &mockRegistryWithProcesses{processes: processes}
	}
	require.NoError(t, detector.Init(params))
	return detector
}

func revShellSockAddr(family v1beta1.SaFamilyT, ip string, port uint32) *v1beta1.EventValue {
	addr := &v1beta1.SockAddr{SaFamily: family}
	switch family {
	case v1beta1.SaFamilyT_AF_INET6:
		addr.Sin6Addr, addr.Sin6Port = ip, port
	default:
		addr.SinAddr, addr.SinPort = ip, port
	}
	return &v1beta1.EventValue{
		Name:  "remote_addr",
		Value: &v1beta1.EventValue_Sockaddr{Sockaddr: addr},
	}
}

// event builds an event owned by the given process instance.
func revShellEvent(name, comm string, entity uint32, data ...*v1beta1.EventValue) *v1beta1.Event {
	return &v1beta1.Event{
		Name: name,
		Workload: &v1beta1.Workload{
			Process: &v1beta1.Process{
				UniqueId:   &wrapperspb.UInt32Value{Value: entity},
				HostPid:    &wrapperspb.UInt32Value{Value: entity},
				Executable: &v1beta1.Executable{Path: "/usr/bin/" + comm},
				Thread:     &v1beta1.Thread{Name: comm},
			},
		},
		Data: data,
	}
}

func revShellConnectEvent(comm string, entity uint32, sockfd int32, ip string, port uint32) *v1beta1.Event {
	return revShellEvent("security_socket_connect", comm, entity,
		v1beta1.NewInt32Value("sockfd", sockfd),
		revShellSockAddr(v1beta1.SaFamilyT_AF_INET, ip, port),
	)
}

func revShellExecEvent(comm string, entity uint32, pathname, prevComm string, stdinType uint32) *v1beta1.Event {
	return revShellEvent("sched_process_exec", comm, entity,
		v1beta1.NewStringValue("pathname", pathname),
		v1beta1.NewStringValue("prev_comm", prevComm),
		v1beta1.NewUInt32Value("stdin_type", stdinType),
		v1beta1.NewStringValue("stdin_path", "/dev/pts/1"),
	)
}

func revShellDupEvent(comm string, entity uint32, newfd int32, remoteAddr *v1beta1.EventValue) *v1beta1.Event {
	data := []*v1beta1.EventValue{
		v1beta1.NewInt32Value("oldfd", 3),
		v1beta1.NewInt32Value("newfd", newfd),
	}
	if remoteAddr != nil {
		data = append(data, remoteAddr)
	}
	return revShellEvent("socket_dup", comm, entity, data...)
}

// detectionMethod returns the method reported by a single detection output.
func revShellDetectionMethod(t *testing.T, outputs []detection.DetectorOutput) string {
	t.Helper()
	require.Len(t, outputs, 1, "expected exactly one detection")

	for _, value := range outputs[0].Data {
		if value.Name == "detection_method" {
			str, ok := value.Value.(*v1beta1.EventValue_Str)
			require.True(t, ok, "detection_method must be a string")
			return str.Str
		}
	}
	t.Fatal("detection_method missing from output")
	return ""
}

func TestReverseShell_SingleEventRules(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		event          *v1beta1.Event
		expectedMethod string
	}{
		{
			name:           "shell exec'd with a socket on stdin (nc -e /bin/sh)",
			event:          revShellExecEvent("sh", 10, "/bin/sh", "nc", testSocketMode),
			expectedMethod: "exec_with_socket_stdio",
		},
		{
			name:           "relay tool exec'd with a socket on stdin",
			event:          revShellExecEvent("socat", 11, "/usr/bin/socat", "bash", testSocketMode),
			expectedMethod: "exec_with_socket_stdio",
		},
		{
			name:  "shell exec'd on a terminal is not reported",
			event: revShellExecEvent("bash", 12, "/bin/bash", "sshd", testCharDevMode),
		},
		{
			name:  "socket activated service is not reported",
			event: revShellExecEvent("sh", 13, "/bin/sh", "systemd", testSocketMode),
		},
		{
			name:           "shell opens an outbound connection (bash /dev/tcp)",
			event:          revShellConnectEvent("bash", 14, 3, "10.0.0.5", 4444),
			expectedMethod: "shell_socket_connect",
		},
		{
			name:  "non shell outbound connection is not reported",
			event: revShellConnectEvent("curl", 15, 3, "10.0.0.5", 443),
		},
		{
			name:  "shell connecting to port 0 is not reported",
			event: revShellConnectEvent("bash", 16, 3, "10.0.0.5", 0),
		},
		{
			name:           "socket connected directly on stdin",
			event:          revShellConnectEvent("python3", 17, 0, "10.0.0.5", 4444),
			expectedMethod: "socket_on_stdio_fd",
		},
		{
			name:           "socket dup'd onto stdout",
			event:          revShellDupEvent("python3", 18, 1, revShellSockAddr(v1beta1.SaFamilyT_AF_INET, "10.0.0.5", 4444)),
			expectedMethod: "socket_on_stdio_fd",
		},
		{
			name:           "ipv6 socket dup'd onto stderr",
			event:          revShellDupEvent("perl", 19, 2, revShellSockAddr(v1beta1.SaFamilyT_AF_INET6, "fd00::1", 4444)),
			expectedMethod: "socket_on_stdio_fd",
		},
		{
			name:  "socket dup'd onto a regular fd is not reported",
			event: revShellDupEvent("python3", 20, 5, revShellSockAddr(v1beta1.SaFamilyT_AF_INET, "10.0.0.5", 4444)),
		},
		{
			name:  "unix socket dup'd onto stdout is not reported",
			event: revShellDupEvent("nginx", 21, 1, revShellSockAddr(v1beta1.SaFamilyT_AF_UNIX, "", 0)),
		},
		{
			name:  "socket dup'd onto stdout without a known peer is not reported",
			event: revShellDupEvent("python3", 22, 1, nil),
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			detector := newReverseShellDetector(t, nil)
			outputs, err := detector.OnEvent(context.Background(), tc.event)
			require.NoError(t, err)

			if tc.expectedMethod == "" {
				assert.Empty(t, outputs, "expected no detection")
				return
			}
			assert.Equal(t, tc.expectedMethod, revShellDetectionMethod(t, outputs))
		})
	}
}

// A dup without a readable peer is still reported when the same process was
// seen connecting out shortly before - this is what makes the detector
// independent of the socket address enrichment of socket_dup.
func TestReverseShell_DupCorrelatedWithConnect(t *testing.T) {
	t.Parallel()

	detector := newReverseShellDetector(t, nil)

	outputs, err := detector.OnEvent(context.Background(), revShellConnectEvent("python3", 30, 3, "10.0.0.5", 4444))
	require.NoError(t, err)
	require.Empty(t, outputs, "a plain outbound connection is not a detection")

	outputs, err = detector.OnEvent(context.Background(), revShellDupEvent("python3", 30, 0, nil))
	require.NoError(t, err)
	assert.Equal(t, "socket_on_stdio_fd", revShellDetectionMethod(t, outputs))

	assert.Equal(t, "10.0.0.5", testutil.GetOutputData(outputs[0], "remote_ip"))
}

// Redirecting all three descriptors must produce one finding, not three.
func TestReverseShell_ReportsOncePerProcess(t *testing.T) {
	t.Parallel()

	detector := newReverseShellDetector(t, nil)
	remote := revShellSockAddr(v1beta1.SaFamilyT_AF_INET, "10.0.0.5", 4444)

	detections := 0
	for fd := int32(0); fd < 3; fd++ {
		outputs, err := detector.OnEvent(context.Background(), revShellDupEvent("python3", 40, fd, remote))
		require.NoError(t, err)
		detections += len(outputs)
	}

	assert.Equal(t, 1, detections)
}

// socat/python relays give the shell a pty, so the shell's own stdio looks
// innocent - the parent holding the connection is what gives it away.
func TestReverseShell_RelayToolSpawnedShell(t *testing.T) {
	t.Parallel()

	const parentEntity, childEntity = 50, 51
	store := &mockProcessStore{
		processes: map[uint32]*datastores.ProcessInfo{
			childEntity: {UniqueId: childEntity, ParentUniqueId: parentEntity},
		},
	}
	detector := newReverseShellDetector(t, store)

	outputs, err := detector.OnEvent(context.Background(), revShellConnectEvent("socat", parentEntity, 3, "10.0.0.5", 4444))
	require.NoError(t, err)
	require.Empty(t, outputs)

	outputs, err = detector.OnEvent(context.Background(),
		revShellExecEvent("socat", childEntity, "/bin/bash", "socat", testCharDevMode))
	require.NoError(t, err)
	assert.Equal(t, "relay_tool_spawned_shell", revShellDetectionMethod(t, outputs))

	assert.Equal(t, "10.0.0.5", testutil.GetOutputData(outputs[0], "remote_ip"))
	assert.Equal(t, "socat", testutil.GetOutputData(outputs[0], "parent_comm"))
}

func TestReverseShell_RelayCorrelationIsTimeBounded(t *testing.T) {
	t.Parallel()

	const parentEntity, childEntity = 60, 61
	store := &mockProcessStore{
		processes: map[uint32]*datastores.ProcessInfo{
			childEntity: {UniqueId: childEntity, ParentUniqueId: parentEntity},
		},
	}
	detector := newReverseShellDetector(t, store)

	connect := revShellConnectEvent("socat", parentEntity, 3, "10.0.0.5", 4444)
	connect.Timestamp = timestamppb.New(time.Unix(1000, 0))
	_, err := detector.OnEvent(context.Background(), connect)
	require.NoError(t, err)

	exec := revShellExecEvent("socat", childEntity, "/bin/bash", "socat", testCharDevMode)
	exec.Timestamp = timestamppb.New(time.Unix(1000, 0).Add(2 * time.Hour))
	outputs, err := detector.OnEvent(context.Background(), exec)
	require.NoError(t, err)
	assert.Empty(t, outputs, "a connection older than the correlation window must not be used")
}

// A shell spawned by a relay tool that never connected out is not a detection.
func TestReverseShell_RelayWithoutConnection(t *testing.T) {
	t.Parallel()

	const parentEntity, childEntity = 70, 71
	store := &mockProcessStore{
		processes: map[uint32]*datastores.ProcessInfo{
			childEntity: {UniqueId: childEntity, ParentUniqueId: parentEntity},
		},
	}
	detector := newReverseShellDetector(t, store)

	outputs, err := detector.OnEvent(context.Background(),
		revShellExecEvent("python3", childEntity, "/bin/bash", "python3", testCharDevMode))
	require.NoError(t, err)
	assert.Empty(t, outputs)
}

func TestReverseShell_Severities(t *testing.T) {
	t.Parallel()

	detector := newReverseShellDetector(t, nil)

	outputs, err := detector.OnEvent(context.Background(), revShellExecEvent("sh", 80, "/bin/sh", "nc", testSocketMode))
	require.NoError(t, err)
	require.Len(t, outputs, 1)
	require.NotNil(t, outputs[0].Threat)
	assert.Equal(t, v1beta1.Severity_HIGH, outputs[0].Threat.Severity)
	assert.Equal(t, "exec_with_socket_stdio", outputs[0].Threat.Properties["detection_method"])

	outputs, err = detector.OnEvent(context.Background(), revShellConnectEvent("bash", 81, 3, "10.0.0.5", 4444))
	require.NoError(t, err)
	require.Len(t, outputs, 1)
	require.NotNil(t, outputs[0].Threat)
	assert.Equal(t, v1beta1.Severity_MEDIUM, outputs[0].Threat.Severity)
}

func TestReverseShell_ConfigDisablesRules(t *testing.T) {
	t.Parallel()

	detector := &ReverseShell{}
	require.NoError(t, detector.Init(detection.DetectorParams{
		Logger: &testutil.MockLogger{},
		Config: detection.NewDetectorConfig(map[string]any{
			"detect_shell_connect": false,
			"extra_shells":         "myshell",
		}),
	}))

	outputs, err := detector.OnEvent(context.Background(), revShellConnectEvent("bash", 90, 3, "10.0.0.5", 4444))
	require.NoError(t, err)
	assert.Empty(t, outputs, "shell_socket_connect must be disabled")

	outputs, err = detector.OnEvent(context.Background(),
		revShellExecEvent("myshell", 91, "/opt/bin/myshell", "nc", testSocketMode))
	require.NoError(t, err)
	assert.Equal(t, "exec_with_socket_stdio", revShellDetectionMethod(t, outputs))
}

func TestReverseShell_TrackedStateIsBounded(t *testing.T) {
	t.Parallel()

	detector := &ReverseShell{}
	require.NoError(t, detector.Init(detection.DetectorParams{
		Logger: &testutil.MockLogger{},
		Config: detection.NewDetectorConfig(map[string]any{"max_tracked_processes": 16}),
	}))

	for entity := uint32(1); entity <= 200; entity++ {
		_, err := detector.OnEvent(context.Background(), revShellConnectEvent("curl", entity, 3, "10.0.0.5", 443))
		require.NoError(t, err)
	}

	assert.LessOrEqual(t, len(detector.tracked), 17, "tracked processes must stay bounded")
}

func TestReverseShell_Definition(t *testing.T) {
	t.Parallel()

	registered := false
	for _, detector := range GetAllDetectors() {
		if detector.GetDefinition().ID == "TRC-1032" {
			registered = true
		}
	}
	assert.True(t, registered, "detector must auto-register via init()")

	def := (&ReverseShell{}).GetDefinition()
	assert.Equal(t, "TRC-1032", def.ID)
	assert.Equal(t, "reverse_shell", def.ProducedEvent.Name)

	required := map[string]bool{}
	for _, req := range def.Requirements.Events {
		required[req.Name] = true
	}
	assert.Equal(t, map[string]bool{
		"sched_process_exec":      true,
		"security_socket_connect": true,
		"socket_dup":              true,
	}, required)
}
