package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-kit/log"
	"github.com/grafana/pdc-agent/pkg/pdc"
	"github.com/grafana/pdc-agent/pkg/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func mustParseURL(s string) *url.URL {
	url, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return url
}

func TestStartingAndStopping(t *testing.T) {
	// Given an SSH client
	client := newTestClient(t, &ssh.Config{}, true)

	ctx := context.Background()

	// When starting the client
	err := client.StartAsync(ctx)
	// Then the client should be in the starting state
	assert.NoError(t, err)
	assert.Equal(t, "Starting", client.State().String())

	// And eventually move to the running state
	err = client.AwaitRunning(ctx)
	assert.NoError(t, err)
	assert.Equal(t, "Running", client.State().String())

	// When stopping the service
	client.StopAsync()
	assert.NoError(t, err)

	// Then is should eventually move to the terminated state
	_ = client.AwaitTerminated(ctx)
	assert.Equal(t, "Terminated", client.State().String())

}

type testServer struct {
	connectionsCount int
	mu               sync.Mutex
	listener         net.Listener
}

func (s *testServer) Start() error {
	// Create a host key pair
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		return err
	}

	config := &gossh.ServerConfig{
		NoClientAuth: true,
	}
	config.AddHostKey(signer)

	// Start the SSH server listener
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", ":2200")
	if err != nil {
		return err
	}
	s.listener = listener
	go func() {
		for {
			tcpConn, err := listener.Accept()
			// DONT "require" in here as it will panic if its called after the test has finished
			// require.NoError(t, err)
			if err != nil {
				return
			}
			// Before use, a handshake must be performed on the incoming net.Conn.
			_, _, _, err = gossh.NewServerConn(tcpConn, config)
			// DONT "require" in here as it will panic if its called after the test has finished
			// require.NoError(t, err)
			if err != nil {
				continue
			}

			s.mu.Lock()
			s.connectionsCount++
			s.mu.Unlock()
		}
	}()

	return nil
}

func (s *testServer) Stop() error {
	return s.listener.Close()
}

func TestConnectionCount(t *testing.T) {
	tests := []struct {
		name        string
		connections int
		expectedIDs []string
	}{
		{
			name:        "single connection",
			connections: 1,
			expectedIDs: []string{"1"},
		},
		{
			name:        "two connections",
			connections: 2,
			expectedIDs: []string{"1", "2"},
		},
		{
			name:        "five connections",
			connections: 5,
			expectedIDs: []string{"1", "2", "3", "4", "5"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &testServer{}
			require.NoError(t, srv.Start())
			defer func() { _ = srv.Stop() }()

			cfg := ssh.DefaultConfig()
			cfg.Port = 2200
			cfg.URL = mustParseURL("0.0.0.0")
			cfg.PDC = pdc.Config{
				HostedGrafanaID: "123",
			}
			// strip out some config to make the ssh handshake succeed
			cfg.SSHFlags = []string{
				"-o UserKnownHostsFile=/dev/null",
				"-o StrictHostKeyChecking=no",
			}
			// create a config with the number of connections per test case
			cfg.Connections = tt.connections

			// create a live client
			logger := log.NewNopLogger()
			mClient := mockPDCClient{}
			km := ssh.NewKeyManager(cfg, logger, mClient)
			client := ssh.NewClient(cfg, logger, km)

			ctx := context.Background()

			// start the client
			err := client.StartAsync(ctx)
			require.NoError(t, err)

			// make sure the client runs
			err = client.AwaitRunning(ctx)
			require.NoError(t, err)

			// Wait for connections to initialize
			time.Sleep(500 * time.Millisecond)

			srv.mu.Lock()
			actualConnections := srv.connectionsCount
			srv.mu.Unlock()
			require.Equal(t, tt.connections, actualConnections)

			// Cleanup
			client.StopAsync()
			_ = client.AwaitTerminated(ctx)
		})
	}
}

type goSSHTestServer struct {
	hostKey     gossh.PublicKey
	listener    net.Listener
	mu          sync.Mutex
	connections int
	conns       []*gossh.ServerConn
}

func (s *goSSHTestServer) Start() error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		return err
	}
	s.hostKey = signer.PublicKey()

	config := &gossh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", ":2200")
	if err != nil {
		return err
	}
	s.listener = listener

	go func() {
		for {
			tcpConn, err := listener.Accept()
			if err != nil {
				return
			}

			serverConn, chans, reqs, err := gossh.NewServerConn(tcpConn, config)
			if err != nil {
				continue
			}

			s.mu.Lock()
			s.connections++
			s.conns = append(s.conns, serverConn)
			s.mu.Unlock()

			go s.handleRequests(serverConn, reqs)
			go func() {
				for newChan := range chans {
					_ = newChan.Reject(gossh.UnknownChannelType, "unsupported")
				}
			}()
		}
	}()

	return nil
}

func (s *goSSHTestServer) handleRequests(conn *gossh.ServerConn, reqs <-chan *gossh.Request) {
	for req := range reqs {
		switch req.Type {
		case "tcpip-forward":
			_ = req.Reply(true, gossh.Marshal(struct{ BindPort uint32 }{0}))
		case "cancel-tcpip-forward", "keepalive":
			_ = req.Reply(true, nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
	_ = conn.Close()
}

func (s *goSSHTestServer) ConnectionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connections
}

func (s *goSSHTestServer) Stop() {
	if s.listener != nil {
		_ = s.listener.Close()
	}
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestGoSSHConnectionCount(t *testing.T) {
	tests := []struct {
		name        string
		connections int
	}{
		{
			name:        "single connection",
			connections: 1,
		},
		{
			name:        "two connections",
			connections: 2,
		},
		{
			name:        "five connections",
			connections: 5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &goSSHTestServer{}
			require.NoError(t, srv.Start())
			defer srv.Stop()

			cfg := ssh.DefaultConfig()
			cfg.GoSSH = true
			cfg.Connections = tt.connections
			cfg.Port = 2200
			cfg.URL = mustParseURL("localhost")
			cfg.PDC = pdc.Config{
				HostedGrafanaID: "123",
			}
			cfg.KeyFile = path.Join(t.TempDir(), "test_cert")
			cfg.CertCheckCertExpiryPeriod = 0
			cfg.ConnectionTimeout = 2 * time.Second

			knownHosts := knownhosts.Line([]string{"[localhost]:2200"}, srv.hostKey)
			logger := log.NewNopLogger()
			mClient := mockPDCClient{knownHosts: []byte(knownHosts)}
			km := ssh.NewKeyManager(cfg, logger, mClient)
			client := ssh.NewClient(cfg, logger, km)

			ctx := context.Background()

			require.NoError(t, client.StartAsync(ctx))
			require.NoError(t, client.AwaitRunning(ctx))

			require.Eventually(t, func() bool {
				return srv.ConnectionCount() == tt.connections
			}, 5*time.Second, 10*time.Millisecond)

			time.Sleep(200 * time.Millisecond)
			require.Equal(t, tt.connections, srv.ConnectionCount())

			client.StopAsync()
			_ = client.AwaitTerminated(ctx)
		})
	}
}

// testClient returns a new SSH client with a mocked command
// see https://npf.io/2015/06/testing-exec-command/
func newTestClient(t *testing.T, cfg *ssh.Config, mockCmd bool) *ssh.Client {
	t.Helper()
	logger := log.NewNopLogger()
	if mockCmd {
		cfg.Args = append([]string{"-test.run=TestFakeSSHCmd", "--"}, cfg.Args...)
		cfg.LegacyMode = true
	}

	if cfg.URL == nil {
		cfg.URL = mustParseURL("localhost")
	}

	cfg.SkipSSHValidation = true

	dir := t.TempDir()
	cfg.KeyFile = path.Join(dir, "test_cert")

	mClient := mockPDCClient{}
	km := ssh.NewKeyManager(cfg, logger, mClient)

	client := ssh.NewClient(cfg, logger, km)
	client.SSHCmd = os.Args[0]
	return client
}

// TestFakeSSHCmd is a test helper function that is executed by the SSH client
func TestFakeSSHCmd(t *testing.T) {
	assert.True(t, true)
}

// Building this out to verify behaviour, not exactly sure that the function is
// hanging off the right struct or organised appropriately.
func TestClient_SSHArgs(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg := ssh.DefaultConfig()

		cfg.URL = mustParseURL("host.grafana.net")

		cfg.PDC = pdc.Config{
			HostedGrafanaID: "123",
		}

		sshClient := newTestClient(t, cfg, false)

		result, err := sshClient.SSHFlagsFromConfig()

		assert.Nil(t, err)
		assert.Equal(t, strings.Split(fmt.Sprintf("-i %s 123@host.grafana.net -p 22 -R 0 -T -o CertificateFile=%s -o ConnectTimeout=1 -o ServerAliveInterval=15 -o TCPKeepAlive=no -o UserKnownHostsFile=%s -vvv", cfg.KeyFile, cfg.KeyFile+certSuffix, path.Join(cfg.KeyFileDir(), ssh.KnownHostsFile)), " "), result)
	})

	t.Run("legacy args (deprecated)", func(t *testing.T) {
		expectedArgs := []string{"test", "ok"}
		cfg := ssh.DefaultConfig()
		cfg.LegacyMode = true
		cfg.URL = mustParseURL("localhost")
		cfg.Args = expectedArgs

		sshClient := newTestClient(t, cfg, false)
		result, err := sshClient.SSHFlagsFromConfig()

		assert.Nil(t, err)
		assert.Equal(t, expectedArgs, result)
	})

	t.Run("ssh-flags get appended to command", func(t *testing.T) {
		const optionFlag string = "-o"
		cfg := ssh.DefaultConfig()

		cfg.URL = mustParseURL("host.grafana.net")

		cfg.PDC = pdc.Config{
			HostedGrafanaID: "123",
		}

		cfg.SSHFlags = []string{
			"-o TestOption=2",
			"-o PermitRemoteOpen=host:123 host:456",
			"-o ConnectTimeout=3",
		}

		sshClient := newTestClient(t, cfg, false)
		result, err := sshClient.SSHFlagsFromConfig()

		assert.Nil(t, err)
		expected := []string{
			"-i",
			cfg.KeyFile,
			"123@host.grafana.net",
			"-p",
			"22",
			"-R",
			"0",
			"-T",
			optionFlag, fmt.Sprintf("CertificateFile=%s", cfg.KeyFile+certSuffix),
			optionFlag, "ConnectTimeout=3",
			optionFlag, "PermitRemoteOpen=host:123 host:456",
			optionFlag, "ServerAliveInterval=15",
			optionFlag, "TCPKeepAlive=no",
			optionFlag, "TestOption=2",
			optionFlag, fmt.Sprintf("UserKnownHostsFile=%s", path.Join(cfg.KeyFileDir(), ssh.KnownHostsFile)),
			"-vvv",
		}
		assert.Equal(t, expected, result)

	})

	t.Run("errors on invalid option flag", func(t *testing.T) {
		cfg := ssh.DefaultConfig()

		cfg.URL = mustParseURL("host.grafana.net")
		cfg.PDC = pdc.Config{
			HostedGrafanaID: "123",
		}

		cfg.SSHFlags = []string{
			"-o TestOption invalid format",
		}

		sshClient := newTestClient(t, cfg, false)
		_, err := sshClient.SSHFlagsFromConfig()
		assert.NotNil(t, err)
		assert.Equal(t, err.Error(), "invalid ssh option format, expecting '-o Name=string'")
	})
}

func TestSSHVersionValidation(t *testing.T) {
	testcases := []struct {
		version string
		valid   bool
	}{
		{
			version: "TestSSH_9.2",
			valid:   false,
		},
		{
			version: "OpenSSH_test",
			valid:   false,
		},
		{
			version: "OpenSSH_8.9",
			valid:   false,
		},
		{
			version: "OpenSSH_9.1 test ssh metadata",
			valid:   false,
		},
		{
			version: "OpenSSH_9.2, test ssh metadata",
			valid:   true,
		},
		{
			version: "OpenSSH_9.200p1, test ssh metadata",
			valid:   true,
		},
		{
			version: "OpenSSH_9.2p1",
			valid:   true,
		},
		{
			version: "OpenSSH_19.1p1, test ssh metadata",
			valid:   true,
		},
		{
			version: "OpenSSH_for_Windows_7.7p1",
			valid:   false,
		},
		{
			version: "OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2",
			valid:   true,
		},
	}
	for _, tc := range testcases {
		t.Run(tc.version, func(t *testing.T) {
			major, minor, err := ssh.ParseSSHVersion(tc.version)

			if tc.valid {
				require.NoError(t, err)
				err := ssh.RequireSSHVersionAbove9_2(major, minor)
				require.NoError(t, err)
			} else {
				err := ssh.RequireSSHVersionAbove9_2(major, minor)
				require.Error(t, err)
			}
		})
	}

}

func TestParseSSHVersion(t *testing.T) {
	testcases := []struct {
		name    string
		version string
		major   int
		minor   int
	}{
		{
			name:    "OpenSSH",
			version: "OpenSSH_9.2p1, OpenSSL 3.0.2",
			major:   9,
			minor:   2,
		},
		{
			name:    "OpenSSH for Windows",
			version: "OpenSSH_for_Windows_7.7p1",
			major:   7,
			minor:   7,
		},
		{
			name:    "OpenSSH for Windows with metadata",
			version: "OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2",
			major:   9,
			minor:   5,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			major, minor, err := ssh.ParseSSHVersion(tc.version)

			require.NoError(t, err)
			require.Equal(t, tc.major, major)
			require.Equal(t, tc.minor, minor)
		})
	}
}

type assertFn func(t *testing.T, s string)

func TestLoggerWriterAdapter(t *testing.T) {

	testcases := []struct {
		name      string
		input     []byte
		callback  func(t *testing.T)
		assertFns []assertFn
	}{
		{
			name:  "pass through",
			input: []byte("passthrough"),
			assertFns: []assertFn{
				func(t *testing.T, s string) {
					assert.Equal(t, "passthrough", s)
				},
			},
		},
		{
			name:  "split on \r\n",
			input: []byte("hello\r\nworld"),
			assertFns: []assertFn{
				func(t *testing.T, s string) {
					assert.Equal(t, "hello", s)
				},
				func(t *testing.T, s string) {
					assert.Equal(t, "world", s)
				},
			},
		},
		{
			name:      "call callback on successful connection",
			input:     []byte(ssh.SuccessfulConnectionResponse),
			assertFns: nil,
			callback: func(t *testing.T) {
				assert.True(t, true, true)
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {

			if tc.callback == nil {
				tc.callback = func(t *testing.T) {
					assert.FailNow(t, "should not be called")
				}
			}

			cb := func() {
				tc.callback(t)
			}

			logger := newLoggerWithAssertFn(t, tc.assertFns)
			l := ssh.NewLoggerWriterAdapter(logger, "debug", nil, cb)
			_, _ = l.Write(tc.input)

		})
	}
}

func TestGoClientStarts(t *testing.T) {
	logger := log.NewNopLogger()
	cfg := ssh.DefaultConfig()
	cfg.GoSSH = true
	mClient := mockPDCClient{}
	km := ssh.NewKeyManager(cfg, logger, mClient)
	client := ssh.NewClient(cfg, logger, km)
	client.SSHCmd = "foo/bar"

	ctx := context.Background()

	// When starting the client
	err := client.StartAsync(ctx)
	// Then the client should be in the starting state
	assert.NoError(t, err)
	assert.Equal(t, "Starting", client.State().String())

	// And eventually move to the running state
	err = client.AwaitRunning(ctx)
	assert.NoError(t, err)
	assert.Equal(t, "Running", client.State().String())

	// When stopping the service
	client.StopAsync()
	assert.NoError(t, err)

	// Then is should eventually move to the terminated state
	_ = client.AwaitTerminated(ctx)
	assert.Equal(t, "Terminated", client.State().String())
}

type assertLogger struct {
	// iterate through assertFns, call one each time Write is called
	assertFns []assertFn
	t         *testing.T
	i         int
}

func (a *assertLogger) Log(keyvals ...interface{}) error {
	// items are "level" <level> "msg" <message>. We want <message>.
	kv := keyvals[3]
	s := kv.(string)
	if len(a.assertFns)-1 >= a.i {
		a.assertFns[a.i](a.t, s)
		a.i++
	}
	return nil
}

func newLoggerWithAssertFn(t *testing.T, fs []assertFn) log.Logger {
	return &assertLogger{
		assertFns: fs,
		t:         t,
	}
}

type mockPDCClient struct {
	knownHosts []byte
}

func (m mockPDCClient) SignSSHKey(_ context.Context, pubKey []byte) (*pdc.SigningResponse, error) {
	pk, _, _, _, err := gossh.ParseAuthorizedKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	cert := &gossh.Certificate{
		CertType:    gossh.UserCert,
		Key:         pk,
		ValidAfter:  0,
		ValidBefore: uint64(time.Now().Add(24 * time.Hour).Unix()),
	}

	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate certificate authority key: %w", err)
	}
	caSigner, err := gossh.NewSignerFromKey(caKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate authority signer: %w", err)
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		return nil, fmt.Errorf("failed to sign certificate: %w", err)
	}

	knownHosts := m.knownHosts
	if knownHosts == nil {
		knownHosts = []byte("known hosts")
	}

	return &pdc.SigningResponse{
		KnownHosts:  knownHosts,
		Certificate: *cert,
	}, nil
}
