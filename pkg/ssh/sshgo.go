package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-kit/log"
	"github.com/go-kit/log/level"
	"github.com/grafana/dskit/backoff"
	"github.com/things-go/go-socks5"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var errConnectionLimitReached = errors.New("connection limit reached")

type remoteForwardRequest struct {
	BindAddr string
	BindPort uint32
}

type remoteForwardResponse struct {
	BindPort uint32
}

type PDCStatus struct {
	Status uint32
}

func (s *Client) validateGoSSH() error {
	if len(s.cfg.SSHFlags) > 0 {
		level.Warn(s.logger).Log("msg", "The -use-gossh flag ignores most -ssh-flag values.")
		domains, err := MapSSHPermitToSocks(s.cfg.SSHFlags)
		if err != nil {
			return err
		}
		if len(domains) > 0 {
			level.Warn(s.logger).Log("msg", "Please migrate PermitRemoteOpen domains to -permit-domains flag for the -use-gossh flag.")
			s.cfg.PermitDomains = domains
		}
	}

	return nil
}

func (s *Client) getConnectionStatus(client *ssh.Client) (int, bool) {
	ok, payload, err := client.SendRequest("pdc-connection-status", true, nil)
	if err != nil || !ok {
		return 0, false
	}

	var resp PDCStatus
	if err := ssh.Unmarshal(payload, &resp); err != nil {
		return 0, false
	}

	return int(resp.Status), true
}

type goSSHConnection struct {
	client      *ssh.Client
	forwardPort *uint32
}

func (s *Client) goSSHConnectionCount() int {
	if s.cfg.Connections < 1 {
		return 1
	}
	return s.cfg.Connections
}

func (s *Client) runGoSSH(ctx context.Context) {
	connections := s.goSSHConnectionCount()
	var wg sync.WaitGroup
	wg.Add(connections)

	for connectionID := 1; connectionID <= connections; connectionID++ {
		go func(id int) {
			defer wg.Done()
			s.runGoSSHConnection(ctx, id)
		}(connectionID)
	}

	wg.Wait()
}

func (s *Client) runGoSSHConnection(ctx context.Context, connectionID int) {
	logger := log.With(s.logger, "connection", connectionID)
	connectionLabel := strconv.Itoa(connectionID)
	backoffCtrl := backoff.New(ctx, backoff.Config{
		MinBackoff: 1 * time.Second,
		MaxBackoff: 16 * time.Second,
		MaxRetries: 0, //persist until ctx is cancelled
	})

	for backoffCtrl.Ongoing() {
		err := s.runGoSSHConnectionAttempt(ctx, connectionID, connectionLabel, logger, backoffCtrl)
		if err == nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errConnectionLimitReached) {
			level.Info(logger).Log("msg", "limit of connections for stack and network reached, reach out to grafana support to increase connection limits. exiting")
			os.Exit(1)
		}

		level.Error(logger).Log("msg", "gossh connection attempt failed", "err", err)
		s.metrics.sshRestartsCount.WithLabelValues(connectionLabel, err.Error()).Inc()
		backoffCtrl.Wait()
	}
}

func (s *Client) runGoSSHConnectionAttempt(ctx context.Context, connectionID int, connectionLabel string, logger log.Logger, backoffCtrl *backoff.Backoff) error {
	certSigner, err := deriveCertSigner(s.cfg.KeyFile, logger)
	if err != nil {
		return fmt.Errorf("error making cert signer: %w", err)
	}

	keyFileArr := strings.Split(s.cfg.KeyFile, "/")
	keyFileDir := strings.Join(keyFileArr[:len(keyFileArr)-1], "/")

	hostsfile := path.Join(keyFileDir, KnownHostsFile)
	hostCB, err := knownhosts.New(hostsfile)
	if err != nil {
		return fmt.Errorf("error making knownhost: %w", err)
	}

	config := &ssh.ClientConfig{
		User: s.cfg.PDC.HostedGrafanaID,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(certSigner),
		},
		HostKeyCallback: hostCB,
	}

	host := net.JoinHostPort(s.cfg.URL.String(), strconv.Itoa(s.cfg.Port))
	timerStart := time.Now()

	client, err := s.dialWithTimeout(ctx, host, config, timerStart)
	if err != nil {
		return fmt.Errorf("error during dialWithTimeout: %w", err)
	}

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer s.closeGoSSHConnection(connectionID, client)

	s.registerGoSSHConnection(connectionID, client)
	go doKeepAlives(connCtx, client.Conn, logger)

	chans := client.HandleChannelOpen("forwarded-tcpip")
	s.metrics.timeToConnect.WithLabelValues(connectionLabel).Observe(time.Since(timerStart).Seconds())

	ln := NewListenerFromChannel(client, chans, s.metrics, connectionLabel)

	server := socks5.NewServer(
		socks5.WithDialAndRequest(func(ctx context.Context, network string, addr string, req *socks5.Request) (net.Conn, error) {
			return s.socksDialerRequest(ctx, network, addr, req, connectionLabel)
		}),
		socks5.WithRule(&PermitRemoteOpen{
			Domains: s.cfg.PermitDomains,
		}),
	)

	req := remoteForwardRequest{
		BindAddr: "",
		BindPort: 0,
	}

	ok, b, err := client.SendRequest("tcpip-forward", true, ssh.Marshal(req))
	if err != nil {
		return fmt.Errorf("error sending tcpip-forward: %w", err)
	}

	if !ok {
		status, statusOK := s.getConnectionStatus(client)

		if statusOK {
			switch status {
			case ConnectionAlreadyExistsCode:
				level.Debug(logger).Log("msg", "server already had a connection for this tunnelID. trying a different server")
			case ConnectionLimitReachedCode:
				return errConnectionLimitReached
			}
		}

		return fmt.Errorf("tcpip-forward request rejected")
	}

	var response remoteForwardResponse
	if err = ssh.Unmarshal(b, &response); err != nil {
		return fmt.Errorf("error decoding response: %w", err)
	}

	backoffCtrl.Reset()
	s.setGoSSHForwardPort(connectionID, client, response.BindPort)

	err = server.Serve(ln)

	if ctx.Err() != nil {
		return nil
	}

	if err != nil {
		return fmt.Errorf("error serving SOCKS: %w", err)
	}

	return fmt.Errorf("SOCKS server stopped")
}

func (s *Client) registerGoSSHConnection(connectionID int, client *ssh.Client) {
	s.goSSHMu.Lock()
	defer s.goSSHMu.Unlock()

	if s.goSSHClients == nil {
		s.goSSHClients = make(map[int]*goSSHConnection)
	}
	s.goSSHClients[connectionID] = &goSSHConnection{client: client}
	s.metrics.sshConnectionsCount.Inc()
}

func (s *Client) setGoSSHForwardPort(connectionID int, client *ssh.Client, port uint32) {
	s.goSSHMu.Lock()
	defer s.goSSHMu.Unlock()

	if c, ok := s.goSSHClients[connectionID]; ok && c.client == client {
		c.forwardPort = &port
	}
}

func (s *Client) closeGoSSHConnection(connectionID int, client *ssh.Client) {
	s.goSSHMu.Lock()
	if c, ok := s.goSSHClients[connectionID]; ok && c.client == client {
		delete(s.goSSHClients, connectionID)
		s.metrics.sshConnectionsCount.Dec()
	}
	s.goSSHMu.Unlock()

	_ = client.Close()
}

func (s *Client) stopGoSSH() {
	type stoppingConnection struct {
		client      *ssh.Client
		forwardPort *uint32
	}

	s.goSSHMu.Lock()
	connections := make([]stoppingConnection, 0, len(s.goSSHClients))
	for connectionID, c := range s.goSSHClients {
		connections = append(connections, stoppingConnection{client: c.client, forwardPort: c.forwardPort})
		delete(s.goSSHClients, connectionID)
		s.metrics.sshConnectionsCount.Dec()
	}
	s.goSSHMu.Unlock()

	for _, c := range connections {
		if c.forwardPort != nil {
			_, _, err := c.client.SendRequest("cancel-tcpip-forward", false, ssh.Marshal(&remoteForwardRequest{BindAddr: "", BindPort: *c.forwardPort}))
			if err != nil {
				level.Error(s.logger).Log("msg", "error sending cancel-tcpip-forward", "err", err)
			}
		}
		_ = c.client.Close()
	}
}

func deriveCertSigner(keyFile string, logger log.Logger) (ssh.Signer, error) {
	keyfile, err := os.ReadFile(keyFile)
	if err != nil {
		level.Error(logger).Log("error reading keyfile", err)
		return nil, err
	}

	signer, err := ssh.ParsePrivateKey(keyfile)
	if err != nil {
		level.Error(logger).Log("error parsing keyfile", err)
		return nil, err
	}

	certFile, err := os.ReadFile(fmt.Sprintf("%s-cert.pub", keyFile))
	if err != nil {
		level.Error(logger).Log("error reading cert", err)
		return nil, err
	}

	authKey, _, _, _, err := ssh.ParseAuthorizedKey(certFile)
	if err != nil {
		level.Error(logger).Log("error parsing authKey", err)
		return nil, err
	}

	cert, ok := authKey.(*ssh.Certificate)

	if !ok {
		return nil, fmt.Errorf("parsed authorized key is %T, want *ssh.Certificate", authKey)
	}

	return ssh.NewCertSigner(cert, signer)
}

// dialWithTimeout does what ssh.Dial does but wires in ConnectionTimeout since ssh.ClientConfig doesn't cover the ssh handshake.
// dialWithTimeout is meant to mimic ConnectTimeout from ssh_config.
func (s *Client) dialWithTimeout(ctx context.Context, host string, config *ssh.ClientConfig, timerStart time.Time) (*ssh.Client, error) {
	d := net.Dialer{Timeout: s.cfg.ConnectionTimeout, KeepAlive: -1}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("error dialing context: %w", err)
	}

	err = conn.SetDeadline(timerStart.Add(s.cfg.ConnectionTimeout))
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("error setting deadline: %w", err)
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, host, config)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("error getting client conn: %w", err)
	}

	err = conn.SetDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("error clearing deadline: %w", err)
	}

	return ssh.NewClient(c, chans, reqs), nil
}

// socksDialerRequest is needed to fill the tcp_connections_total target label like OpenSSH does.
func (s *Client) socksDialerRequest(ctx context.Context, network string, addr string, req *socks5.Request, connectionLabel string) (net.Conn, error) {
	var d net.Dialer
	port := "0"
	domainAndPort := ""

	if req.RawDestAddr.Port >= 0 {
		port = strconv.Itoa(req.RawDestAddr.Port)
	}

	if req.RawDestAddr.FQDN != "" {
		domainAndPort = net.JoinHostPort(req.RawDestAddr.FQDN, port)
	} else {
		domainAndPort = net.JoinHostPort(req.RawDestAddr.IP.String(), port)
	}

	conn, err := d.DialContext(ctx, network, addr)

	if err != nil {
		s.metrics.tcpConnectionsCount.WithLabelValues(connectionLabel, domainAndPort, "failure").Add(1)
		return nil, err
	}
	s.metrics.tcpConnectionsCount.WithLabelValues(connectionLabel, domainAndPort, "success").Add(1)

	return conn, nil
}
