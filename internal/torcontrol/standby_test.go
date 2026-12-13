package torcontrol

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

func TestStandbyLivePrivateClient(t *testing.T) {
	for _, mode := range []string{"live", "offline", "wrong ID", "wrong key"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			dir := t.TempDir()
			try.To(os.Chmod(dir, 0700))
			c := Client{
				filepath.Join(dir, "control"),
				filepath.Join(dir, "cookie"),
			}
			try.To(os.WriteFile(c.CookiePath, make([]byte, 32), 0600))
			l := try.To1(net.Listen("unix", c.SocketPath))
			defer l.Close()
			try.To(os.Chmod(c.SocketPath, 0600))
			host := testHost(1)
			script := standbyScript(host)
			script[1].reply = "250 DisableNetwork=0\r\n"
			script[2].command = "ADD_ONION " + testToken +
				" Port=80,127.0.0.1:23456"
			switch mode {
			case "offline":
				script[1].reply = "250 DisableNetwork=1\r\n"
				script = script[:2]
			case "wrong ID":
				script[2].reply = "250-ServiceID=" + testHost(2)[:56] +
					"\r\n250 OK\r\n"
				script = append(script[:3], cleanupScript(testHost(2))...)
			case "wrong key":
				script[2].reply = "551 rejected\r\n"
				script = script[:3]
			default:
				script = append(script, presentScript(host))
				script = append(script, cleanupScript(host)...)
			}
			done := make(chan error, 1)
			go func() {
				defer err2.Catch(func(err error) error {
					done <- err
					return nil
				}, func(p any) { panic(p) })
				conn := try.To1(l.Accept())
				try.To(conn.SetDeadline(time.Now().Add(time.Second)))
				try.To(serveScript(conn, script))
				done <- nil
			}()
			s, err := c.StartLive(t.Context(), host, []byte(testToken),
				netip.MustParseAddrPort("127.0.0.1:23456"))
			if mode == "live" {
				try.To(err)
				try.To(s.Observe(t.Context()))
				try.To(s.Close())
			} else {
				assert.Nil(s)
				assert.Error(err)
			}
			assert.NoError(<-done)
		})
	}
}

func TestStandbyLiveBackendRefusals(t *testing.T) {
	defer assert.PushTester(t)()
	for _, target := range []string{"127.0.0.1:0", "127.0.0.2:80",
		"0.0.0.0:80", "192.0.2.1:80", "[::1]:80", "[::ffff:127.0.0.1]:80"} {
		_, err := (Client{}).StartLive(t.Context(), testHost(1),
			[]byte(testToken), netip.MustParseAddrPort(target))
		assert.ErrorIs(err, ErrLive)
	}
}

func TestStandbyLiveCancellationAndCleanup(t *testing.T) {
	defer assert.PushTester(t)()
	host := testHost(1)
	for _, canceled := range []bool{false, true} {
		script := standbyScript(host)
		script[1].reply = "250 DisableNetwork=0\r\n"
		cleanup := cleanupScript(host)
		if !canceled {
			cleanup = []exchange{{cleanup[0].command, "551 failed\r\n"}}
		}
		script = append(script, cleanup...)
		conn, done := standbyPipe(t, script)
		ctx, cancel := context.WithCancel(t.Context())
		if canceled {
			conn = handoffStandbyConn{Conn: conn, cancel: cancel}
		}
		s, err := importStandby(ctx, conn, make([]byte, 32), host,
			[]byte(testToken), "0", "127.0.0.1:8080")
		cancel()
		if canceled {
			assert.Nil(s)
			assert.ErrorIs(err, ErrControl)
		} else {
			try.To(err)
			assert.ErrorIs(s.Close(), ErrCleanup)
			assert.ErrorIs(s.Close(), ErrCleanup)
		}
		assert.NoError(<-done)
	}
}

func standbyScript(host string) []exchange {
	return append(prefixScript(), exchange{
		"ADD_ONION " + testToken + " Port=80,127.0.0.1:8080",
		"250-ServiceID=" + host[:56] + "\r\n250 OK\r\n",
	}, presentScript(host))
}

func presentScript(host string) exchange {
	return exchange{"GETINFO onions/current",
		"250+onions/current=\r\n" + host[:56] + "\r\n.\r\n250 OK\r\n"}
}

func standbyPipe(t *testing.T, script []exchange) (net.Conn, <-chan error) {
	t.Helper()
	defer assert.PushTester(t)()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	try.To(server.SetDeadline(time.Now().Add(2 * time.Second)))
	done := make(chan error, 1)
	go func() {
		defer err2.Catch(func(err error) error {
			done <- err
			return nil
		}, func(p any) { panic(p) })
		try.To(serveScript(server, script))
		done <- nil
	}()
	return client, done
}

func TestStandbyControllerLifetime(t *testing.T) {
	defer assert.PushTester(t)()
	host := testHost(1)
	script := append(standbyScript(host), presentScript(host))
	script = append(script, cleanupScript(host)...)
	conn, done := standbyPipe(t, script)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := try.To1(startStandby(ctx, conn, make([]byte, 32), host,
		[]byte(testToken)))
	// This next query can succeed only if Start neither deletes nor closes.
	cancel()
	try.To(s.Observe(t.Context()))
	try.To(s.Close())
	try.To(s.Close())
	assert.Equal(s.Observe(t.Context()), ErrControl)
	assert.NoError(<-done)
}

func TestStandbyControllerRefusals(t *testing.T) {
	host := testHost(1)
	for _, test := range []struct {
		name, reply string
		step        int
		cleanup     bool
	}{
		{"offline", "250 DisableNetwork=0\r\n", 1, false},
		{"no config", "250 OK\r\n", 1, false},
		{"wrong ID", "250-ServiceID=" + testHost(2)[:56] +
			"\r\n250 OK\r\n", 2, true},
		{"extra key", "250-ServiceID=" + host[:56] +
			"\r\n250-PrivateKey=" + testToken + "\r\n250 OK\r\n", 2, true},
		{"empty", "250+onions/current=\r\n.\r\n250 OK\r\n", 3, true},
		{"wrong list", presentScript(testHost(2)).reply, 3, true},
		{"multiple", "250+onions/current=\r\n" + host[:56] +
			"\r\n" + testHost(2)[:56] + "\r\n.\r\n250 OK\r\n", 3, true},
		{"missing field", "250 OK\r\n", 3, true},
		{"unknown field", "250-secret=" + testToken +
			"\r\n250 OK\r\n", 3, true},
		{"bad framing", "250 OK\n", 3, true},
		{"bad status", "551 " + testToken + "\r\n", 3, true},
		{"no terminal OK", "250 onions/current=" + host[:56] +
			"\r\n", 3, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			defer assert.PushTester(t)()
			script := standbyScript(host)[:test.step+1]
			script[test.step].reply = test.reply
			if test.cleanup {
				removed := host
				if test.name == "wrong ID" {
					removed = testHost(2)
				}
				script = append(script, cleanupScript(removed)...)
			}
			conn, done := standbyPipe(t, script)
			s, err := startStandby(t.Context(), conn, make([]byte, 32),
				host, []byte(testToken))
			assert.Nil(s)
			assert.Error(err)
			assert.ThatNot(strings.Contains(err.Error(), testToken))
			// Malformed replies may leave unread bytes, making deletion uncertain.
			// Only require the exact script when framing remains synchronized.
			if test.name == "multiple" || test.name == "unknown field" {
				assert.Equal(err, ErrCleanup)
				assert.Error(<-done)
			} else {
				assert.NoError(<-done)
			}
		})
	}
}

func TestStandbyControllerCleanupErrors(t *testing.T) {
	defer assert.PushTester(t)()
	host := testHost(1)
	for _, mode := range []string{"delete", "nonempty", "close"} {
		script := standbyScript(host)
		cleanup := cleanupScript(host)
		switch mode {
		case "delete":
			cleanup = []exchange{{cleanup[0].command, "551 failed\r\n"}}
		case "nonempty":
			cleanup[1] = presentScript(host)
		}
		script = append(script, cleanup...)
		conn, done := standbyPipe(t, script)
		if mode == "close" {
			conn = closeFailureConn{conn}
		}
		s := try.To1(startStandby(t.Context(), conn, make([]byte, 32),
			host, []byte(testToken)))
		assert.Equal(s.Close(), ErrCleanup)
		assert.Equal(s.Close(), ErrCleanup)
		assert.Equal(s.Observe(t.Context()), ErrControl)
		assert.NoError(<-done)
	}
}

func TestStandbyControllerCancellationBoundsAndLoss(t *testing.T) {
	defer assert.PushTester(t)()
	for _, mode := range []string{"cancel", "expired", "oversized", "loss"} {
		client, server := net.Pipe()
		try.To(server.SetDeadline(time.Now().Add(time.Second)))
		ctx, cancel := context.WithCancel(t.Context())
		if mode == "expired" {
			cancel()
			ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-1))
		}
		done := make(chan error, 1)
		go func() {
			defer server.Close()
			defer err2.Catch(func(err error) error {
				done <- err
				return nil
			}, func(p any) { panic(p) })
			reader := bufio.NewReader(server)
			if mode == "expired" {
				_, err := reader.ReadByte()
				if err != io.EOF {
					try.To(errors.New("expired start sent a command"))
				}
			} else {
				try.To1(reader.ReadString('\n'))
				switch mode {
				case "cancel":
					cancel()
				case "oversized":
					// Closing mid-write is the expected bounded parser behavior.
					_, _ = io.WriteString(server, strings.Repeat("x", maxReplyBytes+1))
				}
			}
			done <- nil
		}()
		s, err := startStandby(ctx, client, make([]byte, 32), testHost(1),
			[]byte(testToken))
		cancel()
		assert.Nil(s)
		assert.Error(err)
		assert.NoError(<-done)
	}
	// Loss after successful handoff cannot become a successful observation/stop.
	host := testHost(1)
	conn, done := standbyPipe(t, standbyScript(host))
	s := try.To1(startStandby(t.Context(), conn, make([]byte, 32), host,
		[]byte(testToken)))
	try.To(conn.Close())
	assert.Error(s.Observe(t.Context()))
	assert.Equal(s.Close(), ErrCleanup)
	assert.Equal(s.Close(), ErrCleanup)
	assert.NoError(<-done)
}

type panicStandbyConn struct {
	net.Conn
	panicked bool
}

type handoffStandbyConn struct {
	net.Conn
	cancel context.CancelFunc
	fail   bool
}

func (c handoffStandbyConn) SetDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		if c.fail {
			return errors.New(testToken)
		}
		c.cancel()
	}
	return c.Conn.SetDeadline(deadline)
}

func TestStandbyControllerHandoffFailure(t *testing.T) {
	defer assert.PushTester(t)()
	for _, fail := range []bool{false, true} {
		host := testHost(1)
		script := append(standbyScript(host), cleanupScript(host)...)
		conn, done := standbyPipe(t, script)
		ctx, cancel := context.WithCancel(t.Context())
		s, err := startStandby(ctx, handoffStandbyConn{conn, cancel, fail},
			make([]byte, 32), host, []byte(testToken))
		cancel()
		assert.Nil(s)
		assert.Equal(err, ErrControl)
		assert.NoError(<-done)
	}
}

func TestStandbyControllerFailedObservation(t *testing.T) {
	defer assert.PushTester(t)()
	host := testHost(1)
	for _, reply := range []string{
		"250-onions/current=\r\n250 OK\r\n",
		presentScript(testHost(2)).reply,
		"551 refused\r\n",
	} {
		script := append(standbyScript(host), exchange{
			"GETINFO onions/current", reply})
		script = append(script, cleanupScript(host)...)
		conn, done := standbyPipe(t, script)
		s := try.To1(startStandby(t.Context(), conn, make([]byte, 32), host,
			[]byte(testToken)))
		assert.Error(s.Observe(t.Context()))
		try.To(s.Close())
		assert.NoError(<-done)
	}
}

func (c *panicStandbyConn) Write(b []byte) (int, error) {
	if !c.panicked && bytes.HasPrefix(b, []byte("GETINFO")) {
		c.panicked = true
		panic("standby unexpected panic")
	}
	return c.Conn.Write(b)
}

func TestStandbyControllerPanicAndDiagnostics(t *testing.T) {
	defer assert.PushTester(t)()
	host := testHost(1)
	script := append(standbyScript(host)[:3], cleanupScript(host)...)
	conn, done := standbyPipe(t, script)
	func() {
		defer func() { assert.Equal(recover(), "standby unexpected panic") }()
		_, _ = startStandby(t.Context(), &panicStandbyConn{Conn: conn},
			make([]byte, 32), host, []byte(testToken))
	}()
	assert.NoError(<-done)
	var trace bytes.Buffer
	previous := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(previous)
	script = prefixScript()
	script[0].reply = "551 " + testToken + "\r\n"
	conn, done = standbyPipe(t, script[:1])
	s, err := startStandby(t.Context(), conn, make([]byte, 32), host,
		[]byte(testToken))
	assert.Nil(s)
	assert.Error(err)
	assert.NoError(<-done)
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(testToken)))
}

func TestStandbyControllerPrivateClient(t *testing.T) {
	defer assert.PushTester(t)()
	dir := t.TempDir()
	try.To(os.Chmod(dir, 0700))
	c := Client{filepath.Join(dir, "control"), filepath.Join(dir, "cookie")}
	try.To(os.WriteFile(c.CookiePath, make([]byte, 32), 0600))
	l := try.To1(net.Listen("unix", c.SocketPath))
	defer l.Close()
	try.To(os.Chmod(c.SocketPath, 0600))
	host := testHost(1)
	script := append(standbyScript(host), cleanupScript(host)...)
	done := make(chan error, 1)
	go func() {
		defer err2.Catch(func(err error) error {
			done <- err
			return nil
		}, func(p any) { panic(p) })
		conn := try.To1(l.Accept())
		try.To(conn.SetDeadline(time.Now().Add(time.Second)))
		try.To(serveScript(conn, script))
		done <- nil
	}()
	s := try.To1(c.Start(t.Context(), host, []byte(testToken)))
	try.To(s.Close())
	assert.NoError(<-done)
	_, err := c.Start(t.Context(), host, []byte("invalid"))
	assert.Equal(err, ErrToken)
	try.To(os.Chmod(c.CookiePath, 0644))
	_, err = c.Start(t.Context(), host, []byte(testToken))
	assert.Equal(err, ErrControl)
}
