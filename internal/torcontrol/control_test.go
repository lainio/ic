package torcontrol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

const testToken = "ED25519-V3:U1lOVEhFVElDX1NFQ1JFVA=="

func testHost(value byte) string {
	public := bytes.Repeat([]byte{value}, 32)
	sum := sha3.Sum256(append(append([]byte(".onion checksum"), public...), 3))
	return strings.ToLower(base32.StdEncoding.EncodeToString(
		append(append(public, sum[:2]...), 3))) + ".onion"
}

type exchange struct{ command, reply string }

// Worker errors never include controller data and are reported by the caller.
func serveScript(conn net.Conn, script []exchange) (err error) {
	defer err2.Handle(&err, nil)
	defer conn.Close() // The caller observes EOF and operation cleanup errors.
	reader := bufio.NewReader(conn)
	for _, step := range script {
		line := try.To1(reader.ReadString('\n'))
		if line != step.command+"\r\n" {
			return errors.New("unexpected command")
		}
		try.To1(io.WriteString(conn, step.reply))
	}
	// The operation must close its non-detached connection on every path.
	_, readErr := reader.ReadByte()
	if readErr != io.EOF {
		return errors.New("controller was not closed")
	}
	return nil
}

func runScript(t *testing.T, script []exchange, expected string, token []byte,
) (string, []byte, error) {
	t.Helper()
	defer assert.PushTester(t)()
	client, server := net.Pipe()
	try.To(server.SetDeadline(time.Now().Add(time.Second)))
	done := make(chan error, 1)
	go func() { done <- serveScript(server, script) }()
	host, key, err := operate(t.Context(), client, bytes.Repeat([]byte{0}, 32),
		expected, token)
	assert.NoError(<-done)
	return host, key, err
}

func prefixScript() []exchange {
	return []exchange{
		{"AUTHENTICATE " + strings.Repeat("0", 64), "250 OK\r\n"},
		{"GETCONF DisableNetwork", "250 DisableNetwork=1\r\n"},
	}
}

func cleanupScript(host string) []exchange {
	return []exchange{
		{"DEL_ONION " + host[:56], "250 OK\r\n"},
		{"GETINFO onions/current", "250+onions/current=\r\n.\r\n250 OK\r\n"},
	}
}

func TestControllerGenerateAndMatch(t *testing.T) {
	defer assert.PushTester(t)()
	host := testHost(1)
	script := append(prefixScript(), exchange{
		"ADD_ONION NEW:ED25519-V3 Port=80,127.0.0.1:8080",
		"250-ServiceID=" + host[:56] + "\r\n250-PrivateKey=" + testToken + "\r\n250 OK\r\n",
	})
	script = append(script, cleanupScript(host)...)
	got, token, err := runScript(t, script, "", nil)
	assert.NoError(err)
	assert.Equal(got, host)
	assert.That(bytes.Equal(token, []byte(testToken)))
	defer clear(token)
	for _, expected := range []string{host, testHost(2)} {
		script = append(prefixScript(), exchange{
			"ADD_ONION " + testToken + " Port=80,127.0.0.1:8080",
			"250-ServiceID=" + host[:56] + "\r\n250 OK\r\n",
		})
		script = append(script, cleanupScript(host)...)
		got, key, err := runScript(t, script, expected, token)
		assert.SLen(key, 0)
		if expected == host {
			assert.NoError(err)
			assert.Equal(got, host)
		} else {
			assert.Equal(err, ErrMismatch)
			assert.Equal(got, "")
		}
	}
}

func TestControllerRejectAndSanitize(t *testing.T) {
	defer assert.PushTester(t)()
	var trace bytes.Buffer
	previous := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(previous)
	host := testHost(1)
	for _, reply := range []string{
		"551 " + testToken + "\r\n", "garbage " + testToken + "\r\n",
		"250-ServiceID=" + host[:56] + "\r\n250 PrivateKey=" + testToken + "\r\n",
		"250 OK\n", "250\r\n", "250\tOK\r\n",
		"650 ServiceID=" + host[:56] + "\r\n",
		"250-ServiceID=" + host[:56] + "\r\n250-ServiceID=" + host[:56] + "\r\n250 OK\r\n",
		"250-PrivateKey=" + testToken + "\r\n250-PrivateKey=" + testToken + "\r\n250 OK\r\n",
		"250-Unknown=" + testToken + "\r\n250 OK\r\n",
		"250 OK\r\n", "250-ServiceID=invalid\r\n250 OK\r\n",
		"250-PrivateKey=" + testToken + "\r\n250 OK\r\n",
	} {
		script := append(prefixScript(), exchange{
			"ADD_ONION NEW:ED25519-V3 Port=80,127.0.0.1:8080", reply,
		})
		got, key, err := runScript(t, script, "", nil)
		assert.Error(err)
		assert.Equal(got, "")
		assert.SLen(key, 0)
		assert.ThatNot(strings.Contains(err.Error(), testToken))
	}
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(testToken)))
}

func TestControllerOfflineAndCleanup(t *testing.T) {
	defer assert.PushTester(t)()
	for _, reply := range []string{"250 DisableNetwork=0\r\n", "250 OK\r\n"} {
		script := prefixScript()
		script[1].reply = reply
		_, _, err := runScript(t, script, "", nil)
		assert.Equal(err, ErrOffline)
	}
	host := testHost(1)
	for _, cleanupFailure := range []bool{false, true} {
		script := append(prefixScript(), exchange{
			"ADD_ONION NEW:ED25519-V3 Port=80,127.0.0.1:8080",
			"250-ServiceID=" + host[:56] + "\r\n250 OK\r\n",
		}) // A trustworthy ID but missing key still gets DEL_ONION.
		if cleanupFailure {
			script = append(
				script,
				exchange{"DEL_ONION " + host[:56], "552 failed\r\n"},
			)
		} else {
			script = append(script, cleanupScript(host)...)
		}
		_, key, err := runScript(t, script, "", nil)
		assert.Error(err)
		assert.SLen(key, 0)
		if cleanupFailure {
			assert.Equal(err, ErrCleanup)
		}
	}
}

func TestControllerBoundsTimeoutAndTokens(t *testing.T) {
	defer assert.PushTester(t)()
	for _, token := range [][]byte{
		nil, []byte("ED25519-V3:"), []byte("RSA1024:AAAA"),
		[]byte(testToken + "\r\nDEL_ONION anything"), []byte(testToken + " "),
		[]byte("ED25519-V3:!!!!"), []byte("ED25519-V3:AAAA\x00"),
		[]byte("ED25519-V3:AB=="), bytes.Repeat([]byte{'a'}, 257),
	} {
		assert.Equal(ValidateToken(token), ErrToken)
	}
	try.To(ValidateToken([]byte(testToken)))
	for _, timeout := range []bool{false, true} {
		client, server := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer server.Close()
			_, _ = bufio.NewReader(server).ReadString('\n')
			if !timeout {
				_, _ = io.WriteString(
					server,
					strings.Repeat("x", maxReplyBytes+1),
				)
			}
			_, _ = io.Copy(io.Discard, server)
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		_, key, err := operate(ctx, client, make([]byte, 32), "", nil)
		cancel()
		assert.Error(err)
		assert.SLen(key, 0)
		<-done
	}
}

func TestControllerCleanupCannotSucceed(t *testing.T) {
	defer assert.PushTester(t)()
	host := testHost(1)
	for _, reply := range []string{
		"250-onions/current=" + host[:56] + "\r\n250 OK\r\n",
		"250+onions/current=\r\n" + host[:56] + "\r\n.\r\n250 OK\r\n",
		"250 OK\r\n", "551 failed\r\n",
	} {
		script := append(prefixScript(), exchange{
			"ADD_ONION NEW:ED25519-V3 Port=80,127.0.0.1:8080",
			"250-ServiceID=" + host[:56] + "\r\n250-PrivateKey=" + testToken + "\r\n250 OK\r\n",
		})
		cleanup := cleanupScript(host)
		cleanup[1].reply = reply
		script = append(script, cleanup...)
		got, token, err := runScript(t, script, "", nil)
		assert.Equal(err, ErrCleanup)
		assert.Equal(got, "")
		assert.SLen(token, 0)
	}
}

type closeFailureConn struct{ net.Conn }

func (c closeFailureConn) Close() error {
	_ = c.Conn.Close()
	return errors.New(testToken)
}

func TestControllerCloseFailure(t *testing.T) {
	defer assert.PushTester(t)()
	host := testHost(1)
	script := append(prefixScript(), exchange{
		"ADD_ONION NEW:ED25519-V3 Port=80,127.0.0.1:8080",
		"250-ServiceID=" + host[:56] + "\r\n250-PrivateKey=" + testToken + "\r\n250 OK\r\n",
	})
	script = append(script, cleanupScript(host)...)
	client, server := net.Pipe()
	try.To(server.SetDeadline(time.Now().Add(time.Second)))
	done := make(chan error, 1)
	go func() { done <- serveScript(server, script) }()
	got, token, err := operate(
		t.Context(),
		closeFailureConn{client},
		make([]byte, 32),
		"",
		nil,
	)
	assert.NoError(<-done)
	assert.Equal(err, ErrCleanup)
	assert.Equal(got, "")
	assert.SLen(token, 0)
}

func TestControllerPrivateUnixConnection(t *testing.T) {
	defer assert.PushTester(t)()
	dir := t.TempDir()
	try.To(os.Chmod(dir, 0700))
	c := Client{
		SocketPath: filepath.Join(dir, "control"),
		CookiePath: filepath.Join(dir, "cookie"),
	}
	try.To(os.WriteFile(c.CookiePath, make([]byte, 32), 0600))
	listener := try.To1(net.Listen("unix", c.SocketPath))
	defer listener.Close()
	try.To(os.Chmod(c.SocketPath, 0600))
	host := testHost(1)
	script := append(prefixScript(), exchange{
		"ADD_ONION " + testToken + " Port=80,127.0.0.1:8080",
		"250-ServiceID=" + host[:56] + "\r\n250 OK\r\n",
	})
	script = append(script, cleanupScript(host)...)
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- errors.New("test accept failed")
			return
		}
		done <- serveScript(conn, script)
	}()
	try.To(c.Match(t.Context(), host, []byte(testToken)))
	assert.NoError(<-done)
	try.To(os.Chmod(c.CookiePath, 0644))
	assert.Equal(c.Match(t.Context(), host, []byte(testToken)), ErrControl)
	try.To(os.Chmod(c.CookiePath, 0600))
	try.To(os.WriteFile(c.CookiePath, make([]byte, 33), 0600))
	assert.Equal(c.Match(t.Context(), host, []byte(testToken)), ErrControl)
	assert.Equal(c.Match(t.Context(), host, []byte("unsafe\n")), ErrToken)
	assert.Equal(
		c.Match(t.Context(), "not-an-onion", []byte(testToken)),
		ErrReply,
	)
}
