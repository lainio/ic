package recoveryhttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/recoveryuse"
)

func testHost() string {
	raw := bytes.Repeat([]byte{7}, 32)
	sum := sha3.Sum256(append(append([]byte(".onion checksum"), raw...), 3))
	return strings.ToLower(base32.StdEncoding.EncodeToString(
		append(append(raw, sum[:2]...), 3))) + ".onion"
}

// Test-only SOCKS5 peer. Production uses Go's SOCKS implementation exclusively.
// One connection, one domain CONNECT, one HTTP request; errors reach the test.
func proxyOnce(t *testing.T, reply, method string) (string, <-chan error) {
	t.Helper()
	path := Path
	if method == "GET" {
		path = HealthPath
	}
	return proxyOncePath(t, reply, method, path)
}

func proxyOncePath(
	t *testing.T,
	reply, method, route string,
) (string, <-chan error) {
	t.Helper()
	defer assert.PushTester(t)()
	dir := t.TempDir()
	try.To(os.Chmod(dir, 0700))
	path := filepath.Join(dir, "socks")
	l := try.To1(net.Listen("unix", path))
	try.To(os.Chmod(path, 0600))
	t.Cleanup(func() { _ = l.Close() })
	done := make(chan error, 1)
	go func() {
		defer err2.Catch(func(err error) error {
			done <- err
			return nil
		}, func(p any) { panic(p) })
		conn := try.To1(l.Accept())
		defer conn.Close()
		try.To(conn.SetDeadline(time.Now().Add(3 * time.Second)))
		hello := make([]byte, 3)
		try.To1(io.ReadFull(conn, hello))
		assert.That(bytes.Equal(hello, []byte{5, 1, 0}))
		try.To1(conn.Write([]byte{5, 0}))
		prefix := make([]byte, 5)
		try.To1(io.ReadFull(conn, prefix))
		assert.That(bytes.Equal(prefix[:4], []byte{5, 1, 0, 3}))
		target := make([]byte, int(prefix[4])+2)
		try.To1(io.ReadFull(conn, target))
		assert.That(string(target[:len(target)-2]) == testHost())
		assert.That(bytes.Equal(target[len(target)-2:], []byte{0, 80}))
		try.To1(conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80}))
		req := try.To1(http.ReadRequest(bufio.NewReader(conn)))
		defer req.Body.Close()
		assert.That(req.Method == method && req.Host == testHost())
		assert.That(req.RequestURI == route)
		assert.That(req.Header.Get("Content-Type") == MediaType)
		assert.That(req.Header.Get("Cookie") == "" &&
			req.Header.Get("Authorization") == "" &&
			req.Header.Get("Accept-Encoding") == "")
		raw := try.To1(io.ReadAll(req.Body))
		if method == "POST" {
			assert.That(bytes.Equal(raw, []byte{1, 2, 3}))
		} else {
			assert.SLen(raw, 0)
		}
		if reply != "" {
			try.To1(io.WriteString(conn, reply))
		}
		done <- nil
	}()
	return path, done
}

func TestSOCKSExactDestinationAndResponseBounds(t *testing.T) {
	var envHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter,
		*http.Request,
	) {
		envHits.Add(1)
	}))
	defer evil.Close()
	t.Setenv("HTTP_PROXY", evil.URL)
	t.Setenv("ALL_PROXY", evil.URL)
	t.Setenv("HTTPS_PROXY", evil.URL)
	for _, route := range []string{Path, MessagePath} {
		for _, test := range []struct {
			name, response string
			success        bool
		}{
			{"ok", "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\n" +
				"Content-Length: 3\r\n\r\nabc", true},
			{"refused", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", false},
			{"redirect", "HTTP/1.1 307 Temporary Redirect\r\nLocation: " +
				evil.URL + "\r\nContent-Length: 0\r\n\r\n", false},
			{"media", "HTTP/1.1 200 OK\r\n" +
				"Content-Type: application/cbor; charset=utf-8\r\n" +
				"Content-Length: 3\r\n\r\nabc", false},
			{"encoding", "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\n" +
				"Content-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc", false},
			{"oversized", "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\n" +
				"Content-Length: 2049\r\n\r\n", false},
			{"short", "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\n" +
				"Content-Length: 3\r\n\r\na", false},
			{"trailers", "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\n" +
				"Transfer-Encoding: chunked\r\nTrailer: Private\r\n\r\n" +
				"0\r\nPrivate: synthetic-sensitive\r\n\r\n", false},
			{"header bounds", "HTTP/1.1 200 OK\r\nX-Private: " +
				strings.Repeat("x", 5000) + "\r\n\r\n", false},
			{"malformed", "synthetic-sensitive\r\n\r\n", false},
			{"lost response", "", false},
		} {
			t.Run(route+"/"+test.name, func(t *testing.T) {
				defer assert.PushTester(t)()
				socket, done := proxyOncePath(t, test.response, "POST", route)
				c := try.To1(NewClient(testHost(), socket))
				defer c.Close()
				var raw []byte
				var err error
				if route == MessagePath {
					raw, err = c.PostMessage(t.Context(), []byte{1, 2, 3})
				} else {
					raw, err = c.Post(t.Context(), []byte{1, 2, 3})
				}
				if test.success {
					try.To(err)
					assert.That(bytes.Equal(raw, []byte("abc")))
				} else {
					assert.Error(err)
					assert.SNil(raw)
					if test.name == "refused" {
						assert.ErrorIs(err, ErrRefused)
					}
					assert.ThatNot(strings.Contains(err.Error(), "synthetic-sensitive"))
				}
				assert.NoError(<-done)
			})
		}
	}

	if envHits.Load() != 0 {
		t.Fatal("environment proxy was used")
	}
}

func TestMissingSOCKSCannotReachBackend(t *testing.T) {
	defer assert.PushTester(t)()
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter,
		*http.Request,
	) {
		hits.Add(1)
	}))
	defer backend.Close()
	dir := t.TempDir()
	try.To(os.Chmod(dir, 0700))
	socket := filepath.Join(dir, "socks")
	l := try.To1(net.Listen("unix", socket))
	try.To(os.Chmod(socket, 0600))
	c := try.To1(NewClient(testHost(), socket))
	try.To(l.Close())
	defer c.Close()
	_, err := c.Post(t.Context(), []byte{1})
	assert.Error(err)
	_, err = c.PostMessage(t.Context(), []byte{1})
	assert.Error(err)
	assert.Equal(hits.Load(), int32(0))
	_, err = NewClient(strings.TrimPrefix(backend.URL, "http://"), socket)
	assert.Error(err)
	_, err = c.transport.DialContext(t.Context(), "tcp",
		strings.TrimPrefix(backend.URL, "http://"))
	assert.ErrorIs(err, ErrConfiguration)
	for _, host := range []string{"localhost", "127.0.0.1", testHost() + ":80",
		strings.ToUpper(testHost()), "http://" + testHost()} {
		_, err = NewClient(host, socket)
		assert.Error(err)
	}
}

type responderProbe struct {
	calls          int
	fail, panicNow bool
}

func (p *responderProbe) RespondUse(
	_ context.Context,
	raw []byte,
) ([]byte, error) {
	p.calls++
	if p.panicNow {
		panic("synthetic-sensitive")
	}
	if p.fail {
		return nil, errors.New("synthetic-sensitive")
	}
	return bytes.Clone(raw), nil
}

func TestHandlerAdmissionAndPanicPolicy(t *testing.T) {
	defer assert.PushTester(t)()
	l := try.To1(Bind(t.Context()))
	defer l.Close()
	p := &responderProbe{}
	s := try.To1(NewServer(l, testHost(), p))
	for _, mode := range []string{"ok", "method", "host", "query", "alias",
		"media", "oversized", "empty", "encoding", "auth", "refuse"} {
		p.calls = 0
		req := httptest.NewRequest("POST", Path,
			bytes.NewReader([]byte{1, 2, 3}))
		req.Host = testHost()
		req.RequestURI = Path
		req.Header.Set("Content-Type", MediaType)
		switch mode {
		case "method":
			req.Method = "GET"
		case "host":
			req.Host += ":80"
		case "query":
			req.RequestURI += "?x=1"
		case "alias":
			req.RequestURI += "/"
		case "media":
			req.Header.Set("Content-Type", "application/json")
		case "oversized":
			req.ContentLength = recoveryuse.MaxMessageBytes + 1
		case "empty":
			req.ContentLength = 0
		case "encoding":
			req.Header.Set("Content-Encoding", "gzip")
		case "auth":
			req.Header.Set("Authorization", "synthetic-sensitive")
		case "refuse":
			p.fail = true
		}
		w := httptest.NewRecorder()
		s.Handler.ServeHTTP(w, req)
		if mode == "ok" {
			assert.Equal(w.Code, 200)
			assert.Equal(p.calls, 1)
			assert.Equal(w.Header().Get("Content-Length"), "3")
		} else {
			assert.Equal(w.Code, 403)
			assert.Equal(w.Body.Len(), 0)
			if mode != "refuse" {
				assert.Equal(p.calls, 0)
			}
		}
		assert.Equal(w.Header().Get("Cache-Control"), "no-store")
	}
	p.panicNow = true
	req := httptest.NewRequest("POST", Path, bytes.NewReader([]byte{1}))
	req.Host = testHost()
	req.Header.Set("Content-Type", MediaType)
	func() {
		defer func() { assert.That(recover() == http.ErrAbortHandler) }()
		s.Handler.ServeHTTP(httptest.NewRecorder(), req)
	}()
	assert.ErrorIs(<-s.Failures, ErrWorker)
}

func TestDiagnosticsCancellationAndInput(t *testing.T) {
	defer assert.PushTester(t)()
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	socket, done := proxyOnce(t, "synthetic-sensitive\r\n\r\n", "POST")
	c := try.To1(NewClient(testHost(), socket))
	defer c.Close()
	_, err := c.Post(t.Context(), []byte{1, 2, 3})
	assert.Error(err)
	assert.NoError(<-done)
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte("synthetic-sensitive")))
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(testHost())))
	l := try.To1(Bind(t.Context()))
	defer l.Close()
	s := try.To1(NewServer(l, testHost(), &responderProbe{fail: true}))
	r := httptest.NewRequest("POST", Path, bytes.NewReader([]byte{1}))
	r.Host = testHost()
	r.Header.Set("Content-Type", MediaType)
	w := httptest.NewRecorder()
	s.Handler.ServeHTTP(w, r)
	assert.Equal(w.Code, http.StatusForbidden)
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte("synthetic-sensitive")))
	for _, raw := range [][]byte{nil, make([]byte, recoveryuse.MaxMessageBytes+1)} {
		_, err = c.Post(t.Context(), raw)
		assert.ErrorIs(err, ErrInput)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = c.Post(ctx, []byte{1})
	assert.Error(err)
}

func TestSOCKSReadOnlyProbe(t *testing.T) {
	defer assert.PushTester(t)()
	challenge := bytes.Repeat([]byte{4}, 32)
	socket, done := proxyOnce(t, "HTTP/1.1 200 OK\r\n"+
		"Content-Type: application/cbor\r\nContent-Length: 32\r\n\r\n"+
		string(challenge), "GET")
	c := try.To1(NewClient(testHost(), socket))
	defer c.Close()
	try.To(c.Probe(t.Context(), challenge))
	assert.NoError(<-done)
}

func TestServerWorkerPanicAndShutdown(t *testing.T) {
	defer assert.PushTester(t)()
	l := try.To1(Bind(t.Context()))
	defer l.Close()
	s := try.To1(NewServer(l, testHost(), &responderProbe{panicNow: true}))
	defer s.Close()
	done := make(chan error, 1)
	go func() {
		defer err2.Catch(func(err error) error {
			done <- err
			return nil
		}, func(p any) { panic(p) })
		done <- s.Serve(l)
	}()
	req := try.To1(http.NewRequestWithContext(t.Context(), "POST",
		"http://"+l.Addr().String()+Path, bytes.NewReader([]byte{1})))
	req.Host = testHost()
	req.Header.Set("Content-Type", MediaType)
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	response, err := client.Do(req)
	if response != nil {
		defer response.Body.Close()
	}
	assert.Error(err)
	select {
	case err := <-s.Failures:
		assert.ErrorIs(err, ErrWorker)
	case <-time.After(time.Second):
		t.Fatal("panic not reported to supervisor")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	try.To(s.Shutdown(ctx))
	assert.ErrorIs(<-done, http.ErrServerClosed)
}

func TestSOCKSCancellationDuringHandshake(t *testing.T) {
	defer assert.PushTester(t)()
	dir := t.TempDir()
	try.To(os.Chmod(dir, 0700))
	socket := filepath.Join(dir, "socks")
	l := try.To1(net.Listen("unix", socket))
	defer l.Close()
	try.To(os.Chmod(socket, 0600))
	c := try.To1(NewClient(testHost(), socket))
	defer c.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer err2.Catch(func(err error) error {
			done <- err
			return nil
		}, func(p any) { panic(p) })
		_, err := c.Post(ctx, []byte{1})
		done <- err
	}()
	conn := try.To1(l.Accept())
	defer conn.Close()
	cancel()
	select {
	case err := <-done:
		assert.ErrorIs(err, ErrDelivery)
	case <-time.After(time.Second):
		t.Fatal("SOCKS cancellation did not return")
	}
	try.To(conn.SetReadDeadline(time.Now().Add(time.Second)))
	try.To1(io.Copy(io.Discard, conn)) // The canceled handshake must close too.
}

func TestSOCKSPrivateSocketAndParent(t *testing.T) {
	defer assert.PushTester(t)()
	dir := t.TempDir()
	try.To(os.Chmod(dir, 0700))
	socket := filepath.Join(dir, "socks")
	try.To(os.WriteFile(socket, nil, 0600))
	_, err := NewClient(testHost(), socket)
	assert.ErrorIs(err, ErrConfiguration)
	try.To(os.Remove(socket))
	l := try.To1(net.Listen("unix", socket))
	defer l.Close()
	try.To(os.Chmod(socket, 0666))
	_, err = NewClient(testHost(), socket)
	assert.ErrorIs(err, ErrConfiguration)
	try.To(os.Chmod(socket, 0600))
	try.To(os.Chmod(dir, 0755))
	_, err = NewClient(testHost(), socket)
	assert.ErrorIs(err, ErrConfiguration)
}

func (p *responderProbe) Accept(
	ctx context.Context,
	raw []byte,
) ([]byte, error) {
	return p.RespondUse(ctx, raw)
}

func TestMessageRouteAdmission(t *testing.T) {
	defer assert.PushTester(t)()
	l := try.To1(Bind(t.Context()))
	defer l.Close()
	use, message := &responderProbe{}, &responderProbe{}
	for _, configured := range []bool{false, true} {
		s := try.To1(NewServer(l, testHost(), use))
		if configured {
			s = try.To1(NewMessageServer(l, testHost(), use, message))
		}
		for _, mode := range []string{
			"ok", "method", "host", "query", "alias", "media", "oversized",
			"empty", "encoding", "auth", "refuse",
		} {
			message.calls, message.fail = 0, false
			req := httptest.NewRequest(
				"POST",
				MessagePath,
				bytes.NewReader([]byte{1, 2, 3}),
			)
			req.Host = testHost()
			req.Header.Set("Content-Type", MediaType)
			switch mode {
			case "method":
				req.Method = "GET"
			case "host":
				req.Host += ":80"
			case "query":
				req.RequestURI += "?x=1"
			case "alias":
				req.RequestURI += "/"
			case "media":
				req.Header.Set("Content-Type", "text/plain")
			case "oversized":
				req.ContentLength = 2049
			case "empty":
				req.ContentLength = 0
			case "encoding":
				req.Header.Set("Content-Encoding", "gzip")
			case "auth":
				req.Header.Set("Authorization", "synthetic-private-marker")
			case "refuse":
				message.fail = true
			}
			w := httptest.NewRecorder()
			s.Handler.ServeHTTP(w, req)
			assert.Equal(use.calls, 0)
			if configured && mode == "ok" {
				assert.Equal(w.Code, 200)
				assert.Equal(message.calls, 1)
			} else {
				assert.Equal(w.Code, 403)
				assert.Equal(w.Body.Len(), 0)
				if !configured || mode != "refuse" {
					assert.Equal(message.calls, 0)
				}
			}
		}
	}
}
