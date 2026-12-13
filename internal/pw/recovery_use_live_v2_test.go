package pw

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/policy"
	"github.com/lainio/ic/internal/pw/internal/recoveryhttp"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/internal/torcontrol"
	"github.com/lainio/ic/wallet"
)

func recoveryHTTPRequest(host string, raw []byte) *http.Request {
	r := httptest.NewRequest("POST", recoveryhttp.Path, bytes.NewReader(raw))
	r.Host = host
	r.Header.Set("Content-Type", recoveryhttp.MediaType)
	return r
}

func TestRecoveryUseHTTPV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, wallet.Requester, false)
	i, r := f.initiator, f.responder
	l := try.To1(recoveryhttp.Bind(t.Context()))
	defer l.Close()
	s := try.To1(recoveryhttp.NewServer(l, r.u.binding.Hostname, r.u))
	i.authorize(t)
	request := try.To1(i.u.SendUse(t.Context()))
	w := httptest.NewRecorder()
	r.d.unchanged(t, func() {
		s.Handler.ServeHTTP(
			w,
			recoveryHTTPRequest(i.u.binding.Hostname, request),
		)
	})
	assert.Equal(w.Code, http.StatusForbidden)
	r.state(t, "")
	r.authorize(t)
	r.d.unchanged(t, func() {
		bad := httptest.NewRecorder()
		s.Handler.ServeHTTP(bad, recoveryHTTPRequest(i.u.binding.Hostname,
			[]byte("invalid signed message")))
		assert.Equal(bad.Code, http.StatusForbidden)
	})
	// The failed network write occurs only AFTER the actual Seen commit and
	// outside the owner lock. The initiator remains Await, with no false Ready.
	lost := &lostRecoveryWriter{header: make(http.Header), endpoint: r, t: t}
	s.Handler.ServeHTTP(
		lost,
		recoveryHTTPRequest(i.u.binding.Hostname, request),
	)
	assert.Equal(lost.status, http.StatusOK)
	seen := r.state(t, recoveryuse.Seen)
	i.state(t, recoveryuse.Await)
	try.To(i.u.TimeoutUse(t.Context()))
	request1 := try.To1(i.u.SendUse(t.Context()))
	assert.Error(i.u.ReceiveUse(t.Context(), seen.Response))
	w = httptest.NewRecorder()
	s.Handler.ServeHTTP(w, recoveryHTTPRequest(i.u.binding.Hostname, request1))
	assert.Equal(w.Code, http.StatusOK)
	i.state(t, recoveryuse.Await)
	try.To(i.u.ReceiveUse(t.Context(), w.Body.Bytes()))
	i.state(t, recoveryuse.Ready)
	i.noLegacy(t)
	r.noLegacy(t)
}

type lostRecoveryWriter struct {
	header   http.Header
	status   int
	endpoint *useEndpoint
	t        *testing.T
}

func (w *lostRecoveryWriter) Header() http.Header    { return w.header }
func (w *lostRecoveryWriter) WriteHeader(status int) { w.status = status }
func (w *lostRecoveryWriter) Write([]byte) (int, error) {
	defer assert.PushTester(w.t)()
	assert.That(w.endpoint.d.owner.TryLock(), "owner lock spans HTTP write")
	w.endpoint.d.owner.Unlock()
	w.endpoint.state(w.t, recoveryuse.Seen)
	return 0, errors.New("synthetic private network diagnostic")
}

func TestRecoveryUseHTTPSecurityV2(t *testing.T) {
	for _, mode := range []string{"deny", "delete"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newRecoveryUsePair(t, wallet.Requester, false)
			i, r := f.initiator, f.responder
			i.authorize(t)
			r.authorize(t)
			request := try.To1(i.u.SendUse(t.Context()))
			if mode == "deny" {
				try.To1(policy.DenyLocal(r.d.vault, r.survivor.root,
					r.survivor.local, i.survivor.local))
			} else {
				try.To1(DeleteHeldLocal(r.d.vault, r.survivor.root,
					r.survivor.local))
			}
			l := try.To1(recoveryhttp.Bind(t.Context()))
			defer l.Close()
			s := try.To1(recoveryhttp.NewServer(l, r.u.binding.Hostname, r.u))
			r.d.unchanged(t, func() {
				w := httptest.NewRecorder()
				s.Handler.ServeHTTP(w,
					recoveryHTTPRequest(i.u.binding.Hostname, request))
				assert.Equal(w.Code, http.StatusForbidden)
			})
			i.state(t, recoveryuse.Await)
		})
	}
}

// TestRecoveryUseLiveTorV2 is the ONLY network opt-in. Codex must never run it
// enabled. Explicit opt-in failures fail the test, including unavailable Tor.
func TestRecoveryUseLiveTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_LIVE_TOR") != "1" {
		t.Skip("owner-only live Tor validation; opt-in unset")
	}
	exerciseRecoveryLiveFixture(t, false)
}

// Both owner tests share the exact original-loss, restoration, reachability,
// authorization and bounded cleanup fixture. The opt-in is also checked by
// startRecoveryLiveTor at every live process start.
func exerciseRecoveryLiveFixture(t *testing.T, messages bool) {
	t.Helper()
	defer assert.PushTester(t)()
	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Minute)
	defer cancel()
	t.Log("phase=offline-preservation-and-both-losses")
	f := restoreRecoveryUsePair(t, wallet.Requester, true)
	defer f.verifier.stop(t)
	service, _ := startRecoveryLiveTor(ctx, t, false)
	defer service.stop(t)
	clientTor, socket := startRecoveryLiveTor(ctx, t, true)
	defer clientTor.stop(t)
	l := try.To1(recoveryhttp.Bind(ctx))
	t.Cleanup(func() { _ = l.Close() })
	r := f.responder
	f.standby = try.To1(newLiveStandbyActivationV2(r.p.restore, service.client,
		sha256.Sum256(r.survivor.credential),
		try.To1(netip.ParseAddrPort(l.Addr().String()))))
	t.Cleanup(func() {
		defer assert.PushTester(t)()
		try.To(f.standby.Close())
	})
	defer func() { assert.NoError(f.standby.Close()) }()
	try.To(f.standby.Start(ctx, r.survivor.credential))
	t.Logf(
		"phase=standby-local-presence elapsed=%s",
		time.Since(started).Round(time.Second),
	)
	for _, e := range []*useEndpoint{f.initiator, r} {
		var standby *standbyActivationV2
		if e == r {
			standby = f.standby
		}
		e.u = try.To1(newRecoveryUseV2(e.p, wallet.Requester,
			e.survivor.wrapping, standby))
		t.Cleanup(e.u.Close)
	}
	var server *recoveryhttp.Server
	if messages {
		server = try.To1(recoveryhttp.NewMessageServer(l, r.u.binding.Hostname,
			r.u, messageComponent(t, r)))
	} else {
		server = try.To1(recoveryhttp.NewServer(l, r.u.binding.Hostname, r.u))
	}
	challenge := make([]byte, 32)
	try.To1(rand.Read(challenge))
	protocol := server.Handler
	server.Handler = http.HandlerFunc(
		func(w http.ResponseWriter, req *http.Request) {
			if req.Method == "GET" && req.Host == r.u.binding.Hostname &&
				req.RequestURI == recoveryhttp.HealthPath {
				w.Header().Set("Content-Type", recoveryhttp.MediaType)
				w.Header().Set("Content-Length", "32")
				w.Header().Set("Cache-Control", "no-store")
				try.Out1(w.Write(challenge)).Handle(func(error) error { return nil })
				return
			}
			protocol.ServeHTTP(w, req)
		},
	)
	stopServer := serveRecoveryHTTP(t, l, server)
	defer stopServer()
	c := try.To1(recoveryHTTPClient(f.initiator.u, socket))
	defer c.Close()
	try.To(f.initiator.p.Reauthorize(ctx, f.initiator.survivor.credential))
	probeRecoveryReachability(ctx, t, c, challenge, started)
	exerciseLiveRecoveryUse(ctx, t, f, c, started)
	if messages {
		exerciseLiveRecoveryMessage(ctx, t, f, c)
	}
	// Complete cleanup before reporting success.
	// Deferred cleanup protects premature exits (see beginning)
	c.Close()
	try.To(f.standby.Close())
	stopServer()
	service.stop(t)
	clientTor.stop(t)
	f.verifier.stop(t)
	t.Logf(
		"phase=cleanup service-deleted=true children-reaped=true "+
			"directories-removed=true elapsed=%s",
		time.Since(started).Round(time.Second),
	)
}

func serveRecoveryHTTP(t *testing.T, l net.Listener,
	s *recoveryhttp.Server,
) func() {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		defer err2.Catch(func(error) error {
			done <- recoveryhttp.ErrWorker
			return nil
		}, func(any) { done <- recoveryhttp.ErrWorker })
		err := s.Serve(l)
		if !errors.Is(err, http.ErrServerClosed) {
			try.Out(err).
				Handle(func(error) error { return recoveryhttp.ErrWorker })
		}
		done <- nil
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		defer assert.PushTester(t)()
		// t.Context is canceled before Cleanup, so cleanup needs a fresh bound.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()),
			5*time.Second)
		defer cancel()
		defer s.Close()
		try.Out(s.Shutdown(ctx)).Handle(func(error) error {
			return errors.New("recovery HTTP shutdown failed")
		})
		assert.NoError(<-done)
		select {
		case err := <-s.Failures:
			try.To(err)
		default:
		}
	}
	t.Cleanup(stop)
	return stop
}

func TestRecoveryUseHTTPServerLifecycleV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, wallet.Requester, false)
	l := try.To1(recoveryhttp.Bind(t.Context()))
	s := try.To1(recoveryhttp.NewServer(l, f.responder.u.binding.Hostname,
		f.responder.u))
	stop := serveRecoveryHTTP(t, l, s)
	defer stop()
	f.initiator.authorize(t)
	raw := try.To1(f.initiator.u.SendUse(t.Context()))
	req := try.To1(http.NewRequestWithContext(t.Context(), "POST",
		"http://"+l.Addr().String()+recoveryhttp.Path, bytes.NewReader(raw)))
	req.Host = f.initiator.u.binding.Hostname
	req.Header.Set("Content-Type", recoveryhttp.MediaType)
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	response := try.To1(client.Do(req))
	defer response.Body.Close()
	assert.Equal(response.StatusCode, http.StatusForbidden)
	f.responder.state(t, "")
	stop()
}

func probeRecoveryReachability(ctx context.Context, t *testing.T,
	c *recoveryhttp.Client, challenge []byte, started time.Time,
) {
	t.Helper()
	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	for attempt := 1; ; attempt++ {
		err := c.Probe(probeCtx, challenge)
		if err == nil {
			t.Logf(
				"phase=read-only-reachability probe=%d status=reachable elapsed=%s",
				attempt,
				time.Since(started).Round(time.Second),
			)
			return
		}
		t.Logf(
			"phase=read-only-reachability probe=%d status=unavailable elapsed=%s",
			attempt,
			time.Since(started).Round(time.Second),
		)
		select {
		case <-probeCtx.Done():
			t.Fatal("read-only reachability budget exhausted")
		case <-time.After(5 * time.Second):
		}
	}
}

func exerciseLiveRecoveryUse(ctx context.Context, t *testing.T, f *usePair,
	c *recoveryhttp.Client, started time.Time,
) {
	t.Helper()
	defer assert.PushTester(t)()
	i, r := f.initiator, f.responder
	t.Log("phase=attempt-0-pending-negative-post")
	request0 := try.To1(i.u.SendUse(ctx))
	p0 := try.To1(verifyRecoveryUseRequest(request0, i.u.binding))
	_, err := c.Post(ctx, request0)
	if !errors.Is(err, recoveryhttp.ErrRefused) {
		t.Fatal(
			"phase=attempt-0-pending: expected HTTP refusal; " +
				"transport failure or unexpected success",
		)
	}
	r.state(t, "")
	i.state(t, recoveryuse.Await)
	t.Log("phase=attempt-0-pending status=HTTP-refusal local-no-Seen=true")
	try.To(r.p.Reauthorize(ctx, r.survivor.credential))
	for _, e := range []*useEndpoint{i, r} {
		try.To(e.survivor.wallet.db.Close())
	}
	// One explicitly authorized negative-test redelivery, never automatic retry.
	t.Log("phase=attempt-0-authorized-explicit-delivery")
	response0 := try.To1(c.Post(ctx, request0))
	try.To(verifyRecoveryUseResponse(response0, recoveryUseResponse(p0, request0)))
	seen0 := r.state(t, recoveryuse.Seen)
	assert.That(bytes.Equal(response0, seen0.Response))
	i.state(t, recoveryuse.Await)
	try.To(i.u.TimeoutUse(ctx))
	request1 := try.To1(i.u.SendUse(ctx))
	p1 := try.To1(verifyRecoveryUseRequest(request1, i.u.binding))
	assert.ThatNot(bytes.Equal(p0.Nonce, p1.Nonce))
	assert.That(p0.Binding.Hostname == p1.Binding.Hostname)
	assert.Equal(p1.Attempt, uint8(1))
	for _, stale := range [][]byte{response0, f.preLoss, f.legacy} {
		i.d.unchanged(t, func() { assert.Error(i.u.ReceiveUse(ctx, stale)) })
	}
	t.Log("phase=attempt-1-post delayed-response-rejected=true")
	response1 := try.To1(c.Post(ctx, request1))
	try.To(
		verifyRecoveryUseResponse(response1, recoveryUseResponse(p1, request1)),
	)
	i.state(t, recoveryuse.Await)
	try.To(i.u.ReceiveUse(ctx, response1))
	ready, seen := i.state(t, recoveryuse.Ready), r.state(t, recoveryuse.Seen)
	assert.That(bytes.Equal(ready.Request, seen.Request))
	assert.That(bytes.Equal(ready.Response, seen.Response))
	for _, e := range []*useEndpoint{i, r} {
		e.noLegacy(t)
	}
	t.Logf("phase=attempt-1 status=local-Ready-and-Seen elapsed=%s",
		time.Since(started).Round(time.Second))
}

// Guarded again at the process boundary: an offline selection cannot launch it.
func startRecoveryLiveTor(ctx context.Context, t *testing.T, socks bool) (
	*offlineTor, string,
) {
	t.Helper()
	defer assert.PushTester(t)()
	assert.That(
		os.Getenv("INTRO_TREE_LIVE_TOR") == "1",
		"live Tor opt-in missing",
	)
	path := try.Out1(exec.LookPath("tor")).Handle(func(error) error {
		return errors.New("live Tor setup: native executable unavailable")
	}).Val1
	dir := t.TempDir()
	try.To(os.Chmod(dir, 0700))
	torrc, defaults := filepath.Join(
		dir,
		"torrc",
	), filepath.Join(
		dir,
		"defaults-torrc",
	)
	try.To(os.WriteFile(torrc, nil, 0600))
	try.To(os.WriteFile(defaults, nil, 0600))
	p := &offlineTor{
		dir:  dir,
		done: make(chan error, 1),
		client: torcontrol.Client{
			SocketPath: filepath.Join(
				dir,
				"control",
			), CookiePath: filepath.Join(dir, "cookie")},
	}
	t.Cleanup(func() { p.stop(t) })
	socket, socksPort := "", "0"
	if socks {
		socket = filepath.Join(dir, "socks")
		socksPort = "unix:" + socket + " OnionTrafficOnly"
	}
	assert.That(len(p.client.SocketPath) < 104 && len(socket) < 104,
		"private Tor socket path too long")
	p.cmd = exec.CommandContext(ctx, path, "--defaults-torrc", defaults,
		"-f", torrc, "--DataDirectory", filepath.Join(dir, "data"),
		"--ControlSocket", p.client.SocketPath, "--CookieAuthentication", "1",
		"--CookieAuthFile", p.client.CookiePath, "--DisableNetwork", "0",
		"--SocksPort", socksPort, "--SafeSocks", "1", "--ORPort", "0",
		"--DirPort", "0", "--ClientOnly", "1", "--RunAsDaemon", "0",
		"--Log", "err file /dev/null")
	p.cmd.Stdout, p.cmd.Stderr = io.Discard, io.Discard
	try.Out(p.cmd.Start()).Handle(func(error) error {
		return errors.New("live Tor setup: process start failed")
	})
	go func() {
		defer err2.Catch(func(error) error {
			p.done <- recoveryhttp.ErrWorker
			return nil
		}, func(p any) { panic(p) })
		// Process exit status is supervised by startup/stop, never rendered.
		p.done <- p.cmd.Wait()
	}()
	setup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		_, controlErr := os.Stat(p.client.SocketPath)
		_, cookieErr := os.Stat(p.client.CookiePath)
		var socksErr error
		if socks {
			_, socksErr = os.Stat(socket)
		}
		if controlErr == nil && cookieErr == nil && socksErr == nil {
			t.Logf("phase=live-Tor-local-setup client=%t status=ready", socks)
			return p, socket
		}
		select {
		case <-p.done:
			p.stopped = true
			try.To(os.RemoveAll(dir))
			t.Fatal("live Tor setup: child exited")
		case <-setup.Done():
			t.Fatal("live Tor setup: deadline exceeded")
		case <-tick.C:
		}
	}
}
