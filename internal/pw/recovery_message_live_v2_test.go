package pw

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/pw/internal/recoveryhttp"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

func recoveryMessageHTTPRequest(host string, raw []byte) *http.Request {
	r := httptest.NewRequest(
		"POST",
		recoveryhttp.MessagePath,
		bytes.NewReader(raw),
	)
	r.Host = host
	r.Header.Set("Content-Type", recoveryhttp.MediaType)
	return r
}

type lostMessageWriter struct {
	header   http.Header
	status   int
	endpoint *useEndpoint
	envelope []byte
	t        *testing.T
}

func (w *lostMessageWriter) Header() http.Header    { return w.header }
func (w *lostMessageWriter) WriteHeader(status int) { w.status = status }
func (w *lostMessageWriter) Write(raw []byte) (int, error) {
	defer assert.PushTester(w.t)()
	assert.That(
		w.endpoint.d.owner.TryLock(),
		"owner lock spans response writing",
	)
	w.endpoint.d.owner.Unlock()
	record := try.To1(messageComponent(w.t, w.endpoint).Read(w.t.Context()))
	assert.That(bytes.Equal(record.Envelope, w.envelope))
	assert.That(bytes.Equal(record.Receipt, raw))
	return 0, errors.New("synthetic-private-response-write")
}

func TestRecoveryMessageHTTPV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := readyMessagePair(t, wallet.Requester)
	i, r := f.initiator, f.responder
	sender, recipient := messageComponent(t, i), messageComponent(t, r)
	l := try.To1(recoveryhttp.Bind(t.Context()))
	defer l.Close()
	server := try.To1(
		recoveryhttp.NewMessageServer(l, r.u.binding.Hostname, r.u, recipient),
	)
	raw := try.To1(sender.Prepare(t.Context(), recoveryTestText))
	r.d.messageUnchanged(t, func() {
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(
			w,
			recoveryMessageHTTPRequest(i.u.binding.Hostname, []byte("invalid")),
		)
		assert.Equal(w.Code, http.StatusForbidden)
	})
	remaining := r.d.lease.remaining.Load()
	lost := &lostMessageWriter{
		header:   make(http.Header),
		endpoint: r,
		envelope: raw,
		t:        t,
	}
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	server.Handler.ServeHTTP(
		lost,
		recoveryMessageHTTPRequest(i.u.binding.Hostname, raw),
	)
	assert.Equal(lost.status, http.StatusOK)
	assert.Equal(r.d.lease.remaining.Load(), remaining-1)
	assert.SLen(try.To1(sender.Read(t.Context())).Receipt, 0)
	saved := try.To1(recipient.Read(t.Context()))
	again := try.To1(sender.Prepare(t.Context(), recoveryTestText))
	assert.That(bytes.Equal(raw, again))
	w := httptest.NewRecorder()
	r.d.messageUnchanged(
		t,
		func() {
			server.Handler.ServeHTTP(w,
				recoveryMessageHTTPRequest(i.u.binding.Hostname, again))
		},
	)
	assert.Equal(w.Code, http.StatusOK)
	assert.That(bytes.Equal(saved.Receipt, w.Body.Bytes()))
	try.To(sender.ObserveReceipt(t.Context(), w.Body.Bytes()))
	assert.ThatNot(
		bytes.Contains(
			trace.Bytes(),
			[]byte("synthetic-private-response-write"),
		),
	)
	for _, mode := range []string{"deny", "delete"} {
		try.To1(r.security(mode))
		w := httptest.NewRecorder()
		r.d.messageUnchanged(
			t,
			func() {
				server.Handler.ServeHTTP(w,
					recoveryMessageHTTPRequest(i.u.binding.Hostname, raw))
			},
		)
		assert.Equal(w.Code, http.StatusForbidden)
	}
}

// Owner-only public Tor participation and temporary onion publication. There
// is no local fallback. The shared process starter independently gates opt-in.
func TestRecoveryMessageLiveTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_LIVE_TOR") != "1" {
		t.Skip("owner-only live Tor validation; opt-in unset")
	}
	exerciseRecoveryLiveFixture(t, true)
}

func exerciseLiveRecoveryMessage(
	ctx context.Context,
	t *testing.T,
	f *usePair,
	c *recoveryhttp.Client,
) {
	t.Helper()
	defer assert.PushTester(t)()
	i, r := f.initiator, f.responder
	sender, recipient := messageComponent(t, i), messageComponent(t, r)
	frameI, frameR := messageEvidenceFrame(t, i), messageEvidenceFrame(t, r)
	historyI := try.To1(wire.Marshal(try.To1(i.u.Read())))
	historyR := try.To1(wire.Marshal(try.To1(r.u.Read())))
	si, sr := i.d.lease.remaining.Load(), r.d.lease.remaining.Load()
	raw := try.To1(sender.Prepare(ctx, recoveryTestText))
	receipt := try.To1(c.PostMessage(ctx, raw))
	b, _ := try.To2(sender.snapshot())
	try.To(verifyRecoveryReceipt(receipt, recoveryReceiptFor(b, raw)))
	// Deliberately withhold the authentic first result from ObserveReceipt.
	assert.SLen(try.To1(sender.Read(ctx)).Receipt, 0)
	inbox := try.To1(recipient.Read(ctx))
	assert.That(bytes.Equal(inbox.Envelope, raw))
	assert.That(bytes.Equal(inbox.Receipt, receipt))
	assert.Equal(r.d.lease.remaining.Load(), sr-1)
	t.Log(
		"phase=message-first-response-withheld inbox-committed=true sender-ACK=false",
	)
	retry := try.To1(sender.Prepare(ctx, recoveryTestText))
	assert.That(bytes.Equal(retry, raw))
	again := try.To1(c.PostMessage(ctx, retry))
	assert.That(bytes.Equal(again, receipt))
	assert.Equal(r.d.lease.remaining.Load(), sr-1)
	try.To(sender.ObserveReceipt(ctx, again))
	assert.Equal(i.d.lease.remaining.Load(), si-2)
	for _, e := range []*useEndpoint{i, r} {
		reopenMessageEndpoint(ctx, t, e)
		record := try.To1(messageComponent(t, e).Read(ctx))
		assert.That(bytes.Equal(record.Envelope, raw))
		assert.That(bytes.Equal(record.Receipt, receipt))
		e.noLegacy(t)
	}
	assert.That(bytes.Equal(frameI, messageEvidenceFrame(t, i)))
	assert.That(bytes.Equal(frameR, messageEvidenceFrame(t, r)))
	assert.That(
		bytes.Equal(historyI, try.To1(wire.Marshal(try.To1(i.u.Read())))),
	)
	assert.That(
		bytes.Equal(historyR, try.To1(wire.Marshal(try.To1(r.u.Read())))),
	)
	t.Log(
		"phase=message-exact-retry ACK=true duplicate-inbox=false reopen-authenticated=true",
	)
}

// The live drill's reopen keeps the parent's bounded context. The older use
// test helper uses t.Context internally, so it cannot carry this deadline.
func reopenMessageEndpoint(ctx context.Context, t *testing.T, e *useEndpoint) {
	t.Helper()
	defer assert.PushTester(t)()
	selected, standby := e.u.initiatorRole, e.u.standby
	e.u.Close()
	func() {
		e.d.owner.Lock()
		defer e.d.owner.Unlock()
		try.To(e.d.db.Close())
		e.d.db = try.To1(storage.OpenBolt(e.d.path))
		db := e.d.db
		t.Cleanup(func() { assert.NoError(db.Close()) })
		p := e.d.provider
		e.d.vault = try.To1(db.OpenVault(ctx, p.vaultID, p.keyID, p))
		e.p.restore.destination = e.d.vault
	}()
	e.u = try.To1(newRecoveryUseV2(e.p, selected, e.survivor.wrapping, standby))
	t.Cleanup(e.u.Close)
}

// A disposable Unix SOCKS peer exercises the real fixed client and real PW
// handler together. It proves local framing/commit behavior, not Tor reachability.
func TestRecoveryMessageSOCKSResponseLossV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := readyMessagePair(t, wallet.Target)
	i, r := f.initiator, f.responder
	sender, recipient := messageComponent(t, i), messageComponent(t, r)
	backend := try.To1(recoveryhttp.Bind(t.Context()))
	defer backend.Close()
	server := try.To1(
		recoveryhttp.NewMessageServer(
			backend,
			r.u.binding.Hostname,
			r.u,
			recipient,
		),
	)
	dir := t.TempDir()
	try.To(os.Chmod(dir, 0700))
	socket := filepath.Join(dir, "socks")
	listener := try.To1(net.Listen("unix", socket))
	defer listener.Close()
	try.To(os.Chmod(socket, 0600))
	done := make(chan error, 1)
	joined := false
	t.Cleanup(func() {
		_ = listener.Close()
		if joined {
			return
		}
		select {
		case <-done: // Failure-path socket closure is expected; the test already failed.
		case <-time.After(6 * time.Second):
			t.Error("SOCKS test worker did not stop")
		}
	})
	go func() {
		defer err2.Catch(
			func(err error) error { done <- err; return nil },
			func(p any) { panic(p) },
		)
		// Exactly two owner-triggered posts. No implicit transport replay is allowed.
		for attempt := range 2 {
			conn := try.To1(listener.Accept())
			func() {
				defer conn.Close()
				try.To(conn.SetDeadline(time.Now().Add(5 * time.Second)))
				hello := make([]byte, 3)
				try.To1(io.ReadFull(conn, hello))
				assert.That(bytes.Equal(hello, []byte{5, 1, 0}))
				try.To1(conn.Write([]byte{5, 0}))
				prefix := make([]byte, 5)
				try.To1(io.ReadFull(conn, prefix))
				assert.That(bytes.Equal(prefix[:4], []byte{5, 1, 0, 3}))
				target := make([]byte, int(prefix[4])+2)
				try.To1(io.ReadFull(conn, target))
				assert.That(
					string(target[:len(target)-2]) == i.u.binding.Hostname,
				)
				assert.That(bytes.Equal(target[len(target)-2:], []byte{0, 80}))
				try.To1(conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80}))
				request := try.To1(http.ReadRequest(bufio.NewReader(conn)))
				defer request.Body.Close()
				assert.That(request.RequestURI == recoveryhttp.MessagePath)
				result := httptest.NewRecorder()
				server.Handler.ServeHTTP(
					result,
					request.WithContext(t.Context()),
				)
				assert.Equal(result.Code, http.StatusOK)
				if attempt == 1 {
					response := result.Result()
					defer response.Body.Close()
					try.To(response.Write(conn))
				}
				// First response deliberately lost after the durable domain operation.
			}()
		}
		done <- nil
	}()
	c := try.To1(recoveryHTTPClient(i.u, socket))
	defer c.Close()
	raw := try.To1(sender.Prepare(t.Context(), recoveryTestText))
	remaining := r.d.lease.remaining.Load()
	received, err := c.PostMessage(t.Context(), raw)
	assert.ErrorIs(err, recoveryhttp.ErrDelivery)
	assert.SNil(received)
	stored := try.To1(recipient.Read(t.Context()))
	assert.That(bytes.Equal(stored.Envelope, raw))
	assert.Equal(r.d.lease.remaining.Load(), remaining-1)
	assert.SLen(try.To1(sender.Read(t.Context())).Receipt, 0)
	retry := try.To1(sender.Prepare(t.Context(), recoveryTestText))
	assert.That(bytes.Equal(retry, raw))
	r.d.messageUnchanged(
		t,
		func() { received = try.To1(c.PostMessage(t.Context(), retry)) },
	)
	assert.That(bytes.Equal(received, stored.Receipt))
	try.To(sender.ObserveReceipt(t.Context(), received))
	workerErr := <-done
	joined = true
	assert.NoError(workerErr)
	c.Close()
	reopenMessageEndpoint(t.Context(), t, i)
	reopenMessageEndpoint(t.Context(), t, r)
	assert.That(
		bytes.Equal(
			try.To1(messageComponent(t, i).Read(t.Context())).Receipt,
			received,
		),
	)
	assert.That(
		bytes.Equal(
			try.To1(messageComponent(t, r).Read(t.Context())).Envelope,
			raw,
		),
	)
}
