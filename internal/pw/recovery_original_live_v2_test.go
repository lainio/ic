package pw

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/pw/internal/recoveryhttp"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

// Owner-only disposable public-network acceptance. There is no byte-delivery
// fallback: every successful response and receipt must arrive through SOCKS.
func TestOriginalPeerRecoveryLiveTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_LIVE_TOR") != "1" {
		t.Skip("explicit owner live Tor opt-in required")
	}
	defer assert.PushTester(t)()

	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Minute)
	defer cancel()
	f := restoreOriginalPeer(t, wallet.Requester, true)
	defer f.verifier.stop(t)
	service, _ := startRecoveryLiveTor(ctx, t, false)
	defer service.stop(t)
	clientTor, socket := startRecoveryLiveTor(ctx, t, true)
	defer clientTor.stop(t)
	l := try.To1(recoveryhttp.Bind(ctx))
	defer l.Close()
	r := f.r
	f.standby = try.To1(newLiveStandbyActivationV2(r.p.restore, service.client,
		sha256.Sum256(r.survivor.credential),
		try.To1(netip.ParseAddrPort(l.Addr().String()))))
	defer func() { assert.NoError(f.standby.Close()) }()
	try.To(f.standby.Start(ctx, r.survivor.credential))
	r.u = try.To1(newRecoveryUseV2(r.p, wallet.Requester,
		r.survivor.wrapping, f.standby))
	defer r.u.Close()
	assert.That(f.u.binding.Hostname == r.u.binding.Hostname)

	server := try.To1(recoveryhttp.NewMessageServer(l, r.u.binding.Hostname,
		r.u, messageComponent(t, r)))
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
				try.Out1(w.Write(challenge)).
					Handle(func(error) error { return nil })
				return
			}
			protocol.ServeHTTP(w, req)
		},
	)
	stopServer := serveRecoveryHTTP(t, l, server)
	defer stopServer()
	c := try.To1(recoveryHTTPClient(f.u, socket))
	defer c.Close()
	probeRecoveryReachability(ctx, t, c, challenge, started)

	request0 := try.To1(f.u.SendUse(ctx))
	_, err := c.Post(ctx, request0)
	assert.ErrorIs(err, recoveryhttp.ErrRefused)
	r.state(t, "")
	try.To(r.p.Reauthorize(ctx, r.survivor.credential))
	store := try.To1(vaultstore.New(r.survivor.wallet.vault))
	protectedBefore := try.To1(store.ReadPermissionBaselineState(ctx))
	defer protectedBefore.Clear()
	try.To(r.survivor.wallet.db.Close())
	response0 := try.To1(c.Post(ctx, request0))
	p0 := try.To1(verifyRecoveryUseRequest(request0, f.u.binding))
	try.To(
		verifyRecoveryUseResponse(response0, recoveryUseResponse(p0, request0)),
	)
	try.To(f.u.TimeoutUse(ctx))
	request1 := try.To1(f.u.SendUse(ctx))
	p1 := try.To1(verifyRecoveryUseRequest(request1, f.u.binding))
	assert.ThatNot(bytes.Equal(p0.Nonce, p1.Nonce))
	assert.That(p0.Binding.Hostname == p1.Binding.Hostname)
	assert.Error(f.u.ReceiveUse(ctx, response0))
	try.To(f.u.ReceiveUse(ctx, try.To1(c.Post(ctx, request1))))

	m := try.To1(newRecoveryMessageV2(f.u))
	envelope := try.To1(m.Prepare(ctx, recoveryTestText))
	remaining := r.d.lease.remaining.Load()
	receipt := try.To1(c.PostMessage(ctx, envelope))
	assert.Equal(r.d.lease.remaining.Load(), remaining-1)
	before := try.To1(os.ReadFile(r.d.path))
	originalPeerUnchanged(t, f.original, func() {
		assert.That(
			bytes.Equal(envelope, try.To1(m.Prepare(ctx, recoveryTestText))),
		)
	})
	assert.That(bytes.Equal(receipt, try.To1(c.PostMessage(ctx, envelope))))
	assert.That(bytes.Equal(before, try.To1(os.ReadFile(r.d.path))))
	assert.Equal(r.d.lease.remaining.Load(), remaining-1)
	try.To(m.ObserveReceipt(ctx, receipt))
	originalPeerUnchanged(t, f.original, func() {
		try.To(m.ObserveReceipt(ctx, receipt))
	})
	f.checkFrame(t)

	// Complete cleanup before success; the defers cover premature exits.
	c.Close()
	try.To(f.standby.Close())
	stopServer()
	service.stop(t)
	clientTor.stop(t)
	f.verifier.stop(t)
	f.checkFrame(t)

	r.survivor.wallet.reopen(t)
	store = try.To1(vaultstore.New(r.survivor.wallet.vault))
	after := try.To1(store.ReadPermissionBaselineState(ctx))
	defer after.Clear()

	assert.That(after.Base.Candidate.Equal(protectedBefore.Base.Candidate))
	assert.That(*after.Base.Marker == *protectedBefore.Base.Marker)
	assert.That(after.Record.Equal(*protectedBefore.Record))
	assert.Equal(r.survivor.wallet.lease.remaining.Load(), f.walletRemaining)
	t.Logf("phase=cleanup service-deleted=true children-reaped=true "+
		"directories-removed=true elapsed=%s",
		time.Since(started).Round(time.Second))
}
