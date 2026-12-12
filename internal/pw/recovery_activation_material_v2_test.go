package pw

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/nodeidentity"
	"github.com/lainio/ic/internal/torcontrol"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

// Test-only verifier probes Wallet composition and transactions, never actual
// key possession. The explicitly enabled test below uses C Tor for admission
// and readback, through the concrete production development adapter.
type activationProbe struct {
	calls int
	own   []byte
	fail  bool
}

func (v *activationProbe) VerifyActivationMaterial(_ context.Context,
	own, _ []byte,
) error {
	v.calls++
	v.own = bytes.Clone(own)
	if v.fail {
		return errors.New("test matching failure")
	}
	return nil
}

func activationArchive(t *testing.T, w *wallet.Wallet, v *storage.Vault,
	verifier wallet.ActivationMaterialVerifier,
) *wallet.ActivationArchive {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(contactArchive(t, w, v).ActivationMaterial(
		try.To1(vaultstore.New(v)), verifier))
}

func TestRecoveryActivationMaterialEvidenceV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, true)
	try.To1(f.receiveV2(f.responseV2(t)))
	h := captureHistory(t, f, wallet.Requester)
	pair := recoveryContactPair(t, f, h)
	destination := newVault(t)
	w := historyWallet(
		t,
		destination.vault,
		f.root.public,
		f.peer.public,
		h.Role,
	)
	v := &activationProbe{}
	a := activationArchive(t, w, destination.vault, v)
	m := wallet.ActivationMaterial{Token: []byte("ED25519-V3:dGVzdA==")}
	defer clear(m.Token)
	assert.Error(a.PreserveActivationMaterial(t.Context(), m))
	try.To(w.PreserveEstablishedPWHistoryV2(h))
	assert.Error(a.PreserveActivationMaterial(t.Context(), m))
	assert.Equal(v.calls, 0)
	try.To(
		contactArchive(
			t,
			w,
			destination.vault,
		).PreserveRecoveryContactsV2(pair),
	)
	before := recoveryContactWalletState(t, destination.vault)
	f.alice.unchanged(t, func() {
		f.f.unchanged(
			t,
			func() { try.To(a.PreserveActivationMaterial(t.Context(), m)) },
		)
	})
	assert.DeepEqual(v.own, pair.OwnDeclaration)
	assert.DeepEqual(recoveryContactWalletState(t, destination.vault), before)
	destination.lease.remaining.Store(0)
	destination.unchanged(t, func() {
		try.To(a.PreserveActivationMaterial(t.Context(), m))
		got, found := try.To2(a.ReadActivationMaterial(t.Context()))
		assert.That(found)
		assert.That(bytes.Equal(got.Token, m.Token))
		assert.Equal(got.RecoveryStatus(), wallet.RecoveryUnconfirmed)
		clear(got.Token)
	})
	v.fail = true
	got, found, err := a.ReadActivationMaterial(t.Context())
	assert.Equal(err, wallet.ErrCorruptActivationMaterial)
	assert.ThatNot(found)
	assert.SLen(got.Token, 0)
	v.fail = false
	// Signed contacts with swapped owner/peer orientation cannot replace the
	// immutable pair that supplies the expected own declaration.
	bad := pair.Clone()
	bad.OwnDeclaration, bad.PeerDeclaration = bad.PeerDeclaration, bad.OwnDeclaration
	assert.Error(
		contactArchive(t, w, destination.vault).PreserveRecoveryContactsV2(bad),
	)
}

func TestRecoveryActivationMaterialRollbackAndCorruptionV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, false)
	try.To1(f.receiveV2(f.responseV2(t)))
	h := captureHistory(t, f, wallet.Requester)
	pair := recoveryContactPair(t, f, h)
	m := wallet.ActivationMaterial{Token: []byte("ED25519-V3:dGVzdA==")}
	defer clear(m.Token)
	for _, sealFailure := range []bool{true, false} {
		destination := newVault(t)
		w := historyWallet(
			t,
			destination.vault,
			f.root.public,
			f.peer.public,
			h.Role,
		)
		try.To(w.PreserveEstablishedPWHistoryV2(h))
		try.To(
			contactArchive(
				t,
				w,
				destination.vault,
			).PreserveRecoveryContactsV2(pair),
		)
		a := activationArchive(t, w, destination.vault, &activationProbe{})
		if sealFailure {
			destination.lease.remaining.Store(0)
			destination.unchanged(t, func() {
				assert.ErrorIs(
					a.PreserveActivationMaterial(t.Context(), m),
					storage.ErrKeyUsageExhausted,
				)
			})
		} else {
			try.To(a.PreserveActivationMaterial(t.Context(), m))
			putRecord(t, destination.vault, "wallet-activation-material-v1", []byte("own"),
				try.To1(wire.Marshal([]any{1, []byte("malformed")})))
		}
		remaining := destination.lease.remaining.Load()
		destination.reopen(t)
		assert.Equal(destination.lease.remaining.Load(), remaining)
		w = historyWallet(
			t,
			destination.vault,
			f.root.public,
			f.peer.public,
			h.Role,
		)
		a = activationArchive(t, w, destination.vault, &activationProbe{})
		got, found, err := a.ReadActivationMaterial(t.Context())
		if sealFailure {
			assert.NoError(err)
		} else {
			assert.Equal(err, wallet.ErrCorruptActivationMaterial)
		}
		assert.ThatNot(found)
		assert.SLen(got.Token, 0)
		retained, found := try.To2(w.ReadEstablishedPWHistoryV2())
		assert.That(found)
		assert.DeepEqual(retained, h)
		if sealFailure {
			try.To(destination.vault.View(func(tx storage.ReadTx) (err error) {
				defer err2.Handle(&err, nil)
				assert.ThatNot(
					try.To1(
						tx.HasChild([]byte("wallet-activation-material-v1")),
					),
				)
				return nil
			}))
		}
	}
}

type offlineTor struct {
	client  torcontrol.Client
	cmd     *exec.Cmd
	done    chan error
	dir     string
	stopped bool
}

func startOfflineTor(t *testing.T) *offlineTor {
	t.Helper()
	defer assert.PushTester(t)()
	path := try.Out1(exec.LookPath("tor")).Handle(func(error) error {
		return errors.New(
			"real offline Tor blocked: native tor executable missing",
		)
	}).Val1
	versionCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	version := try.Out1(exec.CommandContext(versionCtx, path, "--version").Output()).
		Handle(func(error) error { return errors.New("Tor version probe failed") }).
		Val1
	match := regexp.MustCompile(`(?m)^Tor version ([0-9.]+)`).
		FindSubmatch(version)
	assert.SLen(match, 2)
	t.Logf(
		"C Tor %s; DisableNetwork=1 SocksPort=0 ORPort=0 DirPort=0",
		match[1],
	)
	dir := t.TempDir()
	torrc := filepath.Join(dir, "torrc")
	try.To(os.WriteFile(torrc, nil, 0600))
	try.To(os.Chmod(dir, 0700))
	assert.That(len(filepath.Join(dir, "control")) < 104,
		"private Unix control socket path is too long")
	tor := &offlineTor{
		dir:  dir,
		done: make(chan error, 1),
		client: torcontrol.Client{
			SocketPath: filepath.Join(
				dir,
				"control",
			), CookiePath: filepath.Join(dir, "cookie")},
	}
	t.Cleanup(func() { tor.stop(t) })
	tor.cmd = exec.CommandContext(
		t.Context(),
		path,
		"--defaults-torrc",
		torrc,
		"-f",
		torrc,
		"--DataDirectory",
		filepath.Join(dir, "data"),
		"--ControlSocket",
		tor.client.SocketPath,
		"--CookieAuthentication",
		"1",
		"--CookieAuthFile",
		tor.client.CookiePath,
		"--DisableNetwork",
		"1",
		"--SocksPort",
		"0",
		"--ORPort",
		"0",
		"--DirPort",
		"0",
		"--RunAsDaemon",
		"0",
		"--Log",
		"err file /dev/null",
	)
	tor.cmd.Stdout, tor.cmd.Stderr = io.Discard, io.Discard
	try.Out(tor.cmd.Start()).
		Handle(func(error) error { return errors.New("offline Tor start failed") })
	go func() { tor.done <- tor.cmd.Wait() }()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		_, socketErr := os.Stat(tor.client.SocketPath)
		_, cookieErr := os.Stat(tor.client.CookiePath)
		if socketErr == nil && cookieErr == nil {
			return tor
		}
		select {
		case <-tor.done:
			tor.stopped = true
			try.To(os.RemoveAll(dir))
			t.Fatal("offline Tor exited before control socket was ready")
		case <-deadline.C:
			t.Fatal("offline Tor setup timed out")
		case <-tick.C:
		}
	}
}

func (tor *offlineTor) stop(t *testing.T) {
	t.Helper()
	defer assert.PushTester(t)()
	if tor.stopped {
		return
	}
	tor.stopped = true
	if tor.cmd != nil && tor.cmd.Process != nil {
		_ = tor.cmd.Process.Signal(os.Interrupt)
		select {
		case <-tor.done:
		case <-time.After(3 * time.Second):
			_ = tor.cmd.Process.Kill()
			select {
			case <-tor.done:
			case <-time.After(time.Second):
				t.Error("Tor process could not be reaped")
			}
			t.Error("Tor required forced termination")
		}
	}
	try.To(os.RemoveAll(tor.dir))
	_, err := os.Stat(tor.dir)
	assert.ErrorIs(err, os.ErrNotExist)
}

func realActivationPair(t *testing.T, f *requesterFixture,
	h wallet.EstablishedPWHistoryV2, ownHost, peerHost string,
) wallet.RecoveryContactsV2 {
	t.Helper()
	defer assert.PushTester(t)()
	pair := recoveryContactPair(t, f, h)
	var own, peer SignedRecoveryContactV2
	try.To(wire.UnmarshalCanonical(&own, pair.OwnDeclaration))
	try.To(wire.UnmarshalCanonical(&peer, pair.PeerDeclaration))
	own.Payload.ServiceID, peer.Payload.ServiceID = ownHost, peerHost
	pair.OwnDeclaration = signRecoveryContact(
		t,
		own.Payload,
		f.peer.handle,
		recoveryContactPurposeV2,
	)
	pair.PeerDeclaration = signRecoveryContact(
		t,
		peer.Payload,
		f.local.handle,
		recoveryContactPurposeV2,
	)
	return pair
}

// No original Node, generator, signer or spare activation token escapes this
// loss boundary. Returned evidence contains public declarations/history and
// the preexisting wrapped identity archive solely for byte-preservation checks.
func preserveActivationBeforeLoss(t *testing.T, destination vaultFixture,
) contactLossEvidence {
	t.Helper()
	defer assert.PushTester(t)()
	generator := startOfflineTor(t)
	ownHost, ownToken := try.To2(generator.client.Generate(t.Context()))
	defer clear(ownToken)
	peerHost, peerToken := try.To2(generator.client.Generate(t.Context()))
	defer clear(peerToken)
	assert.ThatNot(bytes.Equal(ownToken, peerToken))
	f := newRequester(t, true)
	try.To1(f.receiveV2(f.responseV2(t)))
	e := contactLossEvidence{
		root:    bytes.Clone(f.root.public),
		local:   bytes.Clone(f.peer.public),
		history: captureHistory(t, f, wallet.Requester),
	}
	e.contacts = realActivationPair(t, f, e.history, ownHost, peerHost)
	w := historyWallet(t, destination.vault, e.root, e.local, e.history.Role)
	try.To(w.PreserveEstablishedPWHistoryV2(e.history))
	try.To(
		contactArchive(
			t,
			w,
			destination.vault,
		).PreserveRecoveryContactsV2(e.contacts),
	)
	unlock := try.To1(os.ReadFile(f.peer.unlock))
	defer clear(unlock)
	e.identity.WrappedRecord = try.To1(nodeidentity.ReadRecoveryMaterial(
		filepath.Join(f.peer.dir, "identity.json"), unlock, e.local))
	identity := try.To1(
		w.IdentityMaterial(try.To1(vaultstore.New(destination.vault)),
			identityRecoveryVerifier{unlock}),
	)
	try.To(identity.PreserveIdentityMaterial(e.identity))
	a := activationArchive(t, w, destination.vault,
		RecoveryActivationVerifierV2{Tor: generator.client})
	before := recoveryContactWalletState(t, destination.vault)
	f.alice.unchanged(t, func() {
		f.f.unchanged(t, func() {
			destination.unchanged(t, func() {
				assert.Error(a.PreserveActivationMaterial(t.Context(),
					wallet.ActivationMaterial{Token: peerToken}))
			})
			try.To(
				a.PreserveActivationMaterial(
					t.Context(),
					wallet.ActivationMaterial{Token: ownToken},
				),
			)
		})
	})
	assert.DeepEqual(recoveryContactWalletState(t, destination.vault), before)
	clear(ownToken)
	clear(peerToken)
	generator.stop(t)
	for _, source := range []*vaultFixture{&f.alice, &f.f} {
		try.To(source.db.Close())
		try.To(os.Remove(source.path))
		_, err := os.Stat(source.path)
		assert.ErrorIs(err, os.ErrNotExist)
		clear(source.lease.secret)
	}
	f.peer.handle, f.local.handle, f.signer.Handle = nil, nil, nil
	t.Log(
		"original Node stores removed; generator reaped and private data removed",
	)
	return e
}

func TestRecoveryActivationMaterialRealTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_REAL_TOR") != "1" {
		t.Skip("explicit offline Tor opt-in required")
	}
	defer assert.PushTester(t)()
	destination := newVault(t)
	e := preserveActivationBeforeLoss(t, destination)
	provider, remaining := destination.lease, destination.lease.remaining.Load()
	destination.reopen(t)
	assert.Equal(destination.lease, provider)
	assert.Equal(destination.lease.remaining.Load(), remaining)
	verifier := startOfflineTor(t)
	w := historyWallet(t, destination.vault, e.root, e.local, e.history.Role)
	a := activationArchive(
		t,
		w,
		destination.vault,
		RecoveryActivationVerifierV2{Tor: verifier.client},
	)
	destination.unchanged(t, func() {
		m, found := try.To2(a.ReadActivationMaterial(t.Context()))
		defer clear(m.Token)
		assert.That(found)
		assert.Equal(m.RecoveryStatus(), wallet.RecoveryUnconfirmed)
		try.To(a.PreserveActivationMaterial(t.Context(), m))
		clear(m.Token)
		again, found := try.To2(a.ReadActivationMaterial(t.Context()))
		defer clear(again.Token)
		assert.That(found)
		try.To(again.Validate())
		history, found := try.To2(w.ReadEstablishedPWHistoryV2())
		assert.That(found)
		assert.DeepEqual(history, e.history)
		contacts, found := try.To2(
			contactArchive(t, w, destination.vault).ReadRecoveryContactsV2(),
		)
		assert.That(found)
		assert.DeepEqual(contacts, e.contacts)
		identity, found := try.To2(
			try.To1(vaultstore.New(destination.vault)).ReadIdentityMaterial(),
		)
		assert.That(found)
		assert.That(
			bytes.Equal(identity.WrappedRecord, e.identity.WrappedRecord),
		)
		state := recoveryContactWalletState(t, destination.vault)
		assert.Equal(len(state), 4) // root plus the earlier three archives.
		assert.Equal(len(state["root"]), 0)
	})
	verifier.stop(t)
	t.Log(
		"fresh offline Tor matched retained own declaration; owning-connection DEL_ONION checks passed",
	)
}
