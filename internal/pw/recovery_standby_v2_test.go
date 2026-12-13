package pw

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

func TestStandbyActivationLiveCompositionV2(t *testing.T) {
	for _, mode := range []string{"pending", "applied", "deleted"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newBaselineFixture(t, wallet.Requester, nil)
			credential := newOwnerRecoveryCredential(t)
			a := confirmedPermissionAccess(t, f, credential)
			d := newRestoreDestination(t)
			p := permissionRecoveryOperation(t, d, a, f.root, f.local,
				wallet.Requester)
			try.To(p.Restore(t.Context(), credential))
			probe := newStandbyServiceProbe(t, f.candidate)
			backend := netip.MustParseAddrPort("127.0.0.1:23456")
			s := try.To1(newLiveStandbyActivationV2(p.restore, probe.client,
				sha256.Sum256(credential), backend))
			defer func() { assert.NoError(s.Close()) }()
			if mode == "applied" {
				try.To(p.Reauthorize(t.Context(), credential))
			} else if mode == "deleted" {
				try.To1(DeleteHeldLocal(d.vault, f.root, f.local))
			}
			f.destination.unchanged(t, func() {
				d.unchanged(t, func() {
					assert.Error(
						s.Start(t.Context(), newOwnerRecoveryCredential(t)),
					)
					err := s.Start(t.Context(), credential)
					if mode == "pending" {
						assert.ErrorIs(err, torcontrol.ErrLive)
					} else {
						assert.Error(err)
					}
				})
			})
			assert.Equal(probe.imports.Load(), int64(0))
			assert.Nil(s.service)
			_, err := newLiveStandbyActivationV2(
				p.restore,
				probe.client,
				sha256.Sum256(
					credential,
				),
				netip.MustParseAddrPort("0.0.0.0:80"),
			)
			assert.Error(err)
		})
	}
}

// Explicit orchestration probe only; actual key possession/lifetime evidence
// comes exclusively from TestStandbyActivationRealTorV2 below.
type standbyServiceProbe struct {
	client         torcontrol.Client
	imports, stops atomic.Int64
	mu             sync.Mutex
	conn           net.Conn
	entered        chan struct{}
	release        chan struct{}
	closing        bool
}

func newStandbyServiceProbe(t *testing.T, c wallet.BaselineRecoveryCandidate,
) *standbyServiceProbe {
	t.Helper()
	defer assert.PushTester(t)()
	var own SignedRecoveryContactV2
	try.To(wire.UnmarshalCanonical(&own, c.Contacts.OwnDeclaration))
	host := own.Payload.ServiceID
	token := bytes.Clone(c.Activation.Token)
	dir := t.TempDir()
	try.To(os.Chmod(dir, 0700))
	p := &standbyServiceProbe{client: torcontrol.Client{
		SocketPath: filepath.Join(dir, "control"),
		CookiePath: filepath.Join(dir, "cookie")}}
	try.To(os.WriteFile(p.client.CookiePath, make([]byte, 32), 0600))
	l := try.To1(net.Listen("unix", p.client.SocketPath))
	try.To(os.Chmod(p.client.SocketPath, 0600))
	done := make(chan error, 1)
	t.Cleanup(func() {
		defer assert.PushTester(t)()
		defer clear(token)
		p.mu.Lock()
		p.closing = true
		assert.NoError(l.Close())
		if p.conn != nil {
			_ = p.conn.Close()
		}
		p.mu.Unlock()
		assert.NoError(<-done)
	})
	go func() {
		defer err2.Catch(func(err error) error {
			done <- err
			return nil
		}, func(p any) { panic(p) })
		for {
			conn, err := l.Accept()
			if errors.Is(err, net.ErrClosed) {
				done <- nil
				return
			}
			try.To(err)
			p.mu.Lock()
			p.conn = conn
			p.mu.Unlock()
			try.To(p.serve(conn, host, token))
		}
	}()
	return p
}

func (p *standbyServiceProbe) serve(conn net.Conn, host string,
	token []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(e error) error {
		p.mu.Lock()
		closing := p.closing
		p.mu.Unlock()
		if closing && errors.Is(e, net.ErrClosed) {
			return nil // Explicit fixture teardown may win the peer EOF race.
		}
		return e
	})
	defer conn.Close()
	try.To(conn.SetDeadline(time.Now().Add(20 * time.Second)))
	reader := bufio.NewReader(conn)
	active := false
	for {
		line, readErr := reader.ReadString('\n')
		if readErr == io.EOF {
			return nil
		}
		try.To(readErr)
		var reply string
		switch {
		case line == "AUTHENTICATE "+strings.Repeat("0", 64)+"\r\n":
			reply = "250 OK\r\n"
		case line == "GETCONF DisableNetwork\r\n":
			reply = "250 DisableNetwork=1\r\n"
		case strings.HasPrefix(line, "ADD_ONION "):
			assert.That(line == "ADD_ONION "+string(token)+
				" Port=80,127.0.0.1:8080\r\n", "probe import mismatch")
			assert.ThatNot(active, "probe duplicate import")
			active = true
			p.imports.Add(1)
			p.mu.Lock()
			entered, release := p.entered, p.release
			p.mu.Unlock()
			if entered != nil {
				close(entered)
				<-release
			}
			reply = "250-ServiceID=" + host[:56] + "\r\n250 OK\r\n"
		case line == "GETINFO onions/current\r\n":
			reply = "250+onions/current=\r\n"
			if active {
				reply += host[:56] + "\r\n"
			}
			reply += ".\r\n250 OK\r\n"
		case line == "DEL_ONION "+host[:56]+"\r\n":
			assert.That(active, "probe deletion without service")
			active = false
			p.stops.Add(1)
			reply = "250 OK\r\n"
		default:
			return errors.New("unexpected standby probe command")
		}
		try.To1(io.WriteString(conn, reply))
	}
}

func standbyOperation(t *testing.T, r *inactiveBaselineRestoreV2,
	client torcontrol.Client, credential []byte,
) *standbyActivationV2 {
	t.Helper()
	defer assert.PushTester(t)()
	s := try.To1(newStandbyActivationV2(r, client, sha256.Sum256(credential)))
	t.Cleanup(func() {
		defer assert.PushTester(t)()
		assert.NoError(s.Close())
	})
	return s
}

func TestStandbyActivationBothRolesV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newBaselineFixture(t, role, nil)
			b := baselineComponent(t, f)
			try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
			credential := newOwnerRecoveryCredential(t)
			a := restoreAccess(t, b, f.root, f.local, role, credential)
			d := newRestoreDestination(t)
			r := restoreOperation(t, d, a, f.root, f.local, role)
			try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
			p := newStandbyServiceProbe(t, f.candidate)
			s := standbyOperation(t, r, p.client, credential)
			f.destination.unchanged(t, func() {
				d.unchanged(t, func() {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					try.To(s.Start(ctx, credential))
					cancel()
					try.To(s.Observe(t.Context()))
					handle := s.service
					assert.Error(s.Start(t.Context(), credential))
					assert.Equal(s.Stop(nil), wallet.ErrRestoreAuthorization)
					assert.Equal(s.service, handle)
					try.To(s.Observe(t.Context()))
					assertRestoredBaseline(t, d, f.root, f.local, f.wrappingKey,
						f.candidate)
					try.To(s.Stop(credential))
					try.To(s.Stop(credential))
					assert.Nil(s.service)
					assert.Error(s.Observe(t.Context()))
					try.To(s.Close())
					assert.Error(s.Start(t.Context(), credential))
				})
			})
			assert.Equal(p.imports.Load(), int64(1))
			assert.Equal(p.stops.Load(), int64(1))
			d.reopen(t)
			assertRestoredBaseline(t, d, f.root, f.local, f.wrappingKey,
				f.candidate)
		})
	}
}

func TestStandbyActivationRefusalsV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	b := baselineComponent(t, f)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	credential := newOwnerRecoveryCredential(t)
	a := restoreAccess(t, b, f.root, f.local, wallet.Requester, credential)
	d := newRestoreDestination(t)
	r := restoreOperation(t, d, a, f.root, f.local, wallet.Requester)
	try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
	p := newStandbyServiceProbe(t, f.candidate)
	s := standbyOperation(t, r, p.client, credential)
	refuse := func(op *standbyActivationV2, presented []byte) {
		f.destination.unchanged(t, func() {
			d.unchanged(t, func() {
				assert.Error(op.Start(t.Context(), presented))
			})
		})
		assert.Nil(op.service)
		assert.Equal(p.imports.Load(), int64(0))
	}
	for _, presented := range [][]byte{nil, credential[:31], make([]byte, 33),
		newOwnerRecoveryCredential(t), f.wrappingKey, f.candidate.Activation.Token} {
		refuse(s, presented)
	}
	for _, pin := range []struct {
		root, local []byte
		role        wallet.Role
	}{
		{f.local, f.local, wallet.Requester},
		{f.root, f.root, wallet.Requester},
		{f.root, f.local, wallet.Target},
	} {
		wrong := restoreOperation(t, d, a, pin.root, pin.local, pin.role)
		refuse(standbyOperation(t, wrong, p.client, credential), credential)
	}
	const markerNS = "wallet-confirmed-baseline-v1"
	marker := readRecord(t, f.destination.vault, markerNS, []byte("point-0"))
	defer clear(marker)
	deleteRecord(t, f.destination.vault, markerNS, []byte("point-0"))
	refuse(s, credential)
	putRecord(t, f.destination.vault, markerNS, []byte("point-0"), marker)
	raw := readRecord(t, d.vault, inactiveRecoveryNamespace,
		[]byte(inactiveRecoveryKey))
	defer clear(raw)
	deleteRecord(t, d.vault, inactiveRecoveryNamespace, []byte(inactiveRecoveryKey))
	refuse(s, credential)
	putRecord(t, d.vault, inactiveRecoveryNamespace, []byte(inactiveRecoveryKey),
		[]byte{0xff})
	refuse(s, credential)
	for _, field := range []string{"identity", "own", "peer", "token"} {
		m := try.To1(decodeInactiveRecoveryMaterial(raw))
		switch field {
		case "identity":
			m.Identity = append(m.Identity, '\n') // Valid but different wrapping.
		case "own":
			m.Own = bytes.Clone(m.Peer)
		case "peer":
			m.Peer = bytes.Clone(m.Own)
		case "token":
			clear(m.Token)
			m.Token = []byte("ED25519-V3:cGVlci1rZXk=")
		}
		changed := try.To1(wire.Marshal(m))
		m.clear()
		putRecord(t, d.vault, inactiveRecoveryNamespace, []byte(inactiveRecoveryKey),
			changed)
		clear(changed)
		refuse(s, credential)
	}
	putRecord(t, d.vault, inactiveRecoveryNamespace, []byte(inactiveRecoveryKey), raw)
	for name, original := range map[string][]byte{
		acceptedKey: f.candidate.History.AcceptedRecord,
		attemptKey:  f.candidate.History.Companion,
	} {
		try.To(d.vault.Update(func(tx storage.WriteTx) error {
			return tx.Delete([]byte(name))
		}))
		refuse(s, credential)
		try.To(d.vault.Update(func(tx storage.WriteTx) error {
			return tx.Put([]byte(name), []byte{0xff})
		}))
		refuse(s, credential)
		try.To(d.vault.Update(func(tx storage.WriteTx) error {
			return tx.Put([]byte(name), original)
		}))
	}
	other := newBaselineFixture(t, wallet.Requester, nil)
	otherBaseline := baselineComponent(t, other)
	try.To1(otherBaseline.ConfirmBaselineRecoveryPoint(t.Context()))
	otherCredential := newOwnerRecoveryCredential(t)
	otherAccess := restoreAccess(t, otherBaseline, other.root, other.local,
		wallet.Requester, otherCredential)
	other.destination.unchanged(t, func() {
		wrong := restoreOperation(t, d, otherAccess, f.root, f.local, wallet.Requester)
		refuse(standbyOperation(t, wrong, p.client, otherCredential), otherCredential)
	})
	// Unavailable source, with an otherwise exact restored destination.
	try.To(f.destination.db.Close())
	d.unchanged(t, func() { assert.Error(s.Start(t.Context(), credential)) })
	assert.Equal(p.imports.Load(), int64(0))
}

func TestStandbyActivationConcurrentV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	b := baselineComponent(t, f)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	credential := newOwnerRecoveryCredential(t)
	a := restoreAccess(t, b, f.root, f.local, wallet.Requester, credential)
	d := newRestoreDestination(t)
	r := restoreOperation(t, d, a, f.root, f.local, wallet.Requester)
	try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
	p := newStandbyServiceProbe(t, f.candidate)
	s := standbyOperation(t, r, p.client, credential)
	f.destination.unchanged(t, func() {
		d.unchanged(t, func() {
			for _, stopping := range []bool{false, true} {
				results := make(chan error, 8)
				var workers sync.WaitGroup
				for range 8 {
					workers.Go(func() {
						defer err2.Catch(func(err error) error {
							results <- err
							return nil
						}, func(p any) { panic(p) })
						if stopping {
							try.To(s.Stop(credential))
						} else {
							try.To(s.Start(t.Context(), credential))
						}
						results <- nil
					})
				}
				workers.Wait()
				close(results)
				winners := 0
				for err := range results {
					if err == nil {
						winners++
					} else {
						assert.Equal(err, errStandbyActivation)
					}
				}
				if stopping {
					assert.Equal(winners, 8)
				} else {
					assert.Equal(winners, 1)
					try.To(s.Observe(t.Context()))
				}
			}
		})
	})
	assert.Equal(p.imports.Load(), int64(1))
	assert.Equal(p.stops.Load(), int64(1))
}

func TestStandbyActivationOwnerBoundaryAndShutdownV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	b := baselineComponent(t, f)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	credential := newOwnerRecoveryCredential(t)
	a := restoreAccess(t, b, f.root, f.local, wallet.Requester, credential)
	d := newRestoreDestination(t)
	r := restoreOperation(t, d, a, f.root, f.local, wallet.Requester)
	try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
	p := newStandbyServiceProbe(t, f.candidate)
	s := standbyOperation(t, r, p.client, credential)
	entered, release := make(chan struct{}), make(chan struct{})
	p.mu.Lock()
	p.entered, p.release = entered, release
	p.mu.Unlock()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	t.Cleanup(unblock)
	started, stopped := make(chan error, 1), make(chan error, 1)
	f.destination.unchanged(t, func() {
		d.unchanged(t, func() {
			go func() {
				defer err2.Catch(func(err error) error {
					started <- err
					return nil
				}, func(p any) { panic(p) })
				try.To(s.Start(t.Context(), credential))
				started <- nil
			}()
			<-entered
			if d.owner.TryLock() {
				d.owner.Unlock()
				t.Fatal("start released the shared owner boundary before handoff")
			}
			go func() {
				defer err2.Catch(func(err error) error {
					stopped <- err
					return nil
				}, func(p any) { panic(p) })
				// Component shutdown must wait for start, then release its handle.
				try.To(s.Close())
				stopped <- nil
			}()
			unblock()
			assert.NoError(<-started)
			assert.NoError(<-stopped)
			assert.Nil(s.service)
			assert.Error(s.Observe(t.Context()))
			assert.Error(s.Start(t.Context(), credential))
			try.To(s.Close())
		})
	})
	assert.Equal(p.imports.Load(), int64(1))
	assert.Equal(p.stops.Load(), int64(1))
}

func TestStandbyActivationConfigurationV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	b := baselineComponent(t, f)
	credential := newOwnerRecoveryCredential(t)
	a := restoreAccess(t, b, f.root, f.local, wallet.Requester, credential)
	d := newRestoreDestination(t)
	r := restoreOperation(t, d, a, f.root, f.local, wallet.Requester)
	p := newStandbyServiceProbe(t, f.candidate)
	for _, binding := range []*inactiveBaselineRestoreV2{nil, {},
		{destination: r.destination, owner: r.owner}} {
		s, err := newStandbyActivationV2(binding, p.client, sha256.Sum256(credential))
		assert.Equal(err, errStandbyActivation)
		assert.Nil(s)
	}
	s, err := newStandbyActivationV2(r, torcontrol.Client{},
		sha256.Sum256(credential))
	assert.Equal(err, errStandbyActivation)
	assert.Nil(s)
	s, err = newStandbyActivationV2(r, p.client, [sha256.Size]byte{})
	assert.Equal(err, errStandbyActivation)
	assert.Nil(s)
	s = standbyOperation(t, r, p.client, credential)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assert.Equal(s.Start(ctx, credential), context.Canceled)
	assert.Equal(p.imports.Load(), int64(0))
}

func TestStandbyActivationPeerWalletV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	peer := baselineFixture{source: f.source, destination: newVault(t),
		root: bytes.Clone(f.root), local: bytes.Clone(f.source.local.public),
		activation: &activationProbe{}}
	peer.candidate.History = captureHistory(t, f.source, wallet.Target)
	peer.candidate.Contacts = wallet.RecoveryContactsV2{
		OwnDeclaration:  bytes.Clone(f.candidate.Contacts.PeerDeclaration),
		PeerDeclaration: bytes.Clone(f.candidate.Contacts.OwnDeclaration)}
	// This separate opaque key is only a probe input, never possession evidence.
	peer.candidate.Activation.Token = []byte("ED25519-V3:cGVlci1rZXk=")
	peer.wrappingKey = try.To1(os.ReadFile(f.source.local.unlock))
	defer clear(peer.wrappingKey)
	peer.candidate.Identity.WrappedRecord = try.To1(nodeidentity.ReadRecoveryMaterial(
		filepath.Join(f.source.local.dir, "identity.json"), peer.wrappingKey,
		peer.local))
	defer peer.candidate.Clear()
	w := historyWallet(t, peer.destination.vault, peer.root, peer.local,
		wallet.Target)
	store := try.To1(vaultstore.New(peer.destination.vault))
	try.To(w.PreserveEstablishedPWHistoryV2(peer.candidate.History))
	try.To(try.To1(w.IdentityMaterial(store,
		identityRecoveryVerifier{peer.wrappingKey})).
		PreserveIdentityMaterial(peer.candidate.Identity))
	try.To(contactArchive(t, w, peer.destination.vault).
		PreserveRecoveryContactsV2(peer.candidate.Contacts))
	try.To(activationArchive(t, w, peer.destination.vault, peer.activation).
		PreserveActivationMaterial(t.Context(), peer.candidate.Activation))
	b, peerBaseline := baselineComponent(t, f), baselineComponent(t, peer)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	try.To1(peerBaseline.ConfirmBaselineRecoveryPoint(t.Context()))
	credential, peerCredential := newOwnerRecoveryCredential(t),
		newOwnerRecoveryCredential(t)
	a := restoreAccess(t, b, f.root, f.local, wallet.Requester, credential)
	peerAccess := restoreAccess(t, peerBaseline, peer.root, peer.local,
		wallet.Target, peerCredential)
	d := newRestoreDestination(t)
	r := restoreOperation(t, d, a, f.root, f.local, wallet.Requester)
	try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
	p := newStandbyServiceProbe(t, f.candidate)
	s := standbyOperation(t, r, p.client, credential)
	wrong := standbyOperation(t, restoreOperation(t, d, peerAccess,
		f.root, f.local, wallet.Requester), p.client, peerCredential)
	f.destination.unchanged(t, func() {
		peer.destination.unchanged(t, func() {
			d.unchanged(t, func() {
				assert.Equal(s.Start(t.Context(), peerCredential),
					wallet.ErrRestoreAuthorization)
				assert.Error(wrong.Start(t.Context(), peerCredential))
			})
		})
	})
	m := stagedRecovery(t, d.vault)
	defer m.clear()
	clear(m.Token)
	m.Token = bytes.Clone(peer.candidate.Activation.Token)
	raw := try.To1(wire.Marshal(m))
	defer clear(raw)
	putRecord(t, d.vault, inactiveRecoveryNamespace, []byte(inactiveRecoveryKey), raw)
	f.destination.unchanged(t, func() {
		d.unchanged(t, func() { assert.Error(s.Start(t.Context(), credential)) })
	})
	assert.Equal(p.imports.Load(), int64(0))
	assert.Nil(s.service)
	assert.Nil(wrong.service)
}

func TestStandbyActivationRealTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_REAL_TOR") != "1" {
		t.Skip("explicit offline Tor opt-in required")
	}
	defer assert.PushTester(t)()
	credential := newOwnerRecoveryCredential(t)
	source, root, local, wrapping := baselineBeforeLoss(t, true)
	defer clear(wrapping)
	source.reopen(t)
	verifier := startOfflineTor(t)
	w := historyWallet(t, source.vault, root, local, wallet.Requester)
	b := try.To1(w.BaselineRecoveryPoint(try.To1(vaultstore.New(source.vault)),
		identityRecoveryVerifier{wrapping}, RecoveryContactsVerifierV2{},
		RecoveryActivationVerifierV2{Tor: verifier.client}))
	a := restoreAccess(t, b, root, local, wallet.Requester, credential)
	d := newRestoreDestination(t)
	r := restoreOperation(t, d, a, root, local, wallet.Requester)
	source.unchanged(t, func() {
		try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
	})
	d.reopen(t)
	r = restoreOperation(t, d, a, root, local, wallet.Requester)
	serviceTor := startOfflineTor(t)
	assert.That(serviceTor.dir != verifier.dir)
	s := standbyOperation(t, r, serviceTor.client, credential)
	source.unchanged(t, func() {
		d.unchanged(t, func() {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			try.To(s.Start(ctx, credential))
			cancel()
			// Fresh owning-connection GETINFO after Start AND request cancellation.
			try.To(s.Observe(t.Context()))
			// Comparison material is obtained after activation, never a spare key
			// input. Wallet validation uses the separate verifier process.
			confirmed := try.To1(a.ReleaseConfirmedBaseline(t.Context(), credential))
			defer confirmed.Clear()
			assertRestoredBaseline(t, d, root, local, wrapping, confirmed)
			try.To(s.Observe(t.Context()))
			assert.Error(s.Start(t.Context(), credential))
			handle := s.service
			assert.Equal(s.Stop(nil), wallet.ErrRestoreAuthorization)
			assert.Equal(s.service, handle)
			verifier.stop(t)
			_, err := a.ReleaseConfirmedBaseline(t.Context(), credential)
			assert.Error(err)
			try.To(s.Observe(t.Context()))
			// DEL_ONION + empty owning list must succeed before connection close.
			try.To(s.Stop(credential))
			assert.Nil(s.service)
			assert.Error(s.Observe(t.Context()))
			assert.Error(handle.Observe(t.Context()))
			try.To(s.Stop(credential))
			// No handle remains, so this refusal specifically needs the Wallet.
			assert.Error(s.Start(t.Context(), credential))
			assert.Nil(s.service)
			assertRestoredBaseline(t, d, root, local, wrapping, confirmed)
		})
	})
	try.To(s.Close())
	serviceTor.stop(t)
	d.reopen(t)
	s = standbyOperation(t, restoreOperation(t, d, a, root, local,
		wallet.Requester), serviceTor.client, credential)
	assert.Nil(s.service)
	assert.Error(s.Observe(t.Context()))
	t.Log("actual offline service retained after Start and cancellation; " +
		"Wallet-independent stop verified removal; Tor children reaped")
}
