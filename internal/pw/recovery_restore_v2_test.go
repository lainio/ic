package pw

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/device"
	"github.com/lainio/ic/internal/nodeidentity"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

// Fresh IDs as well as a fresh secret/accounting: the original fixture IDs
// cannot be reused for replacement provisioning. The inherited finite lease
// never refunds encryption on rollback or replenishes on reopen.
type restoreProvider struct {
	*testLease
	vaultID  storage.VaultID
	keyID    storage.KeyID
	cancel   context.CancelFunc
	cancelAt int64
}

func (p *restoreProvider) Acquire(ctx context.Context, v storage.VaultID,
	k storage.KeyID,
) (_ storage.Lease, err error) {
	defer err2.Handle(&err, nil)
	try.To(ctx.Err())
	if v != p.vaultID || k != p.keyID {
		return nil, storage.ErrProvider
	}
	return p, nil
}

func (p *restoreProvider) ConsumeEncryption() (err error) {
	defer err2.Handle(&err, nil)
	try.To(p.testLease.ConsumeEncryption())
	if p.cancel != nil && p.remaining.Load() == p.cancelAt {
		p.cancel()
	}
	return nil
}

type restoreDestination struct {
	vaultFixture
	provider *restoreProvider
	owner    sync.Mutex
}

func newRestoreDestination(t *testing.T) *restoreDestination {
	t.Helper()
	defer assert.PushTester(t)()
	p := &restoreProvider{testLease: &testLease{secret: make([]byte, 32)}}
	try.To1(rand.Read(p.secret))
	try.To1(rand.Read(p.vaultID[:]))
	try.To1(rand.Read(p.keyID[:]))
	assert.That(p.vaultID != (storage.VaultID{1}))
	assert.That(p.keyID != (storage.KeyID{7}))
	p.remaining.Store(128)
	t.Cleanup(func() { clear(p.secret) })
	d := &restoreDestination{provider: p}
	d.path = filepath.Join(t.TempDir(), "replacement.db")
	d.lease = p.testLease
	d.db = try.To1(storage.OpenBolt(d.path))
	db := d.db
	t.Cleanup(func() { assert.NoError(db.Close()) })
	try.To(d.db.CreateVault(t.Context(), p.vaultID, p.keyID, p))
	d.vault = try.To1(d.db.OpenVault(t.Context(), p.vaultID, p.keyID, p))
	return d
}

func (d *restoreDestination) reopen(t *testing.T) {
	t.Helper()
	defer assert.PushTester(t)()
	d.owner.Lock()
	defer d.owner.Unlock()
	try.To(d.db.Close())
	d.db = try.To1(storage.OpenBolt(d.path))
	db := d.db
	t.Cleanup(func() { assert.NoError(db.Close()) })
	p := d.provider
	d.vault = try.To1(db.OpenVault(t.Context(), p.vaultID, p.keyID, p))
}

func newOwnerRecoveryCredential(t *testing.T) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	credential := make([]byte, 32)
	try.To1(rand.Read(credential))
	t.Cleanup(func() { clear(credential) })
	return credential
}

func restoreAccess(t *testing.T, b *wallet.BaselineRecovery,
	root, local []byte, role wallet.Role, credential []byte,
) *wallet.BaselineRestoreAccess {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(wallet.NewBaselineRestoreAccess(b, root, local, role,
		sha256.Sum256(credential)))
}

func restoreOperation(t *testing.T, d *restoreDestination,
	a *wallet.BaselineRestoreAccess, root, local []byte, role wallet.Role,
) *inactiveBaselineRestoreV2 {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(newInactiveBaselineRestoreV2(a, d.vault, &d.owner,
		root, local, role))
}

func stagedRecovery(t *testing.T, v *storage.Vault) inactiveRecoveryMaterial {
	t.Helper()
	defer assert.PushTester(t)()
	var m inactiveRecoveryMaterial
	try.To(v.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		m = try.To1(readInactiveRecoveryMaterial(tx))
		return nil
	}))
	t.Cleanup(m.clear)
	return m
}

func assertRestoreEmpty(t *testing.T, d *restoreDestination) {
	t.Helper()
	defer assert.PushTester(t)()
	try.To(d.vault.View(func(tx storage.ReadTx) error {
		return requireInactiveDestination(tx)
	}))
}

func assertRestoredBaseline(t *testing.T, d *restoreDestination,
	root, local, wrapping []byte, c wallet.BaselineRecoveryCandidate,
) {
	t.Helper()
	defer assert.PushTester(t)()
	got := try.To1(CaptureEstablishedPWHistoryV2(d.vault, root, local,
		c.History.Role))
	assert.Equal(got.Role, c.History.Role)
	assert.That(bytes.Equal(got.AcceptedRecord, c.History.AcceptedRecord))
	assert.That(bytes.Equal(got.Companion, c.History.Companion))
	original := try.To1(decodeHistoryRecord(c.History.AcceptedRecord))
	try.To(d.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		h := try.To1(readLocalHistoryV2(tx, root, local,
			c.History.Role == wallet.Requester))
		assert.That(h.accepted)
		assert.ThatNot(h.held)
		assert.ThatNot(h.useSeen)
		assert.Equal(h.version, uint8(2))
		assert.That(bytes.Equal(h.request, original.Request))
		assert.That(bytes.Equal(h.response, original.Response))
		assert.Equal(h.firstUse.Version, uint8(0))
		assert.That(h.firstUse.State == "")
		assert.SNil(h.firstUse.Request)
		assert.SNil(h.firstUse.Response)
		return nil
	}))
	var request SignedEstablishmentV2
	try.To(wire.UnmarshalCanonical(&request, original.Request))
	contact, expected := RequesterContactV2, request.Payload.TargetContact
	if c.History.Role == wallet.Target {
		contact, expected = BobContactV2, request.Payload.RequesterContact
	}
	assert.That(try.To1(contact(d.vault, root, local)) == expected)
	m := stagedRecovery(t, d.vault)
	defer m.clear()
	assert.Equal(m.Version, 1)
	assert.That(bytes.Equal(m.Identity, c.Identity.WrappedRecord))
	assert.That(bytes.Equal(m.Own, c.Contacts.OwnDeclaration))
	assert.That(bytes.Equal(m.Peer, c.Contacts.PeerDeclaration))
	assert.That(bytes.Equal(m.Token, c.Activation.Token))
	signer := try.To1(nodeidentity.OpenRecoveryMaterial(m.Identity, wrapping, local))
	challenge := make([]byte, 32)
	try.To1(rand.Read(challenge))
	signature := key.Signature(try.To1(signer.Sign(challenge)))
	assert.That(signature.Verify(local, challenge))
	assert.DeepEqual(try.To1(device.InspectLocal(d.vault, root, local, signer)),
		device.Local{})
	runtime := ContactRuntimeV2{true, aliceServiceOrigin}
	usable := RequesterUsableContactV2
	if c.History.Role == wallet.Target {
		usable = BobUsableContactV2
		runtime = ContactRuntimeV2{true, establishmentEndpoint}
		invitation, found := try.To2(ReadInvitation(d.vault, root, local))
		assert.That(found)
		assert.Equal(invitation.State, InvitationConsumed)
	}
	assert.Equal(try.To1(usable(d.vault, root, local, signer, runtime)), "")
	_, err := CreateOutgoingV2(d.vault, root, local, signer, runtime, "unsent")
	assert.Equal(err, errOutgoing)
	try.To(d.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		count := 0
		try.To(tx.Each(func(k, _ []byte) error {
			count++
			companion := attemptKey
			if c.History.Role == wallet.Target {
				companion = invitationKey
			}
			assert.That(string(k) == acceptedKey || string(k) == companion)
			return nil
		}))
		assert.Equal(count, 2)
		for _, name := range inactiveForbiddenNamespaces {
			if name == inactiveRecoveryNamespace {
				continue
			}
			// Root history records intentionally occupy their two names.
			if name == acceptedKey || name == attemptKey || name == invitationKey {
				continue
			}
			assert.ThatNot(try.To1(tx.HasChild([]byte(name))))
		}
		ns := try.To1(tx.Child([]byte(inactiveRecoveryNamespace)))
		count = 0
		try.To(ns.Each(func(k, raw []byte) error {
			defer clear(raw)
			count++
			assert.Equal(string(k), inactiveRecoveryKey)
			return nil
		}))
		assert.Equal(count, 1)
		return nil
	}))
}

// Both roles have actual v2 acceptance, identity unwrap and signed contact
// authentication. The explicitly named activationProbe is orchestration only.
func TestRestoreBaselineBothRolesV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newBaselineFixture(t, role, nil)
			b := baselineComponent(t, f)
			try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
			credential := newOwnerRecoveryCredential(t)
			assert.ThatNot(bytes.Equal(credential, f.wrappingKey))
			a := restoreAccess(t, b, f.root, f.local, role, credential)
			d := newRestoreDestination(t)
			assert.ThatNot(bytes.Equal(d.lease.secret, f.destination.lease.secret))
			assert.ThatNot(bytes.Equal(d.lease.secret, f.source.alice.lease.secret))
			assert.ThatNot(bytes.Equal(d.lease.secret, f.source.f.lease.secret))
			r := restoreOperation(t, d, a, f.root, f.local, role)
			f.destination.unchanged(t, func() {
				f.source.alice.unchanged(t, func() {
					f.source.f.unchanged(t, func() {
						try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
					})
				})
			})
			assert.Equal(d.lease.remaining.Load(), int64(124))
			d.reopen(t)
			d.unchanged(t, func() {
				assertRestoredBaseline(t, d, f.root, f.local, f.wrappingKey, f.candidate)
			})
			// Even an exact repeat after reopen is forbidden; no merge or repair.
			r = restoreOperation(t, d, a, f.root, f.local, role)
			f.destination.unchanged(t, func() {
				d.unchanged(t, func() {
					assert.Error(r.RestoreInactiveBaselineV2(t.Context(), credential))
				})
			})
		})
	}
}

func TestRestoreBaselineRefusalsV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newBaselineFixture(t, role, nil)
			b := baselineComponent(t, f)
			credential := newOwnerRecoveryCredential(t)
			a := restoreAccess(t, b, f.root, f.local, role, credential)
			d := newRestoreDestination(t) // Remains empty for EVERY refusal.
			r := restoreOperation(t, d, a, f.root, f.local, role)
			refuse := func(op *inactiveBaselineRestoreV2, presented []byte) {
				f.destination.unchanged(t, func() {
					d.unchanged(t, func() {
						assert.Error(op.RestoreInactiveBaselineV2(t.Context(), presented))
					})
				})
				assertRestoreEmpty(t, d)
			}
			// Complete archives without a marker are insufficient.
			refuse(r, credential)
			try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
			otherCredential := newOwnerRecoveryCredential(t)
			oversized := make([]byte, 33)
			copy(oversized, credential)
			defer clear(oversized)
			for _, presented := range [][]byte{nil, credential[:31],
				oversized, otherCredential, f.wrappingKey,
				f.destination.lease.secret, f.local, f.candidate.Activation.Token} {
				refuse(r, presented)
			}
			other := newBaselineFixture(t, role, nil)
			otherBaseline := baselineComponent(t, other)
			try.To1(otherBaseline.ConfirmBaselineRecoveryPoint(t.Context()))
			otherAccess := restoreAccess(t, otherBaseline, other.root, other.local,
				role, otherCredential)
			// An unrelated Wallet is valid independently, but cannot supply this PW.
			other.destination.unchanged(t, func() {
				refuse(restoreOperation(t, d, otherAccess, f.root, f.local, role),
					otherCredential)
			})
			for _, pin := range []struct {
				root, local []byte
				role        wallet.Role
			}{
				{f.local, f.local, role}, {f.root, f.root, role},
				{f.root, f.local, wallet.Requester + wallet.Target - role},
			} {
				refused, err := wallet.NewBaselineRestoreAccess(b, pin.root, pin.local,
					pin.role, sha256.Sum256(credential))
				assert.Error(err)
				assert.Nil(refused)
				refuse(restoreOperation(t, d, a, pin.root, pin.local, pin.role), credential)
			}
			const markerNS = "wallet-confirmed-baseline-v1"
			marker := readRecord(t, f.destination.vault, markerNS, []byte("point-0"))
			defer clear(marker)
			for _, slot := range append(append([][2]string{}, baselineSlots...),
				[2]string{markerNS, "point-0"}) {
				original := readRecord(t, f.destination.vault, slot[0], []byte(slot[1]))
				deleteRecord(t, f.destination.vault, slot[0], []byte(slot[1]))
				refuse(r, credential)
				putRecord(t, f.destination.vault, slot[0], []byte(slot[1]), []byte{0xff})
				refuse(r, credential)
				putRecord(t, f.destination.vault, slot[0], []byte(slot[1]), original)
				clear(original)
			}
			altered := f.candidate.Clone()
			defer altered.Clear()
			changed := make([]byte, len(altered.Identity.WrappedRecord)+1)
			copy(changed, altered.Identity.WrappedRecord)
			changed[len(changed)-1] = '\n'
			clear(altered.Identity.WrappedRecord)
			altered.Identity.WrappedRecord = changed
			putBaselineCandidate(t, f.destination.vault, altered)
			refuse(r, credential) // Valid identity, wrong exact marker binding.
			putBaselineCandidate(t, f.destination.vault, f.candidate)
			mismatched := bytes.Clone(marker)
			mismatched[len(mismatched)-1] ^= 1
			putRecord(t, f.destination.vault, markerNS, []byte("point-0"), mismatched)
			clear(mismatched)
			refuse(r, credential)
			putRecord(t, f.destination.vault, markerNS, []byte("point-0"), marker)

			for _, damage := range []string{"identity", "activation"} {
				broken := f
				if damage == "identity" {
					broken.wrappingKey = make([]byte, 32)
				} else {
					broken.activation = RecoveryActivationVerifierV2{}
				}
				badAccess := restoreAccess(t, baselineComponent(t, broken), f.root,
					f.local, role, credential)
				refuse(restoreOperation(t, d, badAccess, f.root, f.local, role), credential)
			}
			try.To(f.destination.db.Close())
			d.unchanged(t, func() {
				assert.ErrorIs(r.RestoreInactiveBaselineV2(t.Context(), credential),
					storage.ErrClosed)
			})
			assertRestoreEmpty(t, d)
		})
	}
}

func TestRestoreBaselineDestinationRefusalV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	b := baselineComponent(t, f)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	credential := newOwnerRecoveryCredential(t)
	a := restoreAccess(t, b, f.root, f.local, wallet.Requester, credential)
	for _, name := range append(append([]string{}, inactiveForbiddenNamespaces...),
		"unrelated-root") {
		for _, kind := range []string{"empty", "corrupt", "namespace"} {
			if name == "unrelated-root" && kind == "namespace" {
				continue // Arbitrary child freshness is explicitly NOT asserted.
			}
			t.Run(name+"/"+kind, func(t *testing.T) {
				defer assert.PushTester(t)()
				d := newRestoreDestination(t)
				try.To(d.vault.Update(func(tx storage.WriteTx) (err error) {
					defer err2.Handle(&err, nil)
					if kind == "namespace" {
						try.To1(tx.EnsureChild([]byte(name)))
						return nil
					}
					var raw []byte
					if kind == "corrupt" {
						raw = []byte{0xff}
					}
					return tx.Put([]byte(name), raw)
				}))
				for range 2 {
					r := restoreOperation(t, d, a, f.root, f.local, wallet.Requester)
					f.destination.unchanged(t, func() {
						d.unchanged(t, func() {
							assert.Error(r.RestoreInactiveBaselineV2(t.Context(), credential))
						})
					})
					d.reopen(t)
				}
			})
		}
	}
	// Genuine canonical orphaned history is also occupied, even an exact match.
	h := f.candidate.History
	for name, raw := range map[string][]byte{
		acceptedKey: h.AcceptedRecord, attemptKey: h.Companion,
	} {
		d := newRestoreDestination(t)
		try.To(d.vault.Update(func(tx storage.WriteTx) error {
			return tx.Put([]byte(name), raw)
		}))
		r := restoreOperation(t, d, a, f.root, f.local, h.Role)
		d.unchanged(t, func() {
			assert.Error(r.RestoreInactiveBaselineV2(t.Context(), credential))
		})
	}
}

func TestRestoreBaselineRollbackAndCancellationV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newBaselineFixture(t, role, nil)
			b := baselineComponent(t, f)
			try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
			credential := newOwnerRecoveryCredential(t)
			a := restoreAccess(t, b, f.root, f.local, role, credential)
			for _, mode := range []string{"staging failure", "cancel before read",
				"cancel after history", "cancel before commit"} {
				t.Run(mode, func(t *testing.T) {
					defer assert.PushTester(t)()
					d := newRestoreDestination(t)
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					spent := int64(0)
					switch mode {
					case "staging failure":
						d.lease.remaining.Store(2) // Both history Puts succeed, staging fails.
						spent = 2
					case "cancel before read":
						cancel()
					case "cancel after history":
						d.provider.cancel = cancel
						d.provider.cancelAt = d.lease.remaining.Load() - 2
						// Cancellation before callback success must roll back even when the
						// final staging seal has already spent another encryption.
						spent = 3
					case "cancel before commit":
						d.provider.cancel = cancel
						d.provider.cancelAt = d.lease.remaining.Load() - 3
						spent = 3
					}
					before := try.To1(os.ReadFile(d.path))
					remaining := d.lease.remaining.Load()
					r := restoreOperation(t, d, a, f.root, f.local, role)
					f.destination.unchanged(t, func() {
						err := r.RestoreInactiveBaselineV2(ctx, credential)
						if mode == "staging failure" {
							assert.ErrorIs(err, storage.ErrKeyUsageExhausted)
						} else {
							assert.ErrorIs(err, context.Canceled)
						}
					})
					assert.That(bytes.Equal(try.To1(os.ReadFile(d.path)), before))
					assert.Equal(d.lease.remaining.Load(), remaining-spent)
					assertRestoreEmpty(t, d)
					d.reopen(t)
					assert.Equal(d.lease.remaining.Load(), remaining-spent)
					assertRestoreEmpty(t, d)
				})
			}
		})
	}
}

func TestRestoreBaselineConcurrentV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	b := baselineComponent(t, f)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	credential := newOwnerRecoveryCredential(t)
	a := restoreAccess(t, b, f.root, f.local, wallet.Requester, credential)
	d := newRestoreDestination(t)
	// Different operation objects share the destination's owner boundary.
	first := restoreOperation(t, d, a, f.root, f.local, wallet.Requester)
	second := restoreOperation(t, d, a, f.root, f.local, wallet.Requester)
	f.destination.unchanged(t, func() {
		var workers sync.WaitGroup
		results := make(chan error, 8)
		for i := range 8 {
			workers.Go(func() {
				// Report expected errors to the test goroutine. Unexpected panics remain
				// fatal; they must never be swallowed by a void worker boundary.
				defer err2.Catch(func(err error) error {
					results <- err
					return nil
				}, func(p any) { panic(p) })
				r := first
				if i%2 == 1 {
					r = second
				}
				try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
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
				assert.ErrorIs(err, errInactiveBaseline)
			}
		}
		assert.Equal(winners, 1)
	})
	assert.Equal(d.lease.remaining.Load(), int64(124))
	d.reopen(t)
	assertRestoredBaseline(t, d, f.root, f.local, f.wrappingKey, f.candidate)
}

func TestRestoreBaselineMaterialEncodingV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	good := inactiveRecoveryMaterial{Version: 1,
		Identity: f.candidate.Identity.WrappedRecord,
		Own:      f.candidate.Contacts.OwnDeclaration,
		Peer:     f.candidate.Contacts.PeerDeclaration,
		Token:    f.candidate.Activation.Token}
	raw := try.To1(wire.Marshal(good))
	defer clear(raw)
	for _, mutate := range []func(*inactiveRecoveryMaterial){
		func(m *inactiveRecoveryMaterial) { m.Version++ },
		func(m *inactiveRecoveryMaterial) { m.Identity = nil },
		func(m *inactiveRecoveryMaterial) {
			m.Identity = make([]byte, wallet.MaxIdentityMaterialBytes+1)
		},
		func(m *inactiveRecoveryMaterial) { m.Own = nil },
		func(m *inactiveRecoveryMaterial) { m.Peer = nil },
		func(m *inactiveRecoveryMaterial) { m.Token = []byte("invalid") },
	} {
		bad := good
		mutate(&bad)
		encoded := try.To1(wire.Marshal(bad))
		got, err := decodeInactiveRecoveryMaterial(encoded)
		clear(encoded)
		assert.Equal(err, errInactiveBaseline)
		assert.SNil(got.Identity)
		assert.SNil(got.Token)
	}
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	secret := []byte("synthetic-private-diagnostic-value")
	malformed := try.To1(wire.Marshal([]any{1, secret, secret, secret,
		string(secret)}))
	defer clear(malformed)
	for _, bad := range [][]byte{nil, {0xff}, append(bytes.Clone(raw), 0),
		append([]byte{0x98, 5}, raw[1:]...),
		make([]byte, maxInactiveRecoveryBytes+1), malformed} {
		got, err := decodeInactiveRecoveryMaterial(bad)
		clear(bad)
		assert.Equal(err, errInactiveBaseline)
		assert.SNil(got.Identity)
		assert.SNil(got.Token)
	}
	assert.ThatNot(bytes.Contains(trace.Bytes(), secret))
}

func TestRestoreBaselineRealTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_REAL_TOR") != "1" {
		t.Skip("explicit offline Tor opt-in required")
	}
	defer assert.PushTester(t)()
	// Independent owner credential exists BEFORE loss and is never archived.
	credential := newOwnerRecoveryCredential(t)
	source, root, local, wrapping := baselineBeforeLoss(t, true)
	defer clear(wrapping)
	assert.ThatNot(bytes.Equal(credential, wrapping))
	provider, remaining := source.lease, source.lease.remaining.Load()
	source.reopen(t)
	assert.Equal(source.lease, provider)
	assert.Equal(source.lease.remaining.Load(), remaining)
	verifier := startOfflineTor(t)
	w := historyWallet(t, source.vault, root, local, wallet.Requester)
	b := try.To1(w.BaselineRecoveryPoint(try.To1(vaultstore.New(source.vault)),
		identityRecoveryVerifier{wrapping}, RecoveryContactsVerifierV2{},
		RecoveryActivationVerifierV2{Tor: verifier.client}))
	a := restoreAccess(t, b, root, local, wallet.Requester, credential)
	d := newRestoreDestination(t)
	assert.ThatNot(bytes.Equal(d.lease.secret, source.lease.secret))
	assert.ThatNot(bytes.Equal(d.lease.secret, wrapping))
	r := restoreOperation(t, d, a, root, local, wallet.Requester)
	source.unchanged(t, func() {
		try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
		d.reopen(t)
		// Only after installation, read the Wallet for comparison. These bytes
		// never supply restoration inputs, and the marker revalidation ties them
		// to the exact confirmed pre-loss material checked by baselineBeforeLoss.
		confirmed := try.To1(a.ReleaseConfirmedBaseline(t.Context(), credential))
		defer confirmed.Clear()
		d.unchanged(t, func() {
			assertRestoredBaseline(t, d, root, local, wrapping, confirmed)
			m := stagedRecovery(t, d.vault)
			defer m.clear()
			// This Match and the signer's fresh challenge use only reopened staged
			// material plus the independent wrapping key, never a spare signer/token.
			try.To((RecoveryActivationVerifierV2{Tor: verifier.client}).
				VerifyActivationMaterial(t.Context(), m.Own, m.Token))
		})
	})
	verifier.stop(t)
	// Offline/unavailable designated verifier cannot authorize a fresh target.
	empty := newRestoreDestination(t)
	r = restoreOperation(t, empty, a, root, local, wallet.Requester)
	source.unchanged(t, func() {
		empty.unchanged(t, func() {
			assert.Error(r.RestoreInactiveBaselineV2(t.Context(), credential))
		})
	})
	assertRestoreEmpty(t, empty)
	t.Log("Wallet-only authorized restore reopened inactive; " +
		"staged signer and Tor key verified")
}

func TestRestoreBaselinePeerWalletV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	// The actual peer from the SAME establishment independently retains its own
	// history/identity/declarations. Activation remains an explicit test probe.
	peer := baselineFixture{source: f.source, destination: newVault(t),
		root: bytes.Clone(f.root), local: bytes.Clone(f.source.local.public),
		activation: &activationProbe{}}
	peer.candidate.History = captureHistory(t, f.source, wallet.Target)
	peer.candidate.Contacts = wallet.RecoveryContactsV2{
		OwnDeclaration:  bytes.Clone(f.candidate.Contacts.PeerDeclaration),
		PeerDeclaration: bytes.Clone(f.candidate.Contacts.OwnDeclaration)}
	peer.candidate.Activation = f.candidate.Activation.Clone()
	peer.wrappingKey = try.To1(os.ReadFile(f.source.local.unlock))
	defer clear(peer.wrappingKey)
	peer.candidate.Identity.WrappedRecord = try.To1(nodeidentity.ReadRecoveryMaterial(
		filepath.Join(f.source.local.dir, "identity.json"), peer.wrappingKey,
		peer.local))
	defer peer.candidate.Clear()
	w := historyWallet(t, peer.destination.vault, peer.root, peer.local,
		wallet.Target)
	s := try.To1(vaultstore.New(peer.destination.vault))
	try.To(w.PreserveEstablishedPWHistoryV2(peer.candidate.History))
	try.To(try.To1(w.IdentityMaterial(s, identityRecoveryVerifier{peer.wrappingKey})).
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
	f.destination.unchanged(t, func() {
		peer.destination.unchanged(t, func() {
			d.unchanged(t, func() {
				own := try.To1(peerAccess.ReleaseConfirmedBaseline(t.Context(),
					peerCredential))
				defer own.Clear()
				assert.That(own.Equal(peer.candidate))
				assert.ErrorIs(r.RestoreInactiveBaselineV2(t.Context(), peerCredential),
					wallet.ErrRestoreAuthorization)
				wrongSource := restoreOperation(t, d, peerAccess, f.root, f.local,
					wallet.Requester)
				assert.Error(wrongSource.RestoreInactiveBaselineV2(t.Context(),
					peerCredential))
			})
		})
	})
	assertRestoreEmpty(t, d)
}
