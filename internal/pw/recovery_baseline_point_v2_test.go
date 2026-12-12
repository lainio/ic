package pw

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/nodeidentity"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

type baselineFixture struct {
	source                              *requesterFixture
	destination                         vaultFixture
	root, local, wrappingKey, peerToken []byte
	candidate                           wallet.BaselineRecoveryCandidate
	activation                          wallet.ActivationMaterialVerifier
}

func newBaselineFixture(t *testing.T, role wallet.Role,
	tor *offlineTor,
) baselineFixture {
	t.Helper()
	defer assert.PushTester(t)()
	f := newRequester(t, true)
	try.To1(f.receiveV2(f.responseV2(t)))
	_, local := historySource(f, role)
	b := baselineFixture{source: f, destination: newVault(t),
		root: bytes.Clone(f.root.public), local: bytes.Clone(local),
		activation: &activationProbe{}}
	b.candidate.History = captureHistory(t, f, role)
	b.candidate.Contacts = recoveryContactPair(t, f, b.candidate.History)
	b.candidate.Activation.Token = []byte("ED25519-V3:dGVzdA==")
	identity := f.peer
	if role == wallet.Target {
		identity = f.local
	}
	b.wrappingKey = try.To1(os.ReadFile(identity.unlock))
	b.candidate.Identity.WrappedRecord = try.To1(nodeidentity.ReadRecoveryMaterial(
		filepath.Join(identity.dir, "identity.json"), b.wrappingKey, b.local))
	if tor != nil {
		assert.Equal(role, wallet.Requester)
		ownHost, ownToken := try.To2(tor.client.Generate(t.Context()))
		peerHost, peerToken := try.To2(tor.client.Generate(t.Context()))
		clear(b.candidate.Activation.Token)
		b.candidate.Activation.Token, b.peerToken = ownToken, peerToken
		b.candidate.Contacts = realActivationPair(t, f, b.candidate.History,
			ownHost, peerHost)
		b.activation = RecoveryActivationVerifierV2{Tor: tor.client}
	}
	t.Cleanup(b.candidate.Clear)
	t.Cleanup(func() { clear(b.wrappingKey); clear(b.peerToken) })
	w := historyWallet(t, b.destination.vault, b.root, b.local, role)
	s := try.To1(vaultstore.New(b.destination.vault))
	try.To(w.PreserveEstablishedPWHistoryV2(b.candidate.History))
	try.To(try.To1(w.IdentityMaterial(s, identityRecoveryVerifier{b.wrappingKey})).
		PreserveIdentityMaterial(b.candidate.Identity))
	try.To(contactArchive(t, w, b.destination.vault).
		PreserveRecoveryContactsV2(b.candidate.Contacts))
	try.To(activationArchive(t, w, b.destination.vault, b.activation).
		PreserveActivationMaterial(t.Context(), b.candidate.Activation))
	return b
}

func baselineComponent(t *testing.T, f baselineFixture) *wallet.BaselineRecovery {
	t.Helper()
	defer assert.PushTester(t)()
	w := historyWallet(t, f.destination.vault, f.root, f.local,
		f.candidate.History.Role)
	return try.To1(w.BaselineRecoveryPoint(
		try.To1(vaultstore.New(f.destination.vault)),
		identityRecoveryVerifier{f.wrappingKey}, RecoveryContactsVerifierV2{},
		f.activation))
}

// Test-only overwrites model occupied storage faults, never admission APIs.
func putBaselineCandidate(t *testing.T, v *storage.Vault,
	c wallet.BaselineRecoveryCandidate,
) {
	t.Helper()
	defer assert.PushTester(t)()
	for i, value := range []any{
		[]any{1, c.History.Role, c.History.AcceptedRecord, c.History.Companion},
		[]any{1, c.Identity.WrappedRecord},
		[]any{1, c.Contacts.OwnDeclaration, c.Contacts.PeerDeclaration},
		[]any{1, c.Activation.Token},
	} {
		raw := try.To1(wire.Marshal(value))
		putRecord(t, v, baselineSlots[i][0], []byte(baselineSlots[i][1]), raw)
		clear(raw)
	}
}

var baselineSlots = [][2]string{
	{"wallet-established-pw-history-v2", "history"},
	{"wallet-identity-material-v1", "identity"},
	{"wallet-recovery-contacts-v1", "contacts"},
	{"wallet-activation-material-v1", "own"},
}

func baselineRefused(t *testing.T, f baselineFixture, confirmed bool) {
	t.Helper()
	defer assert.PushTester(t)()
	b := baselineComponent(t, f)
	f.destination.unchanged(t, func() {
		got, err := b.ConfirmBaselineRecoveryPoint(t.Context())
		assert.Error(err)
		assert.Equal(got, wallet.ConfirmedBaselineRecoveryPoint{})
		got, found, err := b.ReadConfirmedBaselineRecoveryPoint(t.Context())
		if confirmed {
			assert.Error(err)
		}
		assert.ThatNot(found)
		assert.Equal(got, wallet.ConfirmedBaselineRecoveryPoint{})
	})
}

// Both roles use real establishment, history signatures, nodeidentity unwrap
// and signed contacts. The activation probe covers orchestration only; this
// test is not Tor possession or complete-profile evidence.
func TestBaselinePointEvidenceV2(t *testing.T) {
	defer assert.PushTester(t)()
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		f := newBaselineFixture(t, role, nil)
		b := baselineComponent(t, f)
		f.destination.unchanged(t, func() {
			got, found := try.To2(b.ReadConfirmedBaselineRecoveryPoint(t.Context()))
			assert.ThatNot(found)
			assert.Equal(got, wallet.ConfirmedBaselineRecoveryPoint{})
		})
		f.source.alice.unchanged(t, func() {
			f.source.f.unchanged(t, func() {
				try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
			})
		})
		baselineInvalidPinsAndKeys(t, f, true)
		baselineOccupiedFaults(t, f)
	}
}

func baselineInvalidPinsAndKeys(t *testing.T, f baselineFixture, confirmed bool) {
	t.Helper()
	defer assert.PushTester(t)()
	for _, mutate := range []func(*baselineFixture){
		func(b *baselineFixture) { b.root = bytes.Repeat([]byte{9}, len(b.root)) },
		func(b *baselineFixture) { b.local = b.root },
		func(b *baselineFixture) {
			b.candidate.History.Role = wallet.Target
			if f.candidate.History.Role == wallet.Target {
				b.candidate.History.Role = wallet.Requester
			}
		},
		func(b *baselineFixture) { b.wrappingKey = make([]byte, 32) },
		func(b *baselineFixture) { b.wrappingKey = nil },
		func(b *baselineFixture) { b.activation = RecoveryActivationVerifierV2{} },
	} {
		bad := f
		mutate(&bad)
		baselineRefused(t, bad, confirmed)
	}
}

func baselineOccupiedFaults(t *testing.T, f baselineFixture) {
	t.Helper()
	defer assert.PushTester(t)()
	for _, slot := range baselineSlots {
		original := readRecord(t, f.destination.vault, slot[0], []byte(slot[1]))
		deleteRecord(t, f.destination.vault, slot[0], []byte(slot[1]))
		baselineRefused(t, f, true)
		putRecord(t, f.destination.vault, slot[0], []byte(slot[1]), []byte{0xff})
		baselineRefused(t, f, true)
		putRecord(t, f.destination.vault, slot[0], []byte(slot[1]), original)
		clear(original)
	}
	// An independently usable wrapped-record variant is still different bytes.
	other := f.candidate.Clone()
	defer other.Clear()
	other.Identity.WrappedRecord = append(other.Identity.WrappedRecord, '\n')
	try.To((identityRecoveryVerifier{f.wrappingKey}).VerifyIdentityMaterial(
		f.local, other.Identity.WrappedRecord))
	putBaselineCandidate(t, f.destination.vault, other)
	baselineRefused(t, f, true)
	other.History = changedArchive(t, f.source, f.candidate.History, "different valid")
	other.Contacts = recoveryContactPair(t, f.source, other.History)
	try.To((RecoveryContactsVerifierV2{}).VerifyRecoveryContactsV2(f.root, f.local,
		other.History.Role, other.History, other.Contacts))
	putBaselineCandidate(t, f.destination.vault, other)
	baselineRefused(t, f, true)
	putBaselineCandidate(t, f.destination.vault, f.candidate)
	state := try.To1(try.To1(vaultstore.New(f.destination.vault)).
		ReadBaselineRecoveryState(t.Context()))
	defer state.Candidate.Clear()
	assert.That(state.Candidate.Equal(f.candidate))
}

// Revalidation faults before any marker exercise the actual crypto verifiers.
func baselineUnconfirmedFaults(t *testing.T, f baselineFixture) {
	t.Helper()
	defer assert.PushTester(t)()
	baselineInvalidPinsAndKeys(t, f, false)
	for _, slot := range baselineSlots {
		original := readRecord(t, f.destination.vault, slot[0], []byte(slot[1]))
		deleteRecord(t, f.destination.vault, slot[0], []byte(slot[1]))
		baselineRefused(t, f, false)
		putRecord(t, f.destination.vault, slot[0], []byte(slot[1]), original)
		clear(original)
	}
	for _, mutate := range []func(*wallet.BaselineRecoveryCandidate){
		func(c *wallet.BaselineRecoveryCandidate) { c.History.AcceptedRecord[0] ^= 1 },
		func(c *wallet.BaselineRecoveryCandidate) { c.History.Companion[0] ^= 1 },
		func(c *wallet.BaselineRecoveryCandidate) { c.History.Role = wallet.Target },
		func(c *wallet.BaselineRecoveryCandidate) { c.Identity.WrappedRecord[0] ^= 1 },
		func(c *wallet.BaselineRecoveryCandidate) {
			c.Contacts.OwnDeclaration[len(c.Contacts.OwnDeclaration)-1] ^= 1
		},
		func(c *wallet.BaselineRecoveryCandidate) {
			c.Contacts.PeerDeclaration[len(c.Contacts.PeerDeclaration)-1] ^= 1
		},
		func(c *wallet.BaselineRecoveryCandidate) {
			c.Contacts.OwnDeclaration, c.Contacts.PeerDeclaration =
				c.Contacts.PeerDeclaration, c.Contacts.OwnDeclaration
		},
		func(c *wallet.BaselineRecoveryCandidate) {
			clear(c.Activation.Token)
			c.Activation.Token = bytes.Clone(f.peerToken)
		},
	} {
		bad := f.candidate.Clone()
		mutate(&bad)
		putBaselineCandidate(t, f.destination.vault, bad)
		baselineRefused(t, f, false)
		bad.Clear()
	}
	putBaselineCandidate(t, f.destination.vault, f.candidate)
}

type baselineRecheckPort struct {
	read, destination *vaultstore.Store
	beforePublish     func()
}

func (s baselineRecheckPort) ReadBaselineRecoveryState(ctx context.Context) (
	_ wallet.BaselineRecoveryState, err error,
) {
	defer err2.Handle(&err, nil)
	return try.To1(s.read.ReadBaselineRecoveryState(ctx)), nil
}

func (s baselineRecheckPort) PublishBaselineRecoveryPoint(ctx context.Context,
	c wallet.BaselineRecoveryCandidate, m wallet.BaselineRecoveryMarker,
) (err error) {
	defer err2.Handle(&err, nil)
	if s.beforePublish != nil {
		s.beforePublish()
	}
	try.To(s.destination.PublishBaselineRecoveryPoint(ctx, c, m))
	return nil
}

func TestBaselinePointDestinationRecheckV2(t *testing.T) {
	defer assert.PushTester(t)()
	for _, mode := range []string{"changed", "different-vault", "canceled"} {
		f := newBaselineFixture(t, wallet.Requester, nil)
		s := try.To1(vaultstore.New(f.destination.vault))
		port := baselineRecheckPort{read: s, destination: s}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		other := f.candidate.Clone()
		other.Identity.WrappedRecord = append(other.Identity.WrappedRecord, '\n')
		defer other.Clear()
		try.To((identityRecoveryVerifier{f.wrappingKey}).VerifyIdentityMaterial(
			f.local, other.Identity.WrappedRecord))
		switch mode {
		case "changed":
			port.beforePublish = func() {
				putBaselineCandidate(t, f.destination.vault, other)
			}
		case "different-vault":
			otherVault := newVault(t)
			putBaselineCandidate(t, otherVault.vault, other)
			port.read = try.To1(vaultstore.New(otherVault.vault))
		case "canceled":
			port.beforePublish = cancel
		}
		w := historyWallet(t, f.destination.vault, f.root, f.local, wallet.Requester)
		b := try.To1(w.BaselineRecoveryPoint(port,
			identityRecoveryVerifier{f.wrappingKey}, RecoveryContactsVerifierV2{},
			f.activation))
		_, err := b.ConfirmBaselineRecoveryPoint(ctx)
		assert.Error(err)
		state := try.To1(s.ReadBaselineRecoveryState(t.Context()))
		assert.Nil(state.Marker)
		state.Candidate.Clear()
	}
}

// The only extra private input escaping loss is the independent wrapping key.
// No Node, original signer, candidate bytes or generator escapes this function.
func baselineBeforeLoss(t *testing.T, confirmBefore bool) (
	vaultFixture, []byte, []byte, []byte,
) {
	t.Helper()
	defer assert.PushTester(t)()
	generator := startOfflineTor(t)
	f := newBaselineFixture(t, wallet.Requester, generator)
	baselineUnconfirmedFaults(t, f)
	b := baselineComponent(t, f)
	_, found := try.To2(b.ReadConfirmedBaselineRecoveryPoint(t.Context()))
	assert.ThatNot(found)
	if confirmBefore {
		f.source.alice.unchanged(t, func() {
			f.source.f.unchanged(t, func() {
				got := try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
				assert.Equal(got.Status, wallet.RecoveryConfirmedBaseline)
			})
		})
		baselineOccupiedFaults(t, f)
	}
	state := try.To1(try.To1(vaultstore.New(f.destination.vault)).
		ReadBaselineRecoveryState(t.Context()))
	assert.That(state.Candidate.Equal(f.candidate))
	state.Candidate.Clear()
	f.candidate.Clear()
	clear(f.peerToken)
	generator.stop(t)
	for _, source := range []*vaultFixture{&f.source.alice, &f.source.f} {
		try.To(source.db.Close())
		try.To(os.Remove(source.path))
		_, err := os.Stat(source.path)
		assert.ErrorIs(err, os.ErrNotExist)
		clear(source.lease.secret)
	}
	for _, identity := range []*savedSigner{
		&f.source.peer, &f.source.local, &f.source.root,
	} {
		for _, path := range []string{identity.dir, identity.unlock} {
			try.To(os.RemoveAll(path))
			_, err := os.Stat(path)
			assert.ErrorIs(err, os.ErrNotExist)
		}
		identity.handle = nil
	}
	f.source.signer.Handle = nil
	t.Log("original Node stores and identity files removed; generator reaped")
	return f.destination, f.root, f.local, f.wrappingKey
}

func TestBaselinePointRealTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_REAL_TOR") != "1" {
		t.Skip("explicit offline Tor opt-in required")
	}
	for _, name := range []string{"before", "after"} {
		t.Run(name, func(t *testing.T) {
			defer assert.PushTester(t)()
			destination, root, local, wrapping := baselineBeforeLoss(t, name == "before")
			defer clear(wrapping)
			provider, remaining := destination.lease, destination.lease.remaining.Load()
			destination.reopen(t)
			assert.Equal(destination.lease, provider)
			assert.Equal(destination.lease.remaining.Load(), remaining)
			verifier := startOfflineTor(t)
			w := historyWallet(t, destination.vault, root, local, wallet.Requester)
			b := try.To1(w.BaselineRecoveryPoint(
				try.To1(vaultstore.New(destination.vault)),
				identityRecoveryVerifier{wrapping}, RecoveryContactsVerifierV2{},
				RecoveryActivationVerifierV2{Tor: verifier.client}))
			if name == "after" {
				_, found := try.To2(b.ReadConfirmedBaselineRecoveryPoint(t.Context()))
				assert.ThatNot(found)
				baselineConcurrentConfirm(t, b)
				assert.Equal(destination.lease.remaining.Load(), remaining-1)
			}
			destination.lease.remaining.Store(0)
			destination.unchanged(t, func() {
				got, found := try.To2(b.ReadConfirmedBaselineRecoveryPoint(t.Context()))
				assert.That(found)
				assert.Equal(got.Profile, wallet.BaselineRecoveryProfile)
				assert.Equal(got.Point, 0)
				assert.Equal(got.Status, wallet.RecoveryConfirmedBaseline)
				assert.Equal(try.To1(b.ConfirmBaselineRecoveryPoint(t.Context())), got)
				state := recoveryContactWalletState(t, destination.vault)
				assert.Equal(len(state), 4)
				assert.Equal(len(state["root"]), 0)
			})
			verifier.stop(t)
			destination.unchanged(t, func() {
				got, found, err := b.ReadConfirmedBaselineRecoveryPoint(t.Context())
				assert.Error(err)
				assert.ThatNot(found)
				assert.Equal(got, wallet.ConfirmedBaselineRecoveryPoint{})
			})
			t.Log("fresh isolated offline Tor revalidated the Wallet-only confirmed point")
		})
	}
}

func baselineConcurrentConfirm(t *testing.T, b *wallet.BaselineRecovery) {
	t.Helper()
	defer assert.PushTester(t)()
	var workers sync.WaitGroup
	results := make(chan error, 4)
	for range 4 {
		workers.Go(func() {
			_, err := b.ConfirmBaselineRecoveryPoint(t.Context())
			results <- err
		})
	}
	workers.Wait()
	close(results)
	for err := range results {
		assert.NoError(err)
	}
}
