package pw

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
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

// Test-only trusted composition. The key is independently retained in owner
// memory before loss, never read from the archive or replacement Node.
type identityRecoveryVerifier struct{ wrappingKey []byte }

func (v identityRecoveryVerifier) VerifyIdentityMaterial(local, raw []byte) error {
	_, err := nodeidentity.OpenRecoveryMaterial(raw, v.wrappingKey, local)
	return err
}

type identityLossEvidence struct {
	root, local                       key.Public
	wrappingKey                       []byte
	history                           wallet.EstablishedPWHistoryV2
	materialDigest, nodeStorageDigest [32]byte
	peer                              vaultFixture
}

// Only public evidence, the separate owner key and independent Wallet/peer
// storage survive this function. No original signer or wrapped-file copy does.
func preserveBeforeIdentityLoss(t *testing.T, archive vaultFixture,
) identityLossEvidence {
	t.Helper()
	defer assert.PushTester(t)()
	f := newOutgoingV2(t) // Uses real nodeidentity.Create; both commits/first use.
	e := identityLossEvidence{root: bytes.Clone(f.root.public),
		local: bytes.Clone(f.peer.public), peer: f.f,
		history:           captureHistory(t, f.requesterFixture, wallet.Requester),
		nodeStorageDigest: sha256.Sum256(f.alice.lease.secret)}
	assert.Equal(useRecordV2(t, f).State, useReady)
	// This separate owner-side allocation is retained before Node loss.
	e.wrappingKey = try.To1(os.ReadFile(f.peer.unlock))
	assert.Equal(len(e.wrappingKey), 32)
	assert.ThatNot(bytes.Equal(e.wrappingKey, archive.lease.secret))
	assert.ThatNot(bytes.Equal(f.alice.lease.secret, archive.lease.secret))
	w := historyWallet(t, archive.vault, e.root, e.local, wallet.Requester)
	a := try.To1(w.IdentityMaterial(try.To1(vaultstore.New(archive.vault)),
		identityRecoveryVerifier{e.wrappingKey}))
	identityPath := filepath.Join(f.peer.dir, "identity.json")
	raw := try.To1(nodeidentity.ReadRecoveryMaterial(identityPath,
		e.wrappingKey, e.local))
	defer clear(raw)
	e.materialDigest = sha256.Sum256(raw)
	f.f.unchanged(t, func() {
		f.alice.unchanged(t, func() {
			try.To(w.PreserveEstablishedPWHistoryV2(e.history))
			try.To(a.PreserveIdentityMaterial(wallet.IdentityMaterial{
				WrappedRecord: raw}))
		})
	})
	archive.unchanged(t, func() {
		try.To(a.PreserveIdentityMaterial(wallet.IdentityMaterial{WrappedRecord: raw}))
		// Valid JSON whitespace is different retained material, not replacement.
		alternate := append(bytes.Clone(raw), '\n')
		defer clear(alternate)
		assert.ErrorIs(a.PreserveIdentityMaterial(wallet.IdentityMaterial{
			WrappedRecord: alternate}), wallet.ErrIdentityMaterialConflict)
	})

	try.To(f.alice.db.Close())
	for _, path := range []string{f.alice.path, identityPath, f.peer.unlock} {
		try.To(os.Remove(path))
		_, err := os.Stat(path)
		assert.ErrorIs(err, os.ErrNotExist)
	}
	clear(f.alice.lease.secret)
	f.peer.handle = nil
	f.signer.Handle = nil
	f.signer = nil
	return e
}

func TestRecoveryIdentitySurvivesNodeLossV2(t *testing.T) {
	defer assert.PushTester(t)()
	archive := newVault(t)
	e := preserveBeforeIdentityLoss(t, archive)
	defer clear(e.wrappingKey)
	provider, remaining := archive.lease, archive.lease.remaining.Load()
	archive.reopen(t)
	assert.Equal(archive.lease, provider)
	assert.Equal(archive.lease.remaining.Load(), remaining)
	w := historyWallet(t, archive.vault, e.root, e.local, wallet.Requester)
	a := try.To1(w.IdentityMaterial(try.To1(vaultstore.New(archive.vault)),
		identityRecoveryVerifier{e.wrappingKey}))

	e.peer.unchanged(t, func() {
		archive.unchanged(t, func() {
			history, found := try.To2(w.ReadEstablishedPWHistoryV2())
			assert.That(found)
			assert.DeepEqual(history, e.history)
			material, found := try.To2(a.ReadIdentityMaterial())
			assert.That(found)
			assert.Equal(sha256.Sum256(material.WrappedRecord), e.materialDigest)
			assert.Equal(material.RecoveryStatus(), wallet.RecoveryUnconfirmed)
			signer := try.To1(nodeidentity.OpenRecoveryMaterial(
				material.WrappedRecord, e.wrappingKey, e.local))
			clear(material.WrappedRecord)
			// Independently verify a new signature against the accepted binding.
			record := try.To1(decodeHistoryRecord(history.AcceptedRecord))
			var request SignedEstablishmentV2
			try.To(wire.UnmarshalCanonical(&request, record.Request))
			assert.That(bytes.Equal(request.Payload.Requester, e.local))
			challenge := make([]byte, 32)
			try.To1(rand.Read(challenge))
			signature := key.Signature(try.To1(signer.Sign(challenge)))
			assert.That(signature.Verify(request.Payload.Requester, challenge))

			replacement := newVault(t)
			assert.ThatNot(bytes.Equal(replacement.lease.secret, archive.lease.secret))
			assert.ThatNot(bytes.Equal(replacement.lease.secret, e.wrappingKey))
			assert.That(sha256.Sum256(replacement.lease.secret) != e.nodeStorageDigest)
			// All Wallet calls, unwrap and signing finish before this transaction.
			try.To(reconstructHistory(replacement.vault, e.root, e.local, history))
			for range 2 {
				replacement.unchanged(t, func() {
					assertInactiveHistory(t, replacement.vault, e.root, e.local, e.history)
					assertIdentityRecoveryInactive(t, replacement.vault, e, signer)
				})
				replacement.reopen(t)
			}
			assertArchiveOnly(t, archive.vault, history)
			again, _ := try.To2(a.ReadIdentityMaterial())
			assert.Equal(sha256.Sum256(again.WrappedRecord), e.materialDigest)
			clear(again.WrappedRecord)
			assert.Equal(history.RecoveryStatus(), wallet.RecoveryUnconfirmed)
		})
	})

	// A valid archival envelope with invalid identity bytes fails revalidation;
	// this independently corrupts only the identity namespace, never PW history.
	putRecord(t, archive.vault, "wallet-identity-material-v1", []byte("identity"),
		try.To1(wire.Marshal([]any{uint8(1), []byte("invalid identity")})))
	archive.reopen(t)
	w = historyWallet(t, archive.vault, e.root, e.local, wallet.Requester)
	a = try.To1(w.IdentityMaterial(try.To1(vaultstore.New(archive.vault)),
		identityRecoveryVerifier{e.wrappingKey}))
	archive.unchanged(t, func() {
		bad, found, err := a.ReadIdentityMaterial()
		assert.Equal(err, wallet.ErrCorruptIdentityMaterial)
		assert.ThatNot(found)
		assert.SNil(bad.WrappedRecord)
		history, found := try.To2(w.ReadEstablishedPWHistoryV2())
		assert.That(found)
		assert.DeepEqual(history, e.history)
	})
}

func assertIdentityRecoveryInactive(t *testing.T, v *storage.Vault,
	e identityLossEvidence, signer key.Handle,
) {
	t.Helper()
	defer assert.PushTester(t)()
	assert.DeepEqual(try.To1(device.InspectLocal(v, e.root, e.local, signer)),
		device.Local{})
	runtime := ContactRuntimeV2{true, aliceServiceOrigin}
	assert.Equal(try.To1(RequesterUsableContactV2(v, e.root, e.local,
		signer, runtime)), "")
	_, err := CreateOutgoingV2(v, e.root, e.local, signer, runtime, "unsent")
	assert.Equal(err, errOutgoing)
	// Fresh storage plus the helper's two Puts installs only historical rows.
	// Inspect Known, device auth, current ads, holding and session state as well.
	assert.DeepEqual(outgoingTestState(t, v), map[string]map[string][]byte{
		"root": {acceptedKey: e.history.AcceptedRecord,
			attemptKey: e.history.Companion},
	})
}

func TestRecoveryIdentitySealFailureV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newFirstUseV2(t)
	archive := newVault(t)
	w := historyWallet(t, archive.vault, f.root.public, f.peer.public,
		wallet.Requester)
	history := captureHistory(t, f.requesterFixture, wallet.Requester)
	try.To(w.PreserveEstablishedPWHistoryV2(history))
	unlock := try.To1(os.ReadFile(f.peer.unlock))
	defer clear(unlock)
	raw := try.To1(nodeidentity.ReadRecoveryMaterial(
		filepath.Join(f.peer.dir, "identity.json"), unlock, f.peer.public))
	defer clear(raw)
	a := try.To1(w.IdentityMaterial(try.To1(vaultstore.New(archive.vault)),
		identityRecoveryVerifier{unlock}))
	archive.lease.remaining.Store(0)
	archive.unchanged(t, func() {
		assert.ErrorIs(a.PreserveIdentityMaterial(wallet.IdentityMaterial{
			WrappedRecord: raw}), storage.ErrKeyUsageExhausted)
	})
	archive.reopen(t)
	assert.Equal(archive.lease.remaining.Load(), int64(0))
	w = historyWallet(t, archive.vault, f.root.public, f.peer.public, wallet.Requester)
	a = try.To1(w.IdentityMaterial(try.To1(vaultstore.New(archive.vault)),
		identityRecoveryVerifier{unlock}))
	missing, found := try.To2(a.ReadIdentityMaterial())
	assert.ThatNot(found)
	assert.SNil(missing.WrappedRecord)
	try.To(archive.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		assert.ThatNot(try.To1(tx.HasChild([]byte("wallet-identity-material-v1"))))
		return nil
	}))
	retained, found := try.To2(w.ReadEstablishedPWHistoryV2())
	assert.That(found)
	assert.DeepEqual(retained, history)
}
