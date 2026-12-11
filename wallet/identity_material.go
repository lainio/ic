package wallet

import (
	"bytes"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/try"
)

const MaxIdentityMaterialBytes = 16 * 1024

var (
	ErrInvalidIdentityMaterial  = errors.New("wallet: invalid identity material")
	ErrIdentityMaterialConflict = errors.New("wallet: identity material conflicts")
	ErrCorruptIdentityMaterial  = errors.New("wallet: corrupt identity material")
)

// IdentityMaterial owns exact wrapped record bytes, never an unlock key,
// signer, device credential or authorization assertion.
type IdentityMaterial struct {
	WrappedRecord []byte
}

func (m IdentityMaterial) Clone() IdentityMaterial {
	m.WrappedRecord = bytes.Clone(m.WrappedRecord)
	return m
}

func (IdentityMaterial) RecoveryStatus() RecoveryStatus {
	return RecoveryUnconfirmed
}

// IdentityMaterialVerifier is a trusted local composition dependency. It must
// use nodeidentity's real byte-based unwrap and derived-public-key checks with
// an independently retained wrapping key and the supplied independent pin.
// Candidate data cannot supply the key, verifier or a validity flag.
type IdentityMaterialVerifier interface {
	VerifyIdentityMaterial(local, wrappedRecord []byte) error
}

// IdentityMaterialStore is a trusted persistence port, not an admission API.
// Retain atomically compares and publishes one record: empty accepts, exact
// duplicate succeeds without Put, any different material conflicts unchanged.
// Errors roll back. Read returns owned bytes; absence is zero, false, nil.
type IdentityMaterialStore interface {
	RetainIdentityMaterial(IdentityMaterial) error
	ReadIdentityMaterial() (IdentityMaterial, bool, error)
}

// IdentityArchive is the identity archival component of the same Wallet.
// Its port must use that Wallet's independent Vault, separate from Node storage.
type IdentityArchive struct {
	local    []byte
	store    IdentityMaterialStore
	verifier IdentityMaterialVerifier
}

// IdentityMaterial binds the archive to the Wallet's existing independent local
// pin and trusted dependencies. It neither changes history nor confirms recovery.
func (w *Wallet) IdentityMaterial(store IdentityMaterialStore,
	verifier IdentityMaterialVerifier,
) (*IdentityArchive, error) {
	if w == nil || len(w.local) == 0 || len(w.local) > 128 ||
		store == nil || verifier == nil {
		return nil, ErrConfiguration
	}
	return &IdentityArchive{bytes.Clone(w.local), store, verifier}, nil
}

// PreserveIdentityMaterial authenticates owned bytes before storage admission.
// Success acknowledges only retention, never wallet or device authorization.
func (a *IdentityArchive) PreserveIdentityMaterial(m IdentityMaterial) error {
	if !identityMaterialBounded(m) {
		return ErrInvalidIdentityMaterial
	}
	m = m.Clone()
	if a.verifier.VerifyIdentityMaterial(a.local, m.WrappedRecord) != nil {
		clear(m.WrappedRecord)
		return ErrInvalidIdentityMaterial
	}
	return a.store.RetainIdentityMaterial(m)
}

// ReadIdentityMaterial reauthenticates against the same independent pin/key.
// Corruption returns no usable material and is distinct from absence.
func (a *IdentityArchive) ReadIdentityMaterial() (
	_ IdentityMaterial, _ bool, err error,
) {
	defer err2.Handle(&err, nil)
	m, found := try.To2(a.store.ReadIdentityMaterial())
	if !found {
		return IdentityMaterial{}, false, nil
	}
	if !identityMaterialBounded(m) {
		return IdentityMaterial{}, false, ErrCorruptIdentityMaterial
	}
	m = m.Clone()
	if a.verifier.VerifyIdentityMaterial(a.local, m.WrappedRecord) != nil {
		clear(m.WrappedRecord)
		return IdentityMaterial{}, false, ErrCorruptIdentityMaterial
	}
	return m, true, nil
}

func identityMaterialBounded(m IdentityMaterial) bool {
	return len(m.WrappedRecord) > 0 &&
		len(m.WrappedRecord) <= MaxIdentityMaterialBytes
}
