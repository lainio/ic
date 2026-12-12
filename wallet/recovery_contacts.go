package wallet

import (
	"bytes"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

const MaxRecoveryContactBytes = 1024

var (
	ErrInvalidRecoveryContacts  = errors.New("wallet: invalid recovery contacts")
	ErrRecoveryContactsConflict = errors.New("wallet: recovery contacts conflict")
	ErrCorruptRecoveryContacts  = errors.New("wallet: corrupt recovery contacts")
)

// RecoveryContactsV2 retains exact public declarations for one established PW.
// Own and Peer are oriented to this Wallet, never activation material.
type RecoveryContactsV2 struct {
	OwnDeclaration  []byte
	PeerDeclaration []byte
}

func (c RecoveryContactsV2) Clone() RecoveryContactsV2 {
	c.OwnDeclaration = bytes.Clone(c.OwnDeclaration)
	c.PeerDeclaration = bytes.Clone(c.PeerDeclaration)
	return c
}

func (RecoveryContactsV2) RecoveryStatus() RecoveryStatus {
	return RecoveryUnconfirmed
}

// RecoveryContactsVerifier is a trusted composition dependency. It must verify
// both signatures and generation 0 against the same authenticated history and
// independent pins/role. It must not consult a Node, signer or candidate pins.
type RecoveryContactsVerifier interface {
	VerifyRecoveryContactsV2(root, local []byte, role Role,
		history EstablishedPWHistoryV2, contacts RecoveryContactsV2) error
}

// RecoveryContactsStore is the history-specific persistence port of this same
// Wallet. Retain atomically compares and publishes one pair: empty accepts,
// exact retry succeeds without Put, any different pair conflicts unchanged.
// Failed commits publish nothing. Read owns bytes; errors are never absence.
// Trusted composition must use the existing independent Wallet store/accounting.
type RecoveryContactsStore interface {
	RetainRecoveryContactsV2(RecoveryContactsV2) error
	ReadRecoveryContactsV2() (RecoveryContactsV2, bool, error)
}

// RecoveryContactArchive uses its Wallet's immutable authenticated history slot.
// The candidate cannot choose the history, role, pins or verifier.
type RecoveryContactArchive struct {
	wallet   *Wallet
	store    RecoveryContactsStore
	verifier RecoveryContactsVerifier
}

func (w *Wallet) RecoveryContactsV2(store RecoveryContactsStore,
	verifier RecoveryContactsVerifier,
) (_ *RecoveryContactArchive, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return ErrConfiguration })

	assert.NotNil(w)
	assert.INotNil(w.store)
	assert.INotNil(w.verifier)
	assert.INotNil(store)
	assert.INotNil(verifier)
	return &RecoveryContactArchive{w, store, verifier}, nil
}

// PreserveRecoveryContactsV2 authenticates before the local compare/publish.
// The history read finishes before retention; no nested transaction is needed
// because the established history slot cannot be replaced.
func (a *RecoveryContactArchive) PreserveRecoveryContactsV2(
	c RecoveryContactsV2,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	try.To(checkRecoveryContactBounds(c))
	c = c.Clone()
	h, found := try.To2(a.wallet.ReadEstablishedPWHistoryV2())
	assert.That(found, ErrInvalidRecoveryContacts)
	try.To(a.verify(h, c))
	try.To(a.store.RetainRecoveryContactsV2(c))
	return nil
}

// ReadRecoveryContactsV2 reauthenticates history and declarations on each read.
// Missing or changed history cannot make an occupied contact slot usable.
func (a *RecoveryContactArchive) ReadRecoveryContactsV2() (
	_ RecoveryContactsV2, _ bool, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	h, hasHistory := try.To2(a.wallet.ReadEstablishedPWHistoryV2())
	c, found := try.To2(a.store.ReadRecoveryContactsV2())
	if !found {
		return RecoveryContactsV2{}, false, nil
	}
	// Storage errors above retain their identity. Evidence errors below share
	// one corruption classification, with no partially verified result.
	defer err2.Handle(&err, func(error) error {
		return ErrCorruptRecoveryContacts
	})
	assert.That(hasHistory)
	try.To(checkRecoveryContactBounds(c))
	c = c.Clone()
	try.To(a.verify(h, c))
	return c, true, nil
}

func (a *RecoveryContactArchive) verify(h EstablishedPWHistoryV2,
	c RecoveryContactsV2,
) (err error) {
	defer err2.Handle(&err, func(error) error {
		return ErrInvalidRecoveryContacts
	})
	w := a.wallet
	try.To(a.verifier.VerifyRecoveryContactsV2(w.root, w.local, w.role, h, c))
	return nil
}

func checkRecoveryContactBounds(c RecoveryContactsV2) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error {
		return ErrInvalidRecoveryContacts
	})
	assert.SNotEmpty(c.OwnDeclaration)
	assert.SShorter(c.OwnDeclaration, MaxRecoveryContactBytes+1)
	assert.SNotEmpty(c.PeerDeclaration)
	assert.SShorter(c.PeerDeclaration, MaxRecoveryContactBytes+1)
	return nil
}
