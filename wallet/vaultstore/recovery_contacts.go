package vaultstore

import (
	"bytes"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

const (
	recoveryContactsNamespace      = "wallet-recovery-contacts-v1"
	recoveryContactsKey            = "contacts"
	maxRecoveryContactsRecordBytes = 2*wallet.MaxRecoveryContactBytes + 16
)

var errRecoveryContactsUnchanged = errors.New("wallet recovery contacts unchanged")

type recoveryContactsRecord struct {
	_       struct{} `cbor:",toarray"`
	Version uint8
	Own     []byte
	Peer    []byte
}

var _ wallet.RecoveryContactsStore = (*Store)(nil)

// RetainRecoveryContactsV2 preserves the exact pair after Wallet admission.
// Comparison and publication share one Update in the existing Wallet Vault.
func (s *Store) RetainRecoveryContactsV2(c wallet.RecoveryContactsV2,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	assert.SNotEmpty(c.OwnDeclaration, wallet.ErrInvalidRecoveryContacts)
	assert.SShorter(c.OwnDeclaration, wallet.MaxRecoveryContactBytes+1,
		wallet.ErrInvalidRecoveryContacts)
	assert.SNotEmpty(c.PeerDeclaration, wallet.ErrInvalidRecoveryContacts)
	assert.SShorter(c.PeerDeclaration, wallet.MaxRecoveryContactBytes+1,
		wallet.ErrInvalidRecoveryContacts)
	raw := try.To1(wire.Marshal(recoveryContactsRecord{Version: 1,
		Own: c.OwnDeclaration, Peer: c.PeerDeclaration}))
	try.Out(s.vault.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		if try.To1(tx.HasChild([]byte(recoveryContactsNamespace))) {
			ns := try.To1(tx.Child([]byte(recoveryContactsNamespace)))
			existing, found := try.To2(ns.Get([]byte(recoveryContactsKey)))
			if found {
				try.To1(decodeRecoveryContactsRecord(existing))
				if !bytes.Equal(existing, raw) {
					return wallet.ErrRecoveryContactsConflict
				}
				return errRecoveryContactsUnchanged
			}
		}
		ns := try.To1(tx.EnsureChild([]byte(recoveryContactsNamespace)))
		try.To(ns.Put([]byte(recoveryContactsKey), raw))
		return nil
	})).HandleIf(errRecoveryContactsUnchanged, err2.Reset).Handle()
	return nil
}

func (s *Store) ReadRecoveryContactsV2() (
	_ wallet.RecoveryContactsV2, _ bool, err error,
) {
	defer err2.Handle(&err, nil)
	var result wallet.RecoveryContactsV2
	var found bool
	try.To(s.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		if !try.To1(tx.HasChild([]byte(recoveryContactsNamespace))) {
			return nil
		}
		ns := try.To1(tx.Child([]byte(recoveryContactsNamespace)))
		raw, exists := try.To2(ns.Get([]byte(recoveryContactsKey)))
		if exists {
			result = try.To1(decodeRecoveryContactsRecord(raw))
			found = true
		}
		return nil
	}))
	return result, found, nil
}

func decodeRecoveryContactsRecord(raw []byte) (
	_ wallet.RecoveryContactsV2, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error {
		return wallet.ErrCorruptRecoveryContacts
	})

	assert.SNotEmpty(raw)
	assert.SShorter(raw, maxRecoveryContactsRecordBytes+1)
	var r recoveryContactsRecord
	try.To(wire.UnmarshalCanonical(&r, raw))
	assert.Equal(r.Version, 1)
	assert.SNotEmpty(r.Own)
	assert.SShorter(r.Own, wallet.MaxRecoveryContactBytes+1)
	assert.SNotEmpty(r.Peer)
	assert.SShorter(r.Peer, wallet.MaxRecoveryContactBytes+1)
	return wallet.RecoveryContactsV2{OwnDeclaration: r.Own,
		PeerDeclaration: r.Peer}, nil
}
