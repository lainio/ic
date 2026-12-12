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
	identityNamespace      = "wallet-identity-material-v1"
	identityKey            = "identity"
	maxIdentityRecordBytes = wallet.MaxIdentityMaterialBytes + 16
)

var errIdentityUnchanged = errors.New("wallet identity material unchanged")

type identityRecord struct {
	_             struct{} `cbor:",toarray"`
	Version       uint8
	WrappedRecord []byte
}

var _ wallet.IdentityMaterialStore = (*Store)(nil)

// RetainIdentityMaterial compares and publishes in one local Update after
// Wallet authentication. The envelope retains the original JSON bytes exactly.
func (s *Store) RetainIdentityMaterial(m wallet.IdentityMaterial) (err error) {
	defer err2.Handle(&err, nil)
	if len(m.WrappedRecord) == 0 ||
		len(m.WrappedRecord) > wallet.MaxIdentityMaterialBytes {
		return wallet.ErrInvalidIdentityMaterial
	}
	raw := try.To1(wire.Marshal(identityRecord{Version: 1,
		WrappedRecord: m.WrappedRecord}))
	try.Out(s.vault.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		if try.To1(tx.HasChild([]byte(identityNamespace))) {
			ns := try.To1(tx.Child([]byte(identityNamespace)))
			existing, found := try.To2(ns.Get([]byte(identityKey)))
			if found {
				try.To1(decodeIdentityRecord(existing))
				if !bytes.Equal(existing, raw) {
					return wallet.ErrIdentityMaterialConflict
				}
				return errIdentityUnchanged
			}
		}
		ns := try.To1(tx.EnsureChild([]byte(identityNamespace)))
		return ns.Put([]byte(identityKey), raw)
	})).HandleIf(errIdentityUnchanged, err2.Reset).Handle()
	return nil
}

func (s *Store) ReadIdentityMaterial() (
	_ wallet.IdentityMaterial, _ bool, err error,
) {
	defer err2.Handle(&err, nil)
	var result wallet.IdentityMaterial
	var found bool
	try.To(s.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		if !try.To1(tx.HasChild([]byte(identityNamespace))) {
			return nil
		}
		ns := try.To1(tx.Child([]byte(identityNamespace)))
		raw, exists := try.To2(ns.Get([]byte(identityKey)))
		if exists {
			result = try.To1(decodeIdentityRecord(raw))
			found = true
		}
		return nil
	}))
	return result, found, nil
}

func decodeIdentityRecord(raw []byte) (_ wallet.IdentityMaterial, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return wallet.ErrCorruptIdentityMaterial })

	assert.SNotEmpty(raw)
	assert.SShorter(raw, maxIdentityRecordBytes+1)

	var r identityRecord
	try.To(wire.DecMode.Unmarshal(raw, &r))
	canonical := try.To1(wire.Marshal(r))

	assert.That(bytes.Equal(canonical, raw))
	assert.Equal(r.Version, 1)
	assert.SNotEmpty(r.WrappedRecord)
	assert.SShorter(r.WrappedRecord, wallet.MaxIdentityMaterialBytes+1)

	return wallet.IdentityMaterial{WrappedRecord: r.WrappedRecord}, nil
}
