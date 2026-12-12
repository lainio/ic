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
	activationNamespace      = "wallet-activation-material-v1"
	activationKey            = "own"
	maxActivationRecordBytes = wallet.MaxActivationMaterialBytes + 16
)

var errActivationUnchanged = errors.New("wallet activation material unchanged")

type activationRecord struct {
	_       struct{} `cbor:",toarray"`
	Version uint8
	Token   []byte
}

var _ wallet.ActivationMaterialStore = (*Store)(nil)

// RetainActivationMaterial is a persistence port, after Wallet authentication.
// The same Wallet's immutable contact slot supplies the declaration binding.
func (s *Store) RetainActivationMaterial(
	m wallet.ActivationMaterial,
) (err error) {
	defer err2.Handle(&err, nil)
	try.To(m.Validate())
	m = m.Clone()
	defer clear(m.Token)
	raw := try.Out1(wire.Marshal(activationRecord{Version: 1, Token: m.Token})).
		Handle(func(error) error { return wallet.ErrInvalidActivationMaterial }).
		Val1
	defer clear(raw)
	try.Out(s.vault.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		if try.To1(tx.HasChild([]byte(activationNamespace))) {
			ns := try.To1(tx.Child([]byte(activationNamespace)))
			existing, found := try.To2(ns.Get([]byte(activationKey)))
			defer clear(existing)
			if found {
				previous := try.To1(decodeActivationRecord(existing))
				clear(previous.Token)
				if !bytes.Equal(existing, raw) {
					return wallet.ErrActivationMaterialConflict
				}
				return errActivationUnchanged
			}
		}
		ns := try.To1(tx.EnsureChild([]byte(activationNamespace)))
		try.To(ns.Put([]byte(activationKey), raw))
		return nil
	})).HandleIf(errActivationUnchanged, err2.Reset).Handle()
	return nil
}

func (s *Store) ReadActivationMaterial() (
	_ wallet.ActivationMaterial, _ bool, err error,
) {
	var result wallet.ActivationMaterial
	defer func() {
		if err != nil {
			clear(result.Token)
		}
	}()
	defer err2.Handle(&err, nil)
	var found bool
	try.To(s.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		if !try.To1(tx.HasChild([]byte(activationNamespace))) {
			return nil
		}
		ns := try.To1(tx.Child([]byte(activationNamespace)))
		raw, exists := try.To2(ns.Get([]byte(activationKey)))
		defer clear(raw)
		if exists {
			result = try.To1(decodeActivationRecord(raw))
			found = true
		}
		return nil
	}))
	return result, found, nil
}

func decodeActivationRecord(
	raw []byte,
) (_ wallet.ActivationMaterial, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(
		&err,
		func(error) error { return wallet.ErrCorruptActivationMaterial },
	)
	assert.SNotEmpty(raw, wallet.ErrCorruptActivationMaterial)
	assert.SShorter(
		raw,
		maxActivationRecordBytes+1,
		wallet.ErrCorruptActivationMaterial,
	)
	var r activationRecord
	defer func() { clear(r.Token) }()
	// Do not pass secret-bearing decoder errors through try or an err2 boundary.
	try.Out(wire.DecMode.Unmarshal(raw, &r)).Handle(func(error) error {
		return wallet.ErrCorruptActivationMaterial
	})
	canonical := try.Out1(wire.Marshal(r)).Handle(func(error) error {
		return wallet.ErrCorruptActivationMaterial
	}).Val1
	defer clear(canonical)
	assert.That(
		bytes.Equal(canonical, raw),
		wallet.ErrCorruptActivationMaterial,
	)
	assert.Equal(r.Version, 1, wallet.ErrCorruptActivationMaterial)
	m := wallet.ActivationMaterial{Token: r.Token}
	try.To(m.Validate())
	return m.Clone(), nil
}
