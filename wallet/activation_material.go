package wallet

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

const MaxActivationMaterialBytes = 256

var (
	ErrInvalidActivationMaterial = errors.New(
		"wallet: invalid activation material",
	)
	ErrActivationMaterialConflict = errors.New(
		"wallet: activation material conflict",
	)
	ErrCorruptActivationMaterial = errors.New(
		"wallet: corrupt activation material",
	)
)

// ActivationMaterial owns one exact opaque Tor token. It is not a seed,
// identity wrapping key, service record, authorization or confirmed point.
type ActivationMaterial struct{ Token []byte }

func (m ActivationMaterial) Clone() ActivationMaterial {
	return ActivationMaterial{Token: bytes.Clone(m.Token)}
}

func (ActivationMaterial) RecoveryStatus() RecoveryStatus {
	return RecoveryUnconfirmed
}

// Validate checks bounded framing only; possession requires the real verifier.
func (m ActivationMaterial) Validate() (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.SLonger(m.Token, len("ED25519-V3:"), ErrInvalidActivationMaterial)
	assert.SShorter(
		m.Token,
		MaxActivationMaterialBytes+1,
		ErrInvalidActivationMaterial,
	)
	assert.That(
		bytes.HasPrefix(m.Token, []byte("ED25519-V3:")),
		ErrInvalidActivationMaterial,
	)
	value := m.Token[len("ED25519-V3:"):]
	for _, b := range value {
		assert.That(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' ||
			b >= '0' && b <= '9' || b == '+' || b == '/' || b == '=',
			ErrInvalidActivationMaterial)
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(value)))
	defer clear(decoded)
	try.Out1(base64.StdEncoding.Strict().Decode(decoded, value)).
		Handle(func(error) error { return ErrInvalidActivationMaterial })
	return nil
}

// ActivationMaterialVerifier is supplied by trusted composition. The own
// declaration comes exclusively from this Wallet's authenticated contact read.
// Implementations must match the opaque key with C Tor, outside transactions.
type ActivationMaterialVerifier interface {
	VerifyActivationMaterial(context.Context, []byte, []byte) error
}

// ActivationMaterialStore belongs to the same independent Wallet Vault. One
// immutable slot: empty accepts, exact retry does no Put, differences conflict.
// Failed commits publish nothing; read owns bytes and distinguishes absence.
type ActivationMaterialStore interface {
	RetainActivationMaterial(ActivationMaterial) error
	ReadActivationMaterial() (ActivationMaterial, bool, error)
}

type ActivationArchive struct {
	contacts *RecoveryContactArchive
	store    ActivationMaterialStore
	verifier ActivationMaterialVerifier
}

func (a *RecoveryContactArchive) ActivationMaterial(
	store ActivationMaterialStore,
	verifier ActivationMaterialVerifier,
) (_ *ActivationArchive, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return ErrConfiguration })
	assert.NotNil(a)
	assert.NotNil(a.wallet)
	assert.INotNil(a.store)
	assert.INotNil(a.verifier)
	assert.INotNil(store)
	assert.INotNil(verifier)
	return &ActivationArchive{a, store, verifier}, nil
}

func (a *ActivationArchive) PreserveActivationMaterial(ctx context.Context,
	m ActivationMaterial,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	try.To(m.Validate())
	m = m.Clone()
	defer clear(m.Token)
	c, found := try.To2(a.contacts.ReadRecoveryContactsV2())
	assert.That(found, ErrInvalidActivationMaterial)
	try.Out(a.verifier.VerifyActivationMaterial(ctx, c.OwnDeclaration, m.Token)).
		Handle(func(error) error { return ErrInvalidActivationMaterial })
	try.To(a.store.RetainActivationMaterial(m))
	return nil
}

func (a *ActivationArchive) ReadActivationMaterial(ctx context.Context) (
	_ ActivationMaterial, _ bool, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	c, hasContacts := try.To2(a.contacts.ReadRecoveryContactsV2())
	m, found := try.To2(a.store.ReadActivationMaterial())
	defer clear(m.Token)
	if !found {
		return ActivationMaterial{}, false, nil
	}
	defer err2.Handle(
		&err,
		func(error) error { return ErrCorruptActivationMaterial },
	)
	assert.That(hasContacts, ErrCorruptActivationMaterial)
	try.To(m.Validate())
	try.Out(a.verifier.VerifyActivationMaterial(ctx, c.OwnDeclaration, m.Token)).
		Handle(func(error) error { return ErrCorruptActivationMaterial })
	return m.Clone(), true, nil
}
