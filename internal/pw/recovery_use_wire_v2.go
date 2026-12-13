package pw

import (
	"bytes"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/key"
)

const (
	recoveryUseRequestPurposeV2  = "pw-recovery-use-request/v1"
	recoveryUseResponsePurposeV2 = "pw-recovery-use-response/v1"
	recoveryUseDigestPurposeV2   = "pw-recovery-use-request-digest/v1"
)

var errRecoveryUse = errors.New("recovery use refused")

// A distinct versioned wire array for the generation-0 development slice.
// Requester/Target are the immutable original roles; Initiator/Responder are
// the independently configured use direction. There is no clock or grant.
type recoveryUseBindingV2 struct {
	_                       struct{} `cbor:",toarray"`
	Version                 uint8
	Root, Requester, Target key.Public
	AcceptedDigest          []byte
	Initiator, Responder    key.Public
	Generation              uint8
	Hostname                string
}

type recoveryUseRequestV2 struct {
	_       struct{} `cbor:",toarray"`
	Binding recoveryUseBindingV2
	Attempt uint8
	Nonce   []byte
}

type signedRecoveryUseRequestV2 struct {
	_         struct{} `cbor:",toarray"`
	Payload   recoveryUseRequestV2
	Signature key.Signature
}

type recoveryUseResponseV2 struct {
	_             struct{} `cbor:",toarray"`
	Version       uint8
	Request       recoveryUseRequestV2
	RequestDigest []byte
}

type signedRecoveryUseResponseV2 struct {
	_         struct{} `cbor:",toarray"`
	Payload   recoveryUseResponseV2
	Signature key.Signature
}

func decodeRecoveryUse(raw []byte, value any) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	assert.SNotEmpty(raw, errRecoveryUse)
	assert.SShorter(raw, recoveryuse.MaxMessageBytes+1, errRecoveryUse)

	try.Out(wire.DecMode.Unmarshal(raw, value)).
		Handle(func(error) error { return errRecoveryUse })

	canonical := try.To1(wire.Marshal(value))
	assert.That(bytes.Equal(raw, canonical), errRecoveryUse)
	return nil
}

func verifyRecoveryUseRequest(raw []byte, expected recoveryUseBindingV2) (
	_ recoveryUseRequestV2, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	var signed signedRecoveryUseRequestV2
	try.To(decodeRecoveryUse(raw, &signed))
	p := signed.Payload
	assert.That(bytes.Equal(try.To1(wire.Marshal(p.Binding)),
		try.To1(wire.Marshal(expected))), errRecoveryUse)
	assert.Equal(p.Binding.Version, 1, errRecoveryUse)
	assert.Equal(p.Binding.Generation, 0, errRecoveryUse)
	assert.That(p.Attempt <= 1, errRecoveryUse)
	assert.SLen(p.Nonce, 32, errRecoveryUse)
	assert.SNotEmpty(signed.Signature, errRecoveryUse)
	assert.SShorter(signed.Signature, 73, errRecoveryUse)
	digest := key.HashTagged(recoveryUseRequestPurposeV2,
		try.To1(wire.Marshal(p)))
	assert.That(signed.Signature.Verify(expected.Initiator, digest[:]),
		errRecoveryUse)
	return p, nil
}

func recoveryUseResponse(
	p recoveryUseRequestV2,
	raw []byte,
) recoveryUseResponseV2 {
	digest := key.HashTagged(recoveryUseDigestPurposeV2, raw)
	return recoveryUseResponseV2{
		Version:       1,
		Request:       p,
		RequestDigest: digest[:],
	}
}

func verifyRecoveryUseResponse(raw []byte, expected recoveryUseResponseV2,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	var signed signedRecoveryUseResponseV2
	try.To(decodeRecoveryUse(raw, &signed))
	payload := try.To1(wire.Marshal(signed.Payload))
	assert.That(bytes.Equal(payload, try.To1(wire.Marshal(expected))),
		errRecoveryUse)
	assert.SNotEmpty(signed.Signature, errRecoveryUse)
	assert.SShorter(signed.Signature, 73, errRecoveryUse)
	digest := key.HashTagged(recoveryUseResponsePurposeV2, payload)
	assert.That(signed.Signature.Verify(expected.Request.Binding.Responder,
		digest[:]), errRecoveryUse)
	return nil
}

// Signer errors are sanitized before entering the diagnostic propagation path.
func signRecoveryUse(signer key.Handle, purpose string, payload any) (
	_ key.Signature, err error,
) {
	defer err2.Handle(&err, nil)
	digest := key.HashTagged(purpose, try.To1(wire.Marshal(payload)))
	sig := try.Out1(signer.Sign(digest[:])).Handle(func(error) error {
		return errRecoveryUse
	}).Val1
	return sig, nil
}
