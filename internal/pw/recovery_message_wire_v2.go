package pw

import (
	"bytes"
	"errors"
	"unicode/utf8"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/key"
)

const (
	recoveryMessagePurposeV2 = "pw-recovery-message/v1"
	recoveryReceiptPurposeV2 = "pw-recovery-message-receipt/v1"
	recoveryMessageDigestV2  = "pw-recovery-message-envelope/v1"
	recoverySessionDigestV2  = "pw-recovery-message-session/v1"
)

var errRecoveryMessage = errors.New("recovery message refused")

type recoveryMessageBindingV2 struct {
	_                 struct{} `cbor:",toarray"`
	Version           uint8
	Root              key.Public
	AcceptedDigest    []byte
	Sender, Recipient key.Public
	Session           []byte
}

type recoveryMessagePayloadV2 struct {
	_       struct{} `cbor:",toarray"`
	Binding recoveryMessageBindingV2
	Text    string
}

type signedRecoveryMessageV2 struct {
	_         struct{} `cbor:",toarray"`
	Payload   recoveryMessagePayloadV2
	Signature key.Signature
}

type recoveryReceiptPayloadV2 struct {
	_              struct{} `cbor:",toarray"`
	Binding        recoveryMessageBindingV2
	EnvelopeDigest []byte
}

type signedRecoveryReceiptV2 struct {
	_         struct{} `cbor:",toarray"`
	Payload   recoveryReceiptPayloadV2
	Signature key.Signature
}

// Decode, re-encode and compare even when signatures would otherwise verify.
// Decoder diagnostics are replaced before they can enter err2 tracing.
func decodeRecoveryMessage(raw []byte, value any, limit int) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.SNotEmpty(raw, errRecoveryMessage)
	assert.SShorter(raw, limit+1, errRecoveryMessage)
	try.Out(wire.DecMode.Unmarshal(raw, value)).Handle(func(error) error {
		return errRecoveryMessage
	})
	assert.That(
		bytes.Equal(raw, try.To1(wire.Marshal(value))),
		errRecoveryMessage,
	)
	return nil
}

func validateRecoveryText(text string) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.NotEmpty(text, errRecoveryMessage)
	assert.Shorter(text, 257, errRecoveryMessage)
	assert.That(utf8.ValidString(text), errRecoveryMessage)
	return nil
}

func verifyRecoveryMessage(raw []byte, expected recoveryMessageBindingV2) (
	_ recoveryMessagePayloadV2, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	var signed signedRecoveryMessageV2
	try.To(decodeRecoveryMessage(raw, &signed, recoveryuse.MaxMessageBytes))
	p := signed.Payload
	try.To(validateRecoveryText(p.Text))
	assert.That(bytes.Equal(try.To1(wire.Marshal(p.Binding)),
		try.To1(wire.Marshal(expected))), errRecoveryMessage)
	assert.SNotEmpty(signed.Signature, errRecoveryMessage)
	assert.SShorter(signed.Signature, 73, errRecoveryMessage)
	digest := key.HashTagged(recoveryMessagePurposeV2, try.To1(wire.Marshal(p)))
	assert.That(
		signed.Signature.Verify(expected.Sender, digest[:]),
		errRecoveryMessage,
	)
	return p, nil
}

func recoveryReceiptFor(
	b recoveryMessageBindingV2,
	raw []byte,
) recoveryReceiptPayloadV2 {
	digest := key.HashTagged(recoveryMessageDigestV2, raw)
	return recoveryReceiptPayloadV2{Binding: b, EnvelopeDigest: digest[:]}
}

func verifyRecoveryReceipt(
	raw []byte,
	expected recoveryReceiptPayloadV2,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	var signed signedRecoveryReceiptV2
	try.To(decodeRecoveryMessage(raw, &signed, recoveryuse.MaxMessageBytes))
	payload := try.To1(wire.Marshal(signed.Payload))
	assert.That(
		bytes.Equal(payload, try.To1(wire.Marshal(expected))),
		errRecoveryMessage,
	)
	assert.SNotEmpty(signed.Signature, errRecoveryMessage)
	assert.SShorter(signed.Signature, 73, errRecoveryMessage)
	digest := key.HashTagged(recoveryReceiptPurposeV2, payload)
	assert.That(
		signed.Signature.Verify(expected.Binding.Recipient, digest[:]),
		errRecoveryMessage,
	)
	return nil
}
