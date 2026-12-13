package pw

import (
	"bytes"
	"context"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
)

const recoveryMessageKey = "local-recovery-message-v1"
const recoveryMessageRecordLimit = 2*recoveryuse.MaxMessageBytes + 1024

// One immutable directional slot, separate from legacy application messages.
// Receipt means local ACK at the sender, or committed receipt at the recipient.
type recoveryMessageRecordV2 struct {
	_                 struct{} `cbor:",toarray"`
	Version           uint8
	Envelope, Receipt []byte
}

// Trusted composition fixes all authority through the existing use component.
// No alternate signer, destination, peer, session or runtime flag is accepted.
type recoveryMessageV2 struct{ use *recoveryUseV2 }

func newRecoveryMessageV2(u *recoveryUseV2) (_ *recoveryMessageV2, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	assert.NotNil(u, errRecoveryMessage)
	assert.That(u.original != nil ||
		(u.permission != nil && u.permission.restore != nil), errRecoveryMessage)
	return &recoveryMessageV2{use: u}, nil
}

// u.read authenticates BOTH exact signed transcript halves and all current
// local evidence. Incoming bindings are never used as expectations.
func (m *recoveryMessageV2) read(tx storage.ReadTx) (
	_ recoveryMessageBindingV2, _ *recoveryMessageRecordV2, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	u := m.use
	session := try.To1(u.read(tx, true))
	assert.NotNil(session, errRecoveryMessage)
	sender := bytes.Equal(u.node().local, u.binding.Initiator)
	if sender {
		assert.That(session.State == recoveryuse.Ready, errRecoveryMessage)
	} else {
		assert.That(session.State == recoveryuse.Seen, errRecoveryMessage)
	}

	digest := key.HashTagged(
		recoverySessionDigestV2,
		try.To1(
			wire.Marshal([]any{uint8(1), session.Request, session.Response}),
		),
	)
	b := recoveryMessageBindingV2{Version: 1, Root: bytes.Clone(u.binding.Root),
		AcceptedDigest: bytes.Clone(u.binding.AcceptedDigest),
		Sender: bytes.Clone(
			u.binding.Initiator,
		), Recipient: bytes.Clone(u.binding.Responder),
		Session: digest[:]}

	raw, found := try.To2(tx.Get([]byte(recoveryMessageKey)))
	defer clear(raw)
	if !found {
		return b, nil, nil
	}
	var record recoveryMessageRecordV2
	try.To(decodeRecoveryMessage(raw, &record, recoveryMessageRecordLimit))
	try.To(m.validateRecord(record, b))
	return b, &record, nil
}

func (m *recoveryMessageV2) validateRecord(record recoveryMessageRecordV2,
	b recoveryMessageBindingV2,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	assert.Equal(record.Version, 1, errRecoveryMessage)
	try.To1(verifyRecoveryMessage(record.Envelope, b))
	if !bytes.Equal(m.use.node().local, b.Sender) {
		assert.SNotEmpty(record.Receipt, errRecoveryMessage)
	}
	if len(record.Receipt) != 0 {
		try.To(
			verifyRecoveryReceipt(
				record.Receipt,
				recoveryReceiptFor(b, record.Envelope),
			),
		)
	}
	return nil
}

func (m *recoveryMessageV2) snapshot() (
	b recoveryMessageBindingV2, record *recoveryMessageRecordV2, err error,
) {
	defer err2.Handle(&err, nil)

	r := m.use.node()
	try.To(m.use.inspectOriginal())

	try.To(r.destination.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)

		b, record = try.To2(m.read(tx))
		return nil
	}))
	return b, record, nil
}

// The owner lock is held by every caller, including exact retries. No service,
// signer, peer, Wallet or network operation occurs within the final transaction.
func (m *recoveryMessageV2) commit(ctx context.Context,
	b recoveryMessageBindingV2, before *recoveryMessageRecordV2,
	after recoveryMessageRecordV2,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	try.To(ctx.Err())
	r := m.use.node()
	binding := try.To1(wire.Marshal(b))
	prior := try.To1(wire.Marshal(before))
	defer clear(prior)
	raw := try.To1(wire.Marshal(after))
	defer clear(raw)
	assert.SShorter(raw, recoveryMessageRecordLimit+1, errRecoveryMessage)

	// Even an empty Bolt Update changes physical bytes. Exact duplicates instead
	// reauthenticate at a final View boundary, without any write or seal.
	if bytes.Equal(raw, prior) {
		try.To(r.destination.View(func(tx storage.ReadTx) (err error) {
			defer err2.Handle(&err, nil)

			currentBinding, current := try.To2(m.read(tx))
			assert.That(bytes.Equal(binding,
				try.To1(wire.Marshal(currentBinding))), errRecoveryMessage)
			assert.That(bytes.Equal(prior,
				try.To1(wire.Marshal(current))), errRecoveryMessage)
			try.To(ctx.Err())
			return nil
		}))
		return nil
	}

	try.To(r.destination.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)

		try.To(ctx.Err())
		currentBinding, current := try.To2(m.read(tx))
		assert.That(bytes.Equal(binding,
			try.To1(wire.Marshal(currentBinding))), errRecoveryMessage)
		assert.That(bytes.Equal(prior,
			try.To1(wire.Marshal(current))), errRecoveryMessage)
		try.To(m.validateRecord(after, currentBinding))

		try.To(tx.Put([]byte(recoveryMessageKey), raw))
		try.To(ctx.Err())
		return nil
	}))
	return nil
}

// Prepare persists before publishing owned bytes. Exact retries never sign or
// seal again. After ACK it refuses: no implicit redelivery of acknowledged text.
func (m *recoveryMessageV2) Prepare(
	ctx context.Context,
	text string,
) (_ []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	r := m.use.node()
	r.owner.Lock()
	defer r.owner.Unlock()

	try.To(ctx.Err())
	try.To(validateRecoveryText(text))
	assert.That(
		bytes.Equal(r.local, m.use.binding.Initiator),
		errRecoveryMessage,
	)
	b, before := try.To2(m.snapshot())
	if before != nil {
		p := try.To1(verifyRecoveryMessage(before.Envelope, b))
		assert.That(p.Text == text, errRecoveryMessage)
		assert.SLen(before.Receipt, 0, errRecoveryMessage)
		try.To(m.commit(ctx, b, before, *before))
		return bytes.Clone(before.Envelope), nil
	}

	p := recoveryMessagePayloadV2{Binding: b, Text: text}
	sig := try.To1(signRecoveryUse(m.use.signer, recoveryMessagePurposeV2, p))
	raw := try.To1(
		wire.Marshal(signedRecoveryMessageV2{Payload: p, Signature: sig}),
	)

	after := recoveryMessageRecordV2{Version: 1, Envelope: raw}
	try.To(m.commit(ctx, b, before, after))
	return bytes.Clone(raw), nil
}

// Observe the exact owned standby under its shared owner lock, never recursively
// call standby.Observe. This proves local service presence only at observation.
func (m *recoveryMessageV2) observeService(ctx context.Context) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	s := m.use.standby
	assert.NotNil(s, errRecoveryMessage)
	assert.ThatNot(s.closed, errRecoveryMessage)
	try.To(s.stopErr)
	assert.NotNil(s.service, errRecoveryMessage)
	try.Out(s.service.Observe(ctx)).
		Handle(func(error) error { return errRecoveryMessage })
	return nil
}

func (m *recoveryMessageV2) Accept(
	ctx context.Context,
	envelope []byte,
) (_ []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	r := m.use.node()
	r.owner.Lock()
	defer r.owner.Unlock()

	try.To(ctx.Err())
	assert.Nil(m.use.original, errRecoveryMessage)
	assert.That(
		bytes.Equal(r.local, m.use.binding.Responder),
		errRecoveryMessage,
	)
	assert.SShorter(envelope, recoveryuse.MaxMessageBytes+1, errRecoveryMessage)
	envelope = bytes.Clone(envelope)
	b, before := try.To2(m.snapshot())
	try.To1(verifyRecoveryMessage(envelope, b))
	try.To(m.observeService(ctx))
	if before != nil {
		assert.That(bytes.Equal(envelope, before.Envelope), errRecoveryMessage)
		try.To(m.commit(ctx, b, before, *before))
		return bytes.Clone(before.Receipt), nil
	}

	p := recoveryReceiptFor(b, envelope)
	sig := try.To1(signRecoveryUse(m.use.signer, recoveryReceiptPurposeV2, p))
	receipt := try.To1(
		wire.Marshal(signedRecoveryReceiptV2{Payload: p, Signature: sig}),
	)

	after := recoveryMessageRecordV2{
		Version:  1,
		Envelope: envelope,
		Receipt:  receipt,
	}
	try.To(m.commit(ctx, b, before, after))
	return bytes.Clone(receipt), nil
}

func (m *recoveryMessageV2) ObserveReceipt(
	ctx context.Context,
	receipt []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	r := m.use.node()
	r.owner.Lock()
	defer r.owner.Unlock()

	try.To(ctx.Err())
	assert.That(
		bytes.Equal(r.local, m.use.binding.Initiator),
		errRecoveryMessage,
	)
	assert.SShorter(receipt, recoveryuse.MaxMessageBytes+1, errRecoveryMessage)
	receipt = bytes.Clone(receipt)
	b, before := try.To2(m.snapshot())
	assert.NotNil(before, errRecoveryMessage)
	try.To(
		verifyRecoveryReceipt(receipt, recoveryReceiptFor(b, before.Envelope)),
	)
	if len(before.Receipt) != 0 {
		assert.That(bytes.Equal(receipt, before.Receipt), errRecoveryMessage)
	}

	after := *before
	after.Receipt = receipt
	try.To(m.commit(ctx, b, before, after))
	return nil
}

// Read exposes only an eligible local observation. Retained canceled or
// superseded bytes are inaccessible here; historical display is separate work.
func (m *recoveryMessageV2) Read(
	ctx context.Context,
) (_ *recoveryMessageRecordV2, err error) {
	defer err2.Handle(&err, nil)

	r := m.use.node()
	r.owner.Lock()
	defer r.owner.Unlock()

	try.To(ctx.Err())

	_, record := try.To2(m.snapshot())
	if bytes.Equal(r.local, m.use.binding.Responder) {
		try.To(m.observeService(ctx))
	}
	try.To(ctx.Err())
	return record, nil
}
