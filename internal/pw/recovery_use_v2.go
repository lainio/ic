package pw

import (
	"bytes"
	"context"
	"crypto/rand"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/nodeidentity"
	"github.com/lainio/ic/internal/policy"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

// Trusted development composition fixes a recovered participant or surviving
// original initiator. Every operation and Close borrows its owner mutex.
// No peer Node, Wallet read, request-selected key or active flag is available.
type recoveryUseV2 struct {
	permission    *permissionRecoveryV2
	original      *recoveryUseLocalV2
	initiatorRole wallet.Role
	standby       *standbyActivationV2
	signer        key.Handle
	binding       recoveryUseBindingV2
	evidence      []byte
	closed        bool
}

func newRecoveryUseV2(p *permissionRecoveryV2, initiator wallet.Role,
	wrappingKey []byte, standby *standbyActivationV2,
) (_ *recoveryUseV2, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	assert.NotNil(p, errRecoveryUse)
	assert.NotNil(p.restore, errRecoveryUse)
	assert.That(initiator == wallet.Requester || initiator == wallet.Target,
		errRecoveryUse)
	r := p.restore
	r.owner.Lock()
	defer r.owner.Unlock()
	if standby != nil {
		assert.That(standby.restore == r, errRecoveryUse)
	}
	u := &recoveryUseV2{
		permission:    p,
		initiatorRole: initiator,
		standby:       standby,
	}
	var identity []byte
	defer func() { clear(identity) }()
	try.To(r.destination.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)

		u.binding, u.evidence, identity = try.To3(u.localEvidence(tx, false))
		// Authenticate any persisted local observation.
		try.To1(u.read(tx, false))
		return nil
	}))
	u.signer = try.To1(nodeidentity.OpenRecoveryMaterial(identity,
		wrappingKey, r.local))
	return u, nil
}

// This pure local read checks the complete deny-set even for terminal state.
// Fingerprinting excludes mutable holding/lifecycle, but includes exact history,
// companion, assertion and all staging. No private material enters diagnostics.
func (u *recoveryUseV2) localEvidence(tx storage.ReadTx, permits bool) (
	_ recoveryUseBindingV2, _ []byte, _ []byte, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	if u.original != nil {
		return u.originalEvidence(tx, permits)
	}

	r := u.node()
	p := try.To1(readInactivePermission(tx))
	assert.NotNil(p, errRecoveryUse)
	h, m := try.To2(validateInactivePermission(tx, r.root, r.local, r.role, *p))
	defer m.clear()
	saved := try.To1(readLocalHistoryV2(tx, r.root, r.local,
		r.role == wallet.Requester))
	assert.Equal(saved.version, uint8(2), errRecoveryUse)
	assert.That(saved.accepted, errRecoveryUse)
	try.To(noFirstUseV2(tx))

	peer := saved.binding.Requester
	if r.role == wallet.Requester {
		peer = saved.binding.Target
	}
	denied := try.To1(policy.IsDeniedInTx(tx, r.root, r.local, peer))
	if permits {
		assert.ThatNot(u.closed, errRecoveryUse)
		assert.That(saved.held, errRecoveryUse)
		assert.That(p.State == recoveryApplied, errRecoveryUse)
		assert.ThatNot(denied, errRecoveryUse)
	}

	initiator, responder := saved.binding.Requester, saved.binding.Target
	if u.initiatorRole == wallet.Target {
		initiator, responder = responder, initiator
	}
	contact := m.Own
	if bytes.Equal(initiator, r.local) {
		contact = m.Peer
	}
	var signed SignedRecoveryContactV2
	try.To(wire.UnmarshalCanonical(&signed, contact))
	assert.That(bytes.Equal(signed.Payload.Owner, responder), errRecoveryUse)
	digest := key.HashTagged(outgoingHistoryPurposeV2, h.AcceptedRecord)
	binding := recoveryUseBindingV2{Version: 1, Root: bytes.Clone(r.root),
		Requester: bytes.Clone(saved.binding.Requester),
		Target:    bytes.Clone(saved.binding.Target), AcceptedDigest: digest[:],
		Initiator: bytes.Clone(initiator), Responder: bytes.Clone(responder),
		Hostname: signed.Payload.ServiceID}

	raw := try.To1(wire.Marshal([]any{h.Role, h.AcceptedRecord, h.Companion,
		p.Assertion, m}))
	defer clear(raw)
	fingerprint := key.HashTagged("pw-recovery-use-local-evidence/v1", raw)
	return binding, fingerprint[:], bytes.Clone(m.Identity), nil
}

func (u *recoveryUseV2) recordBinding() recoveryuse.Binding {
	r := u.node()
	peer := u.binding.Initiator
	if bytes.Equal(peer, r.local) {
		peer = u.binding.Responder
	}
	return recoveryuse.Binding{Root: bytes.Clone(r.root),
		Local: bytes.Clone(r.local), Peer: bytes.Clone(peer),
		AcceptedDigest: bytes.Clone(u.binding.AcceptedDigest),
		Initiator:      bytes.Clone(u.binding.Initiator)}
}

func (u *recoveryUseV2) read(tx storage.ReadTx, permits bool) (
	_ *recoveryuse.Record, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	b, fingerprint, identity := try.To3(u.localEvidence(tx, permits))
	defer clear(identity)
	assert.That(bytes.Equal(fingerprint, u.evidence), errRecoveryUse)
	assert.That(bytes.Equal(try.To1(wire.Marshal(b)),
		try.To1(wire.Marshal(u.binding))), errRecoveryUse)
	r := u.node()
	record := try.To1(recoveryuse.Read(tx, r.root, r.local))
	if record == nil {
		return nil, nil
	}
	assert.That(bytes.Equal(try.To1(wire.Marshal(record.Binding)),
		try.To1(wire.Marshal(u.recordBinding()))), errRecoveryUse)
	if len(record.Request) != 0 {
		p := try.To1(verifyRecoveryUseRequest(record.Request, u.binding))
		assert.Equal(p.Attempt, record.Attempt, errRecoveryUse)
		assert.ThatNot(
			bytes.Equal(p.Nonce, record.PreviousNonce),
			errRecoveryUse,
		)
		if len(record.Response) != 0 {
			try.To(verifyRecoveryUseResponse(record.Response,
				recoveryUseResponse(p, record.Request)))
		}
	}
	return record, nil
}

func (u *recoveryUseV2) snapshot() (_ *recoveryuse.Record, err error) {
	defer err2.Handle(&err, nil)

	try.To(u.inspectOriginal())
	var record *recoveryuse.Record
	try.To(
		u.node().destination.View(
			func(tx storage.ReadTx) (err error) {
				defer err2.Handle(&err, nil)

				record = try.To1(u.read(tx, true))
				return nil
			},
		),
	)
	return record, nil
}

// Final Update has no signing, observation, callback, Wallet or nested tx.
func (u *recoveryUseV2) commit(ctx context.Context, before *recoveryuse.Record,
	after recoveryuse.Record,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	try.To(ctx.Err())
	return u.node().destination.Update(
		func(tx storage.WriteTx) (err error) {
			defer err2.Handle(&err, nil)

			try.To(ctx.Err())
			current := try.To1(u.read(tx, true))
			assert.That(bytes.Equal(try.To1(wire.Marshal(current)),
				try.To1(wire.Marshal(before))), errRecoveryUse)

			try.To(recoveryuse.Put(tx, after))
			// No outgoing bytes or success before commit admission.
			try.To(ctx.Err())
			return nil
		},
	)
}

func (u *recoveryUseV2) SendUse(ctx context.Context) (_ []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	r := u.node()
	r.owner.Lock()
	defer r.owner.Unlock()

	try.To(ctx.Err())
	assert.That(bytes.Equal(r.local, u.binding.Initiator), errRecoveryUse)

	before := try.To1(u.snapshot())
	after := recoveryuse.Record{Version: 1, Binding: u.recordBinding()}
	if before != nil {
		assert.That(before.State == recoveryuse.Idle, errRecoveryUse)
		after = *before
	}

	nonce := make([]byte, 32)
	try.To1(rand.Read(nonce))
	assert.ThatNot(bytes.Equal(nonce, after.PreviousNonce), errRecoveryUse)
	p := recoveryUseRequestV2{
		Binding: u.binding,
		Attempt: after.Attempt,
		Nonce:   nonce,
	}
	sig := try.To1(signRecoveryUse(u.signer, recoveryUseRequestPurposeV2, p))
	raw := try.To1(
		wire.Marshal(signedRecoveryUseRequestV2{Payload: p, Signature: sig}),
	)
	try.To1(verifyRecoveryUseRequest(raw, u.binding))

	after.State, after.Request = recoveryuse.Await, raw
	try.To(u.commit(ctx, before, after))
	return bytes.Clone(raw), nil
}

func (u *recoveryUseV2) RespondUse(ctx context.Context, request []byte) (
	_ []byte, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	r := u.node()
	r.owner.Lock()
	defer r.owner.Unlock()

	try.To(ctx.Err())
	assert.Nil(u.original, errRecoveryUse)
	assert.That(bytes.Equal(r.local, u.binding.Responder), errRecoveryUse)
	assert.SShorter(request, recoveryuse.MaxMessageBytes+1, errRecoveryUse)
	request = bytes.Clone(request)
	p := try.To1(verifyRecoveryUseRequest(request, u.binding))
	before := try.To1(u.snapshot())
	after := recoveryuse.Record{Version: 1, Binding: u.recordBinding(),
		State: recoveryuse.Seen, Attempt: p.Attempt, Request: request}
	if before != nil {
		assert.That(before.State == recoveryuse.Seen, errRecoveryUse)
		assert.That(p.Attempt > before.Attempt, errRecoveryUse)
		previous := try.To1(verifyRecoveryUseRequest(before.Request, u.binding))
		assert.ThatNot(bytes.Equal(p.Nonce, previous.Nonce), errRecoveryUse)
		after.PreviousNonce = bytes.Clone(previous.Nonce)
	}

	assert.NotNil(u.standby, errRecoveryUse)
	assert.ThatNot(u.standby.closed, errRecoveryUse)
	try.To(u.standby.stopErr)
	assert.NotNil(u.standby.service, errRecoveryUse)
	// Start authenticated this exact own declaration. The shared owner lock
	// protects the owned handle; calling standby.Observe would recursively lock.
	try.To(u.standby.service.Observe(ctx))

	response := recoveryUseResponse(p, request)
	sig := try.To1(
		signRecoveryUse(u.signer, recoveryUseResponsePurposeV2, response),
	)
	raw := try.To1(wire.Marshal(signedRecoveryUseResponseV2{
		Payload: response, Signature: sig}))
	try.To(verifyRecoveryUseResponse(raw, response))

	after.Response = raw
	try.To(u.commit(ctx, before, after))
	return bytes.Clone(raw), nil
}

func (u *recoveryUseV2) ReceiveUse(
	ctx context.Context,
	response []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	r := u.node()
	r.owner.Lock()
	defer r.owner.Unlock()

	try.To(ctx.Err())
	assert.That(bytes.Equal(r.local, u.binding.Initiator), errRecoveryUse)

	before := try.To1(u.snapshot())
	assert.NotNil(before, errRecoveryUse)
	assert.That(before.State == recoveryuse.Await, errRecoveryUse)
	p := try.To1(verifyRecoveryUseRequest(before.Request, u.binding))
	assert.SShorter(response, recoveryuse.MaxMessageBytes+1, errRecoveryUse)
	response = bytes.Clone(response)
	try.To(
		verifyRecoveryUseResponse(
			response,
			recoveryUseResponse(p, before.Request),
		),
	)

	after := *before
	after.State, after.Response = recoveryuse.Ready, response
	return u.commit(ctx, before, after)
}

func (u *recoveryUseV2) TimeoutUse(ctx context.Context) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	r := u.node()
	r.owner.Lock()
	defer r.owner.Unlock()

	try.To(ctx.Err())
	assert.That(bytes.Equal(r.local, u.binding.Initiator), errRecoveryUse)

	before := try.To1(u.snapshot())
	assert.NotNil(before, errRecoveryUse)
	assert.That(before.State == recoveryuse.Await, errRecoveryUse)
	p := try.To1(verifyRecoveryUseRequest(before.Request, u.binding))
	after := *before
	after.State, after.Request, after.Response = recoveryuse.Canceled, nil, nil
	after.PreviousNonce = nil
	if before.Attempt == 0 {
		after.State, after.Attempt = recoveryuse.Idle, 1
		after.PreviousNonce = bytes.Clone(p.Nonce)
	}
	return u.commit(ctx, before, after)
}

// Read reports only an authenticated LOCAL observation, never PWOpen, current
// peer permission, reachability, device authority or message usability.
func (u *recoveryUseV2) Read() (_ *recoveryuse.Record, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	r := u.node()
	r.owner.Lock()
	defer r.owner.Unlock()

	assert.ThatNot(u.closed, errRecoveryUse)
	try.To(u.inspectOriginal())

	var record *recoveryuse.Record
	try.To(r.destination.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)

		record = try.To1(u.read(tx, false))
		if record != nil && record.State != recoveryuse.Canceled {
			try.To1(u.read(tx, true))
		}
		return nil
	}))
	return record, nil
}

func (u *recoveryUseV2) Close() {
	u.node().owner.Lock()
	defer u.node().owner.Unlock()

	u.closed, u.signer = true, nil
}
