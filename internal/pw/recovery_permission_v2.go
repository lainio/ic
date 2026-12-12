package pw

import (
	"bytes"
	"context"
	"sync"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/policy"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

const permissionPurposeV2 = "pw-local-permission-baseline/v1"
const permissionCompanionPurposeV2 = "pw-local-permission-companion/v1"

// A fixed canonical assertion, not a general policy or trust model. The trust
// profile names the implementation's restricted no-recorded-trust case; it
// does not encode unknown trust as a factual recovered false value.
type localPermissionV2 struct {
	_               struct{} `cbor:",toarray"`
	Version         uint8
	Root            key.Public
	Local           key.Public
	Peer            key.Public
	Role            wallet.Role
	Generation      uint8
	AcceptedDigest  []byte
	CompanionDigest []byte
	Policy          string
	TrustProfile    string
}

type signedLocalPermissionV2 struct {
	_         struct{} `cbor:",toarray"`
	Payload   localPermissionV2
	Signature key.Signature
}

// capturePermissionBaselineV2 is invoked only by test composition in this
// increment. Trusted composition supplies the original Vault, independent pins,
// installed identity signer and SAME owner mutation/signer/lifecycle boundary.
// Every source mutation and close must share owner. Snapshot and signing stay
// under it, with signing outside the transaction. No first-use guard is needed.
// The declaration authenticates trusted original capture, not a hostile Node's
// truth or absence of subsequent Deny/Delete. Restored history never suffices.
func capturePermissionBaselineV2(
	ctx context.Context,
	source *storage.Vault,
	owner *sync.Mutex,
	signer key.Handle,
	root, local key.Public,
	role wallet.Role,
) (_ []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error {
		return wallet.ErrPermissionBaseline
	})
	assert.NotNil(source)
	assert.NotNil(owner)
	assert.INotNil(signer)
	assert.That(validPublic(root))
	assert.That(validPublic(local))
	assert.That(role == wallet.Requester || role == wallet.Target)
	root, local = bytes.Clone(root), bytes.Clone(local)
	owner.Lock()
	defer owner.Unlock()
	try.To(ctx.Err())
	var h wallet.EstablishedPWHistoryV2
	var peer key.Public
	try.To(source.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		assert.ThatNot(try.To1(tx.HasChild([]byte(inactiveRecoveryNamespace))))
		history := try.To1(readLocalHistoryV2(tx, root, local,
			role == wallet.Requester))
		assert.Equal(history.version, 2)
		assert.That(history.accepted)
		assert.That(history.held)
		peer = history.binding.Requester
		companionKey := invitationKey
		if role == wallet.Requester {
			peer, companionKey = history.binding.Target, attemptKey
		}
		assert.ThatNot(try.To1(policy.IsDeniedInTx(tx, root, local, peer)))
		accepted, found := try.To2(tx.Get([]byte(acceptedKey)))
		assert.That(found)
		companion, found := try.To2(tx.Get([]byte(companionKey)))
		assert.That(found)
		h = wallet.EstablishedPWHistoryV2{Role: role,
			AcceptedRecord: bytes.Clone(
				accepted,
			), Companion: bytes.Clone(companion)}
		try.To(ctx.Err())
		return nil
	}))
	accepted := key.HashTagged(outgoingHistoryPurposeV2, h.AcceptedRecord)
	companion := key.HashTagged(permissionCompanionPurposeV2, h.Companion)
	p := localPermissionV2{Version: 1, Root: root, Local: local, Peer: peer,
		Role: role, AcceptedDigest: accepted[:], CompanionDigest: companion[:],
		Policy: wallet.BaselineAllow, TrustProfile: wallet.NoRecordedTrustProfile}
	digest := key.HashTagged(permissionPurposeV2, try.To1(wire.Marshal(p)))
	try.To(ctx.Err())
	sig := try.Out1(signer.Sign(digest[:])).Handle(func(error) error {
		return wallet.ErrPermissionBaseline
	}).Val1
	raw := try.To1(
		wire.Marshal(signedLocalPermissionV2{Payload: p, Signature: sig}),
	)
	defer clear(raw)
	try.To((PermissionBaselineVerifierV2{}).VerifyPermissionBaseline(
		root, local, role, h, raw))
	try.To(ctx.Err())
	return bytes.Clone(raw), nil
}

// PermissionBaselineVerifierV2 is pure evidence checking: no Node, policy,
// signer, trust synthesis, peer lookup or network access occurs here.
type PermissionBaselineVerifierV2 struct{}

var _ wallet.PermissionBaselineVerifier = PermissionBaselineVerifierV2{}

func (PermissionBaselineVerifierV2) VerifyPermissionBaseline(root, local []byte,
	role wallet.Role, h wallet.EstablishedPWHistoryV2, raw []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error {
		return wallet.ErrPermissionBaseline
	})
	assert.That(role == wallet.Requester || role == wallet.Target)
	assert.Equal(h.Role, role)
	assert.SNotEmpty(h.AcceptedRecord)
	assert.SShorter(h.AcceptedRecord, wallet.MaxAcceptedRecordBytes+1)
	assert.SNotEmpty(h.Companion)
	assert.SShorter(h.Companion, wallet.MaxCompanionBytes+1)
	try.To((HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(root, local, h))
	assert.SNotEmpty(raw)
	assert.SShorter(raw, wallet.MaxPermissionAssertionBytes+1)
	var s signedLocalPermissionV2
	try.Out(wire.DecMode.Unmarshal(raw, &s)).Handle(func(error) error {
		return wallet.ErrPermissionBaseline
	})
	canonical := try.To1(wire.Marshal(s))
	defer clear(canonical)
	assert.That(bytes.Equal(raw, canonical))
	p := s.Payload
	assert.Equal(p.Version, 1)
	assert.Equal(p.Generation, 0)
	assert.Equal(p.Role, role)
	assert.That(p.Policy == wallet.BaselineAllow)
	assert.That(p.TrustProfile == wallet.NoRecordedTrustProfile)
	assert.That(bytes.Equal(p.Root, root))
	assert.That(bytes.Equal(p.Local, local))
	r := try.To1(decodeHistoryRecord(h.AcceptedRecord))
	var request SignedEstablishmentV2
	try.To(wire.UnmarshalCanonical(&request, r.Request))
	peer := request.Payload.Requester
	if role == wallet.Requester {
		peer = request.Payload.Target
	}
	assert.That(bytes.Equal(p.Peer, peer))
	accepted := key.HashTagged(outgoingHistoryPurposeV2, h.AcceptedRecord)
	companion := key.HashTagged(permissionCompanionPurposeV2, h.Companion)
	assert.That(bytes.Equal(p.AcceptedDigest, accepted[:]))
	assert.That(bytes.Equal(p.CompanionDigest, companion[:]))
	assert.SNotEmpty(s.Signature)
	assert.SShorter(s.Signature, 73)
	digest := key.HashTagged(permissionPurposeV2, try.To1(wire.Marshal(p)))
	assert.That(s.Signature.Verify(local, digest[:]))
	return nil
}
