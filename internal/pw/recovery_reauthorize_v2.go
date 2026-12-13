package pw

import (
	"bytes"
	"context"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/policy"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

const inactivePermissionKey = "permission-0"
const maxInactivePermissionBytes = wallet.MaxPermissionAssertionBytes + 80

type recoveryPermissionState string

const (
	recoveryPending recoveryPermissionState = "Pending"
	recoveryApplied recoveryPermissionState = "Applied"
	recoveryDeleted recoveryPermissionState = "Deleted"
)

// This is a local fixed-point reapplication guard, not a recovery grant or a
// general policy class. The signed historical Allow is immutable. A local Deny
// remains independent; Deleted is terminal even if AllowLocal removes Deny.
type inactivePermissionRecord struct {
	_         struct{} `cbor:",toarray"`
	Version   uint8
	Assertion []byte
	// Local digest binds the staged bytes for Wallet-independent Delete. It is
	// neither the private Wallet marker binding nor a release credential.
	MaterialDigest []byte
	State          recoveryPermissionState
}

type permissionRecoveryV2 struct {
	restore *inactiveBaselineRestoreV2
	access  *wallet.PermissionRestoreAccess
}

func newPermissionRecoveryV2(r *inactiveBaselineRestoreV2) (
	_ *permissionRecoveryV2, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.NotNil(r, errInactiveBaseline)
	a := try.To1(r.access.PermissionRestore(PermissionBaselineVerifierV2{}))
	return &permissionRecoveryV2{r, a}, nil
}

// Restore installs historical Allow and Pending beside exact inactive material
// in the SAME Update. It grants no holding or operational authority.
func (p *permissionRecoveryV2) Restore(ctx context.Context,
	credential []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	r := p.restore
	r.owner.Lock()
	defer r.owner.Unlock()

	m := try.To1(p.access.ReleaseConfirmedPermission(ctx, credential))
	defer m.Clear()
	try.To((PermissionBaselineVerifierV2{}).VerifyPermissionBaseline(
		r.root, r.local, r.role, m.Base.History, m.Assertion))
	raw := try.To1(encodeInactiveBaseline(m.Base))
	defer clear(raw)
	digest := key.HashTagged("pw-inactive-recovery-material/v1", raw)
	record := inactivePermissionRecord{Version: 1, Assertion: m.Assertion,
		MaterialDigest: digest[:], State: recoveryPending}
	permission := try.To1(wire.Marshal(record))
	defer clear(permission)

	try.To(ctx.Err())
	return r.destination.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		try.To(ctx.Err())
		try.To(requireInactiveDestination(tx))
		try.To(installInactiveHistoryV2(tx, r.root, r.local, m.Base.History))
		ns := try.To1(tx.EnsureChild([]byte(inactiveRecoveryNamespace)))
		try.To(ns.Put([]byte(inactiveRecoveryKey), raw))
		try.To(ns.Put([]byte(inactivePermissionKey), permission))
		try.To(ctx.Err())
		return nil
	})
}

// Reauthorize requires explicit designated-Wallet authorization for this fixed
// PW. The owner lock spans release through commit; no peer, signer or service
// is needed. A successful transition writes ONLY holding and Applied.
func (p *permissionRecoveryV2) Reauthorize(ctx context.Context,
	credential []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	r := p.restore
	r.owner.Lock()
	defer r.owner.Unlock()

	m := try.To1(p.access.ReleaseConfirmedPermission(ctx, credential))
	defer m.Clear()

	try.To(ctx.Err())
	return r.destination.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		try.To(ctx.Err())
		record := try.To1(readInactivePermission(tx))
		assert.NotNil(record, errInactiveBaseline)
		assert.That(record.State == recoveryPending, errInactiveBaseline)
		h, material := try.To2(validateInactivePermission(tx, r.root, r.local,
			r.role, *record))
		defer material.clear()
		assert.That(
			bytes.Equal(record.Assertion, m.Assertion),
			errInactiveBaseline,
		)
		assert.Equal(h.Role, m.Base.History.Role, errInactiveBaseline)
		assert.That(bytes.Equal(h.AcceptedRecord, m.Base.History.AcceptedRecord),
			errInactiveBaseline)
		assert.That(bytes.Equal(h.Companion, m.Base.History.Companion),
			errInactiveBaseline)
		assert.That(
			bytes.Equal(material.Identity, m.Base.Identity.WrappedRecord),
			errInactiveBaseline,
		)
		assert.That(bytes.Equal(material.Own, m.Base.Contacts.OwnDeclaration),
			errInactiveBaseline)
		assert.That(bytes.Equal(material.Peer, m.Base.Contacts.PeerDeclaration),
			errInactiveBaseline)
		assert.That(bytes.Equal(material.Token, m.Base.Activation.Token),
			errInactiveBaseline)

		saved := try.To1(readLocalHistoryV2(tx, r.root, r.local,
			r.role == wallet.Requester))
		assert.ThatNot(saved.held, errInactiveBaseline)
		try.To(noFirstUseV2(tx))
		companion, peer := invitationKey, saved.binding.Requester
		if r.role == wallet.Requester {
			companion, peer = attemptKey, saved.binding.Target
		}
		// Current Deny is independently validated in its entirety. Its absence
		// never supplies the positive Allow; the authenticated assertion does.
		assert.ThatNot(try.To1(policy.IsDeniedInTx(tx, r.root, r.local, peer)),
			errInactiveBaseline)
		try.To(tx.Each(func(k, raw []byte) (err error) {
			defer clear(raw)
			defer err2.Handle(&err, nil)
			name := string(k)
			assert.That(name == acceptedKey || name == companion ||
				name == "local-denied-peers-v1", errInactiveBaseline)
			return nil
		}))
		for _, name := range inactiveForbiddenNamespaces {
			if name != acceptedKey && name != companion &&
				name != inactiveRecoveryNamespace &&
				name != "local-denied-peers-v1" {
				assert.ThatNot(
					try.To1(tx.HasChild([]byte(name))),
					errInactiveBaseline,
				)
			}
		}

		payload := acceptedPayloadV2(saved.binding, saved.request)
		held := try.To1(wire.Marshal(heldRecord{Version: 2,
			RequestDigest: payload.RequestDigest}))
		try.To(tx.Put([]byte(heldKey), held))
		record.State = recoveryApplied
		ns := try.To1(tx.EnsureChild([]byte(inactiveRecoveryNamespace)))
		try.To(
			ns.Put(
				[]byte(inactivePermissionKey),
				try.To1(wire.Marshal(record)),
			),
		)
		try.To(ctx.Err()) // Final callback success admits commit.
		return nil
	})
}

// Absence supports the original four-archive profile. Occupied malformed state
// (including a wrong-kind slot) is never treated as absence.
func readInactivePermission(tx storage.ReadTx) (
	_ *inactivePermissionRecord, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	if !try.To1(tx.HasChild([]byte(inactiveRecoveryNamespace))) {
		return nil, nil
	}
	ns := try.To1(tx.Child([]byte(inactiveRecoveryNamespace)))
	raw, found := try.To2(ns.Get([]byte(inactivePermissionKey)))
	defer clear(raw)
	if !found {
		return nil, nil
	}
	assert.SNotEmpty(raw, errInactiveBaseline)
	assert.SShorter(raw, maxInactivePermissionBytes+1, errInactiveBaseline)
	var record inactivePermissionRecord
	try.Out(wire.DecMode.Unmarshal(raw, &record)).Handle(func(error) error {
		return errInactiveBaseline
	})
	canonical := try.To1(wire.Marshal(record))
	defer clear(canonical)
	assert.That(bytes.Equal(raw, canonical), errInactiveBaseline)
	assert.Equal(record.Version, 1, errInactiveBaseline)
	assert.SLen(record.MaterialDigest, 32, errInactiveBaseline)
	assert.SNotEmpty(record.Assertion, errInactiveBaseline)
	assert.SShorter(record.Assertion, wallet.MaxPermissionAssertionBytes+1,
		errInactiveBaseline)
	assert.That(
		record.State == recoveryPending || record.State == recoveryApplied ||
			record.State == recoveryDeleted,
		errInactiveBaseline,
	)
	return &record, nil
}

// Pure local validation: no Wallet, signer, filesystem or Tor callback. The
// returned staging is owned. Reauthorization additionally compares it with the
// exact full Wallet-validated material inside its final Update.
func validateInactivePermission(tx storage.ReadTx, root, local key.Public,
	role wallet.Role, record inactivePermissionRecord,
) (_ wallet.EstablishedPWHistoryV2, _ inactiveRecoveryMaterial, err error) {
	defer assert.PushAsserter(assert.Plain)()
	var material inactiveRecoveryMaterial
	defer err2.Handle(&err, err2.Err(func(error) { material.clear() }),
		func(p any) { material.clear(); panic(p) })
	companion := invitationKey
	if role == wallet.Requester {
		companion = attemptKey
	}
	accepted, found := try.To2(tx.Get([]byte(acceptedKey)))
	assert.That(found, errInactiveBaseline)
	other, found := try.To2(tx.Get([]byte(companion)))
	assert.That(found, errInactiveBaseline)
	h := wallet.EstablishedPWHistoryV2{Role: role, AcceptedRecord: accepted,
		Companion: other}
	try.To((PermissionBaselineVerifierV2{}).VerifyPermissionBaseline(
		root, local, role, h, record.Assertion))
	material = try.To1(readInactiveRecoveryMaterial(tx))
	staged := try.To1(wire.Marshal(material))
	defer clear(staged)
	digest := key.HashTagged("pw-inactive-recovery-material/v1", staged)
	assert.That(
		bytes.Equal(record.MaterialDigest, digest[:]),
		errInactiveBaseline,
	)
	try.To((RecoveryContactsVerifierV2{}).VerifyRecoveryContactsV2(root, local,
		role, h, wallet.RecoveryContactsV2{OwnDeclaration: material.Own,
			PeerDeclaration: material.Peer}))
	ns := try.To1(tx.Child([]byte(inactiveRecoveryNamespace)))
	try.To(ns.Each(func(k, raw []byte) (err error) {
		defer clear(raw)
		defer err2.Handle(&err, nil)
		assert.That(string(k) == inactiveRecoveryKey ||
			string(k) == inactivePermissionKey, errInactiveBaseline)
		return nil
	}))
	return h, material, nil
}

func deleteRecoveredPermission(tx storage.WriteTx, root, local key.Public,
	role wallet.Role, record *inactivePermissionRecord, held bool,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	h, material := try.To2(validateInactivePermission(tx, root, local, role,
		*record))
	defer material.clear()
	history := try.To1(decodeHistoryRecord(h.AcceptedRecord))
	var request SignedEstablishmentV2
	try.To(wire.UnmarshalCanonical(&request, history.Request))
	peer := request.Payload.Requester
	if role == wallet.Requester {
		peer = request.Payload.Target
	}
	try.To1(recoveryuse.CancelInTx(tx, root, local, peer))
	if record.State == recoveryDeleted {
		assert.ThatNot(held, errInactiveBaseline)
		return errHeldUnchanged
	}
	if record.State == recoveryPending {
		assert.ThatNot(held, errInactiveBaseline)
	}
	try.To(tx.Delete([]byte(heldKey)))
	record.State = recoveryDeleted
	ns := try.To1(tx.EnsureChild([]byte(inactiveRecoveryNamespace)))
	return ns.Put([]byte(inactivePermissionKey), try.To1(wire.Marshal(record)))
}
