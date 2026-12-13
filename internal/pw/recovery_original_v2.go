package pw

import (
	"bytes"
	"context"
	"errors"
	"sync"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/device"
	"github.com/lainio/ic/internal/policy"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

const originalRecoveryContactsKey = "original-recovery-contacts-v1"
const originalRecoveryContactsLimit = 2*wallet.MaxRecoveryContactBytes + 32

var errOriginalContactsUnchanged = errors.New("original contacts unchanged")

// Only public declarations are retained. History and its exact role companion
// remain in their original slots; this record cannot confer permission.
type originalRecoveryContactsV2 struct {
	_         struct{} `cbor:",toarray"`
	Version   uint8
	Own, Peer []byte
}

// The two actual compositions share only local storage, serialization and pins.
// This is not a restore capability or an injectable authorization policy.
type recoveryUseLocalV2 struct {
	destination *storage.Vault
	owner       *sync.Mutex
	root, local key.Public
	role        wallet.Role
}

func (u *recoveryUseV2) node() recoveryUseLocalV2 {
	if u.original != nil {
		return *u.original
	}

	r := u.permission.restore
	return recoveryUseLocalV2{r.destination, r.owner, r.root, r.local, r.role}
}

// The caller is the authorized local owner composition, with the same mutex
// used by policy, holding, signer and process lifecycle operations. The signer
// is already installed. No declaration is signed and no Wallet is consulted.
func retainOriginalRecoveryContactsV2(ctx context.Context,
	vault *storage.Vault, owner *sync.Mutex, root, local key.Public,
	role wallet.Role, signer key.Handle, pair wallet.RecoveryContactsV2,
) (_ bool, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	n := try.To1(originalRecoveryNodeV2(vault, owner, root, local, role))
	n.owner.Lock()
	defer n.owner.Unlock()

	try.To(ctx.Err())
	try.To(inspectOriginalSignerV2(n, signer))

	assert.SShorter(pair.OwnDeclaration, wallet.MaxRecoveryContactBytes+1,
		errRecoveryUse)
	assert.SShorter(pair.PeerDeclaration, wallet.MaxRecoveryContactBytes+1,
		errRecoveryUse)
	record := originalRecoveryContactsV2{
		Version: 1,
		Own:     bytes.Clone(pair.OwnDeclaration),
		Peer:    bytes.Clone(pair.PeerDeclaration),
	}
	raw := try.To1(wire.Marshal(record))
	assert.SShorter(raw, originalRecoveryContactsLimit+1, errRecoveryUse)

	changed := true
	try.Out(n.destination.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)

		try.To(ctx.Err())
		_, h := try.To2(originalRecoveryHistoryV2(tx, n, true))
		try.To((RecoveryContactsVerifierV2{}).VerifyRecoveryContactsV2(
			n.root, n.local, n.role, h, wallet.RecoveryContactsV2{
				OwnDeclaration: record.Own, PeerDeclaration: record.Peer}))
		prior, found := try.To2(readOriginalRecoveryContactsV2(tx, n, h))
		if found {
			canonical := try.To1(wire.Marshal(prior))
			assert.That(bytes.Equal(raw, canonical), errRecoveryUse)
			return errOriginalContactsUnchanged
		}

		try.To(tx.Put([]byte(originalRecoveryContactsKey), raw))
		try.To(ctx.Err())
		return nil
	})).HandleIf(errOriginalContactsUnchanged, func(error) error {
		changed = false
		return nil
	}).Handle()
	return changed, nil
}

func originalRecoveryNodeV2(vault *storage.Vault, owner *sync.Mutex,
	root, local key.Public, role wallet.Role,
) (_ recoveryUseLocalV2, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	assert.NotNil(vault, errRecoveryUse)
	assert.NotNil(owner, errRecoveryUse)
	assert.That(validPublic(root), errRecoveryUse)
	assert.That(validPublic(local), errRecoveryUse)
	assert.That(
		role == wallet.Requester || role == wallet.Target,
		errRecoveryUse,
	)
	return recoveryUseLocalV2{destination: vault, owner: owner,
		root: bytes.Clone(root), local: bytes.Clone(local), role: role}, nil
}

func inspectOriginalSignerV2(
	n recoveryUseLocalV2,
	signer key.Handle,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	state := try.To1(device.InspectLocal(n.destination, n.root, n.local,
		localSigner{signer}))
	assert.That(state.Authorized, errRecoveryUse)
	assert.That(state.Usable, errRecoveryUse)
	return nil
}

// This runs only outside storage callbacks, while the shared owner is locked.
func (u *recoveryUseV2) inspectOriginal() (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	if u.original != nil {
		assert.ThatNot(u.closed, errRecoveryUse)
		try.To(inspectOriginalSignerV2(*u.original, u.signer))
	}
	return nil
}

func originalRecoveryHistoryV2(tx storage.ReadTx, n recoveryUseLocalV2,
	permits bool,
) (_ localHistoryV2, _ wallet.EstablishedPWHistoryV2, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	// Reject even the earlier four-archive restore without permission staging.
	staged := try.To1(tx.HasChild([]byte(inactiveRecoveryNamespace)))
	assert.ThatNot(staged, errRecoveryUse)
	_, staged = try.To2(tx.Get([]byte(inactiveRecoveryNamespace)))
	assert.ThatNot(staged, errRecoveryUse)

	saved := try.To1(readLocalHistoryV2(tx, n.root, n.local,
		n.role == wallet.Requester))
	assert.Equal(saved.version, uint8(2), errRecoveryUse)
	assert.That(saved.accepted, errRecoveryUse)

	peer := saved.binding.Requester
	if n.role == wallet.Requester {
		peer = saved.binding.Target
	}
	denied := try.To1(policy.IsDeniedInTx(tx, n.root, n.local, peer))
	if permits {
		assert.That(saved.held, errRecoveryUse)
		assert.ThatNot(denied, errRecoveryUse)
		try.To(contactGuardsV2(tx, saved.binding, n.role == wallet.Requester))
	}

	accepted, found := try.To2(tx.Get([]byte(acceptedKey)))
	assert.That(found, errRecoveryUse)
	companionKey := invitationKey
	if n.role == wallet.Requester {
		companionKey = attemptKey
	}
	companion, found := try.To2(tx.Get([]byte(companionKey)))
	assert.That(found, errRecoveryUse)
	h := wallet.EstablishedPWHistoryV2{Role: n.role,
		AcceptedRecord: accepted, Companion: companion}
	try.To(
		(HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(n.root, n.local, h),
	)
	return saved, h, nil
}

func readOriginalRecoveryContactsV2(tx storage.ReadTx, n recoveryUseLocalV2,
	h wallet.EstablishedPWHistoryV2,
) (_ originalRecoveryContactsV2, _ bool, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	raw, found := try.To2(tx.Get([]byte(originalRecoveryContactsKey)))
	if !found {
		return originalRecoveryContactsV2{}, false, nil
	}
	assert.SNotEmpty(raw, errRecoveryUse)
	assert.SShorter(raw, originalRecoveryContactsLimit+1, errRecoveryUse)

	var pair originalRecoveryContactsV2
	try.Out(wire.DecMode.Unmarshal(raw, &pair)).
		Handle(func(error) error { return errRecoveryUse })
	canonical := try.To1(wire.Marshal(pair))
	assert.That(bytes.Equal(raw, canonical), errRecoveryUse)
	assert.Equal(pair.Version, uint8(1), errRecoveryUse)
	try.To((RecoveryContactsVerifierV2{}).VerifyRecoveryContactsV2(
		n.root, n.local, n.role, h, wallet.RecoveryContactsV2{
			OwnDeclaration: pair.Own, PeerDeclaration: pair.Peer}))
	return pair, true, nil
}

// Only the installed original identity can initiate. There is no contact input,
// restore access, responder mode or own standby service in this constructor.
func newOriginalRecoveryUseV2(vault *storage.Vault, owner *sync.Mutex,
	root, local key.Public, role wallet.Role, signer key.Handle,
) (_ *recoveryUseV2, err error) {
	defer err2.Handle(&err, nil)

	n := try.To1(originalRecoveryNodeV2(vault, owner, root, local, role))
	n.owner.Lock()
	defer n.owner.Unlock()

	u := &recoveryUseV2{original: &n, initiatorRole: role, signer: signer}
	try.To(u.inspectOriginal())
	try.To(n.destination.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)

		u.binding, u.evidence, _ = try.To3(u.originalEvidence(tx, true))
		try.To1(u.read(tx, true))
		return nil
	}))
	return u, nil
}

func (u *recoveryUseV2) originalEvidence(tx storage.ReadTx, permits bool) (
	_ recoveryUseBindingV2, _ []byte, _ []byte, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	n := *u.original
	if permits {
		assert.ThatNot(u.closed, errRecoveryUse)
	}
	saved, h := try.To2(originalRecoveryHistoryV2(tx, n, permits))
	pair, found := try.To2(readOriginalRecoveryContactsV2(tx, n, h))
	assert.That(found, errRecoveryUse)
	var contact SignedRecoveryContactV2
	try.To(wire.UnmarshalCanonical(&contact, pair.Peer))
	digest := key.HashTagged(outgoingHistoryPurposeV2, h.AcceptedRecord)
	binding := recoveryUseBindingV2{
		Version:        1,
		Root:           bytes.Clone(n.root),
		Requester:      bytes.Clone(saved.binding.Requester),
		Target:         bytes.Clone(saved.binding.Target),
		AcceptedDigest: digest[:],
		Initiator:      bytes.Clone(n.local),
		Responder:      bytes.Clone(contact.Payload.Owner),
		Hostname:       contact.Payload.ServiceID,
	}

	raw := try.To1(
		wire.Marshal([]any{h.Role, h.AcceptedRecord, h.Companion, pair}),
	)
	fingerprint := key.HashTagged("pw-original-recovery-evidence/v1", raw)
	return binding, fingerprint[:], nil, nil
}
