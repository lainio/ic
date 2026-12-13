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
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

const (
	inactiveRecoveryNamespace = "node-inactive-recovery-material-v1"
	inactiveRecoveryKey       = "point-0"
	maxInactiveRecoveryBytes  = wallet.MaxIdentityMaterialBytes +
		2*wallet.MaxRecoveryContactBytes + wallet.MaxActivationMaterialBytes + 64
)

var errInactiveBaseline = errors.New("inactive baseline restore refused")

// Only trusted local composition constructs this operation. It must provision
// a NEW database with fresh Vault/key IDs, secret and accounting, and supply the
// same owner mutation/lifecycle mutex used for all destination mutations/close.
// Pins and role are independent of the candidate. There is no service call site.
// Known-slot checks below cannot prove arbitrary database freshness: Each skips
// children, and the storage API has no general child enumeration capability.
type inactiveBaselineRestoreV2 struct {
	access      *wallet.BaselineRestoreAccess
	destination *storage.Vault
	owner       *sync.Mutex
	root, local key.Public
	role        wallet.Role
}

func newInactiveBaselineRestoreV2(access *wallet.BaselineRestoreAccess,
	destination *storage.Vault, owner *sync.Mutex, root, local key.Public,
	role wallet.Role,
) (_ *inactiveBaselineRestoreV2, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return errInactiveBaseline })
	assert.NotNil(access)
	assert.NotNil(destination)
	assert.NotNil(owner)
	assert.SNotEmpty(root)
	assert.SShorter(root, 129)
	assert.SNotEmpty(local)
	assert.SShorter(local, 129)
	assert.That(role == wallet.Requester || role == wallet.Target)
	return &inactiveBaselineRestoreV2{access, destination, owner,
		bytes.Clone(root), bytes.Clone(local), role}, nil
}

// RestoreInactiveBaselineV2 authorizes and validates outside the single Node
// Update. Its request cannot redirect release. Success means committed inactive
// history and staged material, never holding, trust, service or session authority.
func (r *inactiveBaselineRestoreV2) RestoreInactiveBaselineV2(
	ctx context.Context, credential []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	r.owner.Lock()
	defer r.owner.Unlock()
	try.To(ctx.Err())
	c := try.To1(r.access.ReleaseConfirmedBaseline(ctx, credential))
	defer c.Clear()
	assert.Equal(c.History.Role, r.role, errInactiveBaseline)
	try.To((HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(r.root, r.local,
		c.History))
	raw := try.To1(encodeInactiveBaseline(c))
	defer clear(raw)
	try.To(ctx.Err())
	return r.destination.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		try.To(ctx.Err())
		try.To(requireInactiveDestination(tx))
		try.To(installInactiveHistoryV2(tx, r.root, r.local, c.History))
		ns := try.To1(tx.EnsureChild([]byte(inactiveRecoveryNamespace)))
		try.To(ns.Put([]byte(inactiveRecoveryKey), raw))
		// Final callback success admits commit. Cancellation later cannot undo it.
		try.To(ctx.Err())
		return nil
	})
}

// Include known operational namespaces, wrong-kind root slots and all Wallet
// archives. Empty namespaces are occupied too; do not merge or repair them.
var inactiveForbiddenNamespaces = []string{
	"known-introductions-v1", "received-introductions-v1",
	"local-device-auth-v1", "introduction-choice-demo", "local-current-ad-v1",
	"received-ad-claims-v1", "verified-ad-claims-v1", "local-denied-peers-v1",
	attemptKey, invitationKey, acceptedKey, heldKey, firstUseKey, useSeenKey,
	outgoingKey, messageEnvelopeKey, messageSentKey, inboxKey, messageACKKey,
	inactiveRecoveryNamespace, "wallet-established-pw-history-v2",
	"wallet-identity-material-v1", "wallet-recovery-contacts-v1",
	"wallet-activation-material-v1", "wallet-confirmed-baseline-v1",
	recoveryuse.Key, recoveryMessageKey, originalRecoveryContactsKey,
}

func requireInactiveDestination(tx storage.ReadTx) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	try.To(tx.Each(func(_, value []byte) error {
		clear(value)
		return errInactiveBaseline // Any root record is occupied, even empty.
	}))
	for _, name := range inactiveForbiddenNamespaces {
		assert.ThatNot(try.To1(tx.HasChild([]byte(name))), errInactiveBaseline)
	}
	return nil
}

// This is staging, not a running identity file or service registry. It contains
// no Wallet marker, owner credential, wrapping key, storage key or accounting.
type inactiveRecoveryMaterial struct {
	_                          struct{} `cbor:",toarray"`
	Version                    uint8
	Identity, Own, Peer, Token []byte
}

func (m inactiveRecoveryMaterial) clear() {
	clear(m.Identity)
	clear(m.Token)
}

// Private inspection for reopen tests; never a general material-export API.
func readInactiveRecoveryMaterial(tx storage.ReadTx) (
	_ inactiveRecoveryMaterial, err error,
) {
	defer err2.Handle(&err, nil)
	ns := try.To1(tx.Child([]byte(inactiveRecoveryNamespace)))
	raw, found := try.To2(ns.Get([]byte(inactiveRecoveryKey)))
	defer clear(raw)
	if !found {
		return inactiveRecoveryMaterial{}, errInactiveBaseline
	}
	return decodeInactiveRecoveryMaterial(raw)
}

func decodeInactiveRecoveryMaterial(raw []byte) (
	_ inactiveRecoveryMaterial, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	var m inactiveRecoveryMaterial
	defer err2.Handle(&err, func(error) error {
		m.clear()
		return errInactiveBaseline
	}, func(p any) {
		m.clear()
		panic(p)
	})
	assert.SNotEmpty(raw, errInactiveBaseline)
	assert.SShorter(raw, maxInactiveRecoveryBytes+1, errInactiveBaseline)
	try.Out(wire.DecMode.Unmarshal(raw, &m)).
		Handle(func(error) error { return errInactiveBaseline })
	canonical := try.Out1(wire.Marshal(m)).
		Handle(func(error) error { return errInactiveBaseline }).Val1
	defer clear(canonical)
	assert.That(bytes.Equal(canonical, raw), errInactiveBaseline)
	assert.Equal(m.Version, 1, errInactiveBaseline)
	assert.SNotEmpty(m.Identity, errInactiveBaseline)
	assert.SShorter(m.Identity, wallet.MaxIdentityMaterialBytes+1,
		errInactiveBaseline)
	for _, declaration := range [][]byte{m.Own, m.Peer} {
		assert.SNotEmpty(declaration, errInactiveBaseline)
		assert.SShorter(declaration, wallet.MaxRecoveryContactBytes+1,
			errInactiveBaseline)
	}
	try.To((wallet.ActivationMaterial{Token: m.Token}).Validate())
	return m, nil
}

func encodeInactiveBaseline(
	c wallet.BaselineRecoveryCandidate,
) (_ []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	var raw []byte
	defer err2.Handle(&err, err2.Err(func(error) { clear(raw) }),
		func(p any) { clear(raw); panic(p) })
	material := inactiveRecoveryMaterial{Version: 1,
		Identity: c.Identity.WrappedRecord, Own: c.Contacts.OwnDeclaration,
		Peer: c.Contacts.PeerDeclaration, Token: c.Activation.Token}
	raw = try.Out1(wire.Marshal(material)).
		Handle(func(error) error { return errInactiveBaseline }).Val1
	assert.SShorter(raw, maxInactiveRecoveryBytes+1, errInactiveBaseline)
	return raw, nil
}
