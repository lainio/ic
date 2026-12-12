package wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

const BaselineRecoveryProfile = "pw-v2-four-archive-generation-0-development/v1"

const RecoveryConfirmedBaseline RecoveryStatus = "confirmed-development-baseline"

var (
	ErrIncompleteBaseline = errors.New("wallet: incomplete baseline")
	ErrInvalidBaseline    = errors.New("wallet: invalid baseline evidence")
	ErrBaselineConflict   = errors.New("wallet: baseline conflicts")
	ErrCorruptBaseline    = errors.New("wallet: corrupt confirmed baseline")
)

// BaselineRecoveryCandidate is the owned, history-specific persistence value.
// It is not accepted by the public confirmation operation. Zero archive values
// denote absence; an occupied but undecodable archive must instead return error.
type BaselineRecoveryCandidate struct {
	History    EstablishedPWHistoryV2
	Identity   IdentityMaterial
	Contacts   RecoveryContactsV2
	Activation ActivationMaterial
}

func (c BaselineRecoveryCandidate) Clone() BaselineRecoveryCandidate {
	return BaselineRecoveryCandidate{c.History.Clone(), c.Identity.Clone(),
		c.Contacts.Clone(), c.Activation.Clone()}
}

// Clear best-effort clears the operation's owned private material copies.
func (c BaselineRecoveryCandidate) Clear() {
	clear(c.Identity.WrappedRecord)
	clear(c.Activation.Token)
}

func (c BaselineRecoveryCandidate) Complete() bool {
	return len(c.History.AcceptedRecord) != 0 && len(c.History.Companion) != 0 &&
		len(c.Identity.WrappedRecord) != 0 && len(c.Contacts.OwnDeclaration) != 0 &&
		len(c.Contacts.PeerDeclaration) != 0 && len(c.Activation.Token) != 0
}

// Equal compares every retained value, not just independently read handles.
func (c BaselineRecoveryCandidate) Equal(other BaselineRecoveryCandidate) bool {
	return c.History.Role == other.History.Role &&
		bytes.Equal(c.History.AcceptedRecord, other.History.AcceptedRecord) &&
		bytes.Equal(c.History.Companion, other.History.Companion) &&
		bytes.Equal(c.Identity.WrappedRecord, other.Identity.WrappedRecord) &&
		bytes.Equal(c.Contacts.OwnDeclaration, other.Contacts.OwnDeclaration) &&
		bytes.Equal(c.Contacts.PeerDeclaration, other.Contacts.PeerDeclaration) &&
		bytes.Equal(c.Activation.Token, other.Activation.Token)
}

// BaselineRecoveryMarker is private local storage data, never a public receipt.
// Binding must not be logged. This is neither a signature nor anti-rollback.
type BaselineRecoveryMarker struct {
	Version uint8
	Profile string
	Point   uint8
	Binding [sha256.Size]byte
}

func (m BaselineRecoveryMarker) Validate() (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.Equal(m.Version, 1, ErrCorruptBaseline)
	assert.Equal(m.Profile, BaselineRecoveryProfile, ErrCorruptBaseline)
	assert.Equal(m.Point, 0, ErrCorruptBaseline)
	return nil
}

// BaselineRecoveryState is read in ONE View of the same independent Wallet.
// A nil Marker means unconfirmed, even when Candidate is complete.
type BaselineRecoveryState struct {
	Candidate BaselineRecoveryCandidate
	Marker    *BaselineRecoveryMarker
}

// BaselineRecoveryStore is a trusted storage port, NOT an admission API.
// Read returns owned values from all four archives and marker in one View.
// Publish rereads them in one Update, compares the complete exact candidate,
// checks any occupied marker, and publishes only on an unchanged match.
// Exact marker retries abort without encryption. Errors publish nothing.
// No external callback, nested View, or other store belongs in either boundary.
type BaselineRecoveryStore interface {
	ReadBaselineRecoveryState(context.Context) (BaselineRecoveryState, error)
	PublishBaselineRecoveryPoint(context.Context, BaselineRecoveryCandidate,
		BaselineRecoveryMarker) error
}

// ConfirmedBaselineRecoveryPoint exposes only non-secret fixed-profile status.
// It grants no restore, holding, trust, policy, service or session authority.
type ConfirmedBaselineRecoveryPoint struct {
	Profile string
	Point   uint8
	Status  RecoveryStatus
}

type BaselineRecovery struct {
	wallet     *Wallet
	store      BaselineRecoveryStore
	identity   IdentityMaterialVerifier
	contacts   RecoveryContactsVerifier
	activation ActivationMaterialVerifier
	// A verifier may temporarily import the same service key. Serialize its
	// use within this component; never hold this lock in a Vault transaction.
	verifyMu sync.Mutex
}

// BaselineRecoveryPoint uses this Wallet's independent pins and explicit role.
// Trusted composition supplies real verifiers and the independent wrapping key
// via IdentityMaterialVerifier. The aggregate store is the sole source/destination;
// the Wallet's individual archive handles are never treated as storage evidence.
func (w *Wallet) BaselineRecoveryPoint(store BaselineRecoveryStore,
	identity IdentityMaterialVerifier, contacts RecoveryContactsVerifier,
	activation ActivationMaterialVerifier,
) (_ *BaselineRecovery, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return ErrConfiguration })
	assert.NotNil(w)
	assert.INotNil(w.verifier)
	assert.INotNil(store)
	assert.INotNil(identity)
	assert.INotNil(contacts)
	assert.INotNil(activation)
	return &BaselineRecovery{wallet: w, store: store, identity: identity,
		contacts: contacts, activation: activation}, nil
}

func (b *BaselineRecovery) ConfirmBaselineRecoveryPoint(ctx context.Context) (
	_ ConfirmedBaselineRecoveryPoint, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	try.To(ctx.Err())
	s := try.To1(b.store.ReadBaselineRecoveryState(ctx))
	defer s.Candidate.Clear()
	if s.Marker != nil {
		try.To(b.checkMarker(s))
	}
	assert.That(s.Candidate.Complete(), ErrIncompleteBaseline)
	try.To(b.validate(ctx, s.Candidate))
	try.To(ctx.Err())
	try.To(b.store.PublishBaselineRecoveryPoint(ctx, s.Candidate,
		b.marker(s.Candidate)))
	return confirmedBaseline(), nil
}

func (b *BaselineRecovery) ReadConfirmedBaselineRecoveryPoint(
	ctx context.Context,
) (_ ConfirmedBaselineRecoveryPoint, _ bool, err error) {
	defer err2.Handle(&err, nil)
	try.To(ctx.Err())
	s := try.To1(b.store.ReadBaselineRecoveryState(ctx))
	defer s.Candidate.Clear()
	if s.Marker == nil {
		return ConfirmedBaselineRecoveryPoint{}, false, nil
	}
	try.To(b.checkMarker(s))
	try.To(b.validate(ctx, s.Candidate))
	try.To(ctx.Err())
	return confirmedBaseline(), true, nil
}

func confirmedBaseline() ConfirmedBaselineRecoveryPoint {
	return ConfirmedBaselineRecoveryPoint{BaselineRecoveryProfile, 0,
		RecoveryConfirmedBaseline}
}

func (b *BaselineRecovery) checkMarker(s BaselineRecoveryState) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	try.To(s.Marker.Validate())
	assert.That(s.Candidate.Complete(), ErrCorruptBaseline)
	// Do not use a value-printing assertion for private bindings.
	assert.That(*s.Marker == b.marker(s.Candidate), ErrBaselineConflict)
	return nil
}

func (b *BaselineRecovery) validate(ctx context.Context,
	c BaselineRecoveryCandidate,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return ErrInvalidBaseline })
	b.verifyMu.Lock()
	defer b.verifyMu.Unlock()
	try.To(ctx.Err())
	w := b.wallet
	try.To(w.checkBounds(c.History))
	try.To(w.verify(c.History))
	assert.That(identityMaterialBounded(c.Identity), ErrInvalidBaseline)
	// Sanitize private-material verifier errors before err2 can trace them.
	try.Out(b.identity.VerifyIdentityMaterial(w.local, c.Identity.WrappedRecord)).
		Handle(func(error) error { return ErrInvalidBaseline })
	try.To(checkRecoveryContactBounds(c.Contacts))
	try.To(b.contacts.VerifyRecoveryContactsV2(w.root, w.local, w.role,
		c.History, c.Contacts))
	try.To(c.Activation.Validate())
	try.Out(b.activation.VerifyActivationMaterial(ctx,
		c.Contacts.OwnDeclaration, c.Activation.Token)).
		Handle(func(error) error { return ErrInvalidBaseline })
	return nil
}

// marker hashes ordered fields, each prefixed by its uint64 big-endian byte
// length: domain, version, profile, point, Root, local, pinned role, stored role,
// accepted record, companion, wrapped record, own declaration, peer declaration,
// opaque token. Numeric values are one byte. No concatenation ambiguity exists.
func (b *BaselineRecovery) marker(
	c BaselineRecoveryCandidate,
) BaselineRecoveryMarker {
	m := BaselineRecoveryMarker{Version: 1, Profile: BaselineRecoveryProfile}
	h := sha256.New()
	var size [8]byte
	for _, field := range [][]byte{
		[]byte("IntroTree/Wallet/BaselineRecoveryPoint/SHA256/v1"),
		{m.Version}, []byte(m.Profile), {m.Point},
		b.wallet.root, b.wallet.local, {byte(b.wallet.role)}, {byte(c.History.Role)},
		c.History.AcceptedRecord, c.History.Companion, c.Identity.WrappedRecord,
		c.Contacts.OwnDeclaration, c.Contacts.PeerDeclaration, c.Activation.Token,
	} {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		_, _ = h.Write(size[:]) // hash.Hash Write cannot fail.
		_, _ = h.Write(field)
	}
	h.Sum(m.Binding[:0])
	return m
}
