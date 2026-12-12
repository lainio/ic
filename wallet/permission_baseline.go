package wallet

import (
	"bytes"
	"context"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

const (
	PermissionBaselineProfile   = "pw-v2-baseline-allow-no-recorded-trust/v1"
	BaselineAllow               = "Allow"
	NoRecordedTrustProfile      = "no-recorded-trust/v1"
	MaxPermissionAssertionBytes = 1024
)

const RecoveryConfirmedPermissionBaseline = RecoveryStatus(
	"confirmed-historical-permission-baseline",
)

var ErrPermissionBaseline = errors.New("wallet: invalid permission baseline")

// PermissionBaselineVerifier authenticates a local historical declaration.
// Trusted composition supplies a pure verifier, never a caller's validity flag.
type PermissionBaselineVerifier interface {
	VerifyPermissionBaseline(root, local []byte, role Role,
		history EstablishedPWHistoryV2, assertion []byte) error
}

// PermissionBaselineRecord is private persistence data, not a release token.
// The encrypted Vault authenticates this exact base-marker/assertion pairing.
type PermissionBaselineRecord struct {
	Version   uint8
	Base      BaselineRecoveryMarker
	Assertion []byte
}

func (r PermissionBaselineRecord) Validate() (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.Equal(r.Version, 1, ErrPermissionBaseline)
	try.To(r.Base.Validate())
	assert.SNotEmpty(r.Assertion, ErrPermissionBaseline)
	assert.SShorter(r.Assertion, MaxPermissionAssertionBytes+1,
		ErrPermissionBaseline)
	return nil
}

func (r PermissionBaselineRecord) Equal(other PermissionBaselineRecord) bool {
	return r.Version == other.Version && r.Base == other.Base &&
		bytes.Equal(r.Assertion, other.Assertion)
}

// PermissionBaselineState owns one aggregate from ONE local View. The base
// marker keeps its original meaning; only Record confirms the new profile.
type PermissionBaselineState struct {
	Base   BaselineRecoveryState
	Record *PermissionBaselineRecord
}

func (s PermissionBaselineState) Clear() {
	s.Base.Candidate.Clear()
	if s.Record != nil {
		clear(s.Record.Assertion)
	}
}

// PermissionBaselineStore extends the SAME configured independent Wallet
// store. Publication compares all exact base bytes and its existing marker in
// one final Update. It invokes no verifier, callback or nested transaction.
type PermissionBaselineStore interface {
	ReadPermissionBaselineState(
		context.Context,
	) (PermissionBaselineState, error)
	PublishPermissionBaseline(context.Context, BaselineRecoveryCandidate,
		PermissionBaselineRecord) error
}

// ConfirmedPermissionBaseline describes historical capture only. It is not
// current Node policy, general trust preservation or authorization to restore.
type ConfirmedPermissionBaseline struct {
	Profile      string
	Point        uint8
	Status       RecoveryStatus
	Policy       string
	TrustProfile string
}

type PermissionBaseline struct {
	base     *BaselineRecovery
	store    PermissionBaselineStore
	verifier PermissionBaselineVerifier
}

// PermissionBaseline reuses the configured base's pins, role, storage and
// serialized full validation path. A second destination cannot be supplied.
func (b *BaselineRecovery) PermissionBaseline(v PermissionBaselineVerifier) (
	_ *PermissionBaseline, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return ErrConfiguration })
	assert.NotNil(b)
	assert.INotNil(v)
	s, ok := b.store.(PermissionBaselineStore)
	assert.That(ok)
	assert.INotNil(s)
	return &PermissionBaseline{b, s, v}, nil
}

func (p *PermissionBaseline) ConfirmPermissionBaseline(ctx context.Context,
	assertion []byte,
) (_ ConfirmedPermissionBaseline, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	try.To(ctx.Err())
	assert.SNotEmpty(assertion, ErrPermissionBaseline)
	assert.SShorter(
		assertion,
		MaxPermissionAssertionBytes+1,
		ErrPermissionBaseline,
	)
	assertion = bytes.Clone(assertion)
	defer clear(assertion)
	s, readErr := p.store.ReadPermissionBaselineState(ctx)
	defer s.Clear()
	try.To(readErr)
	try.To(p.validate(ctx, s, assertion))
	r := PermissionBaselineRecord{1, *s.Base.Marker, assertion}
	if s.Record != nil {
		try.To(s.Record.Validate())
		assert.That(s.Record.Equal(r), ErrPermissionBaseline)
	}
	try.To(ctx.Err())
	try.To(p.store.PublishPermissionBaseline(ctx, s.Base.Candidate, r))
	return confirmedPermissionBaseline(), nil
}

func (p *PermissionBaseline) ReadConfirmedPermissionBaseline(
	ctx context.Context,
) (_ ConfirmedPermissionBaseline, _ bool, err error) {
	defer err2.Handle(&err, nil)
	try.To(ctx.Err())
	s, readErr := p.store.ReadPermissionBaselineState(ctx)
	defer s.Clear()
	try.To(readErr)
	if s.Record == nil {
		return ConfirmedPermissionBaseline{}, false, nil
	}
	try.To(s.Record.Validate())
	try.To(p.validate(ctx, s, s.Record.Assertion))
	try.To(ctx.Err())
	return confirmedPermissionBaseline(), true, nil
}

func (p *PermissionBaseline) validate(ctx context.Context,
	s PermissionBaselineState, assertion []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.NotNil(s.Base.Marker, ErrIncompleteBaseline)
	try.To(p.base.checkMarker(s.Base))
	if s.Record != nil {
		assert.That(s.Record.Base == *s.Base.Marker, ErrPermissionBaseline)
	}
	try.To(p.base.validate(ctx, s.Base.Candidate))
	w := p.base.wallet
	try.Out(p.verifier.VerifyPermissionBaseline(w.root, w.local, w.role,
		s.Base.Candidate.History, assertion)).
		Handle(func(error) error { return ErrPermissionBaseline })
	return nil
}

func confirmedPermissionBaseline() ConfirmedPermissionBaseline {
	return ConfirmedPermissionBaseline{PermissionBaselineProfile, 0,
		RecoveryConfirmedPermissionBaseline, BaselineAllow, NoRecordedTrustProfile}
}
