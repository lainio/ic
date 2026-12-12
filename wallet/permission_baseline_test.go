package wallet

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

// Domain doubles inspect ownership and admission ordering, not authenticity.
type permissionPort struct {
	*baselinePort
	record              *PermissionBaselineRecord
	last                PermissionBaselineState
	reads, publications int
}

func (s *permissionPort) ReadPermissionBaselineState(context.Context) (
	PermissionBaselineState, error,
) {
	s.reads++
	s.last = PermissionBaselineState{
		Base: BaselineRecoveryState{s.c.Clone(), s.m},
	}
	if s.record != nil {
		r := *s.record
		r.Assertion = bytes.Clone(r.Assertion)
		s.last.Record = &r
	}
	return s.last, s.err
}

func (s *permissionPort) PublishPermissionBaseline(_ context.Context,
	_ BaselineRecoveryCandidate, r PermissionBaselineRecord,
) error {
	if s.err != nil {
		return s.err
	} // Inject a failed commit.
	s.publications++
	r.Assertion = bytes.Clone(r.Assertion)
	s.record = &r
	return nil
}

type permissionVerifier struct {
	err         error
	panicValue  any
	calls       int
	root, local []byte
	role        Role
	history     EstablishedPWHistoryV2
	assertion   []byte
}

func (v *permissionVerifier) VerifyPermissionBaseline(root, local []byte,
	role Role, h EstablishedPWHistoryV2, raw []byte,
) error {
	v.calls++
	if v.panicValue != nil {
		panic(v.panicValue)
	}
	v.root, v.local, v.role = bytes.Clone(root), bytes.Clone(local), role
	v.history, v.assertion = h.Clone(), bytes.Clone(raw)
	return v.err
}

func permissionDomain(t *testing.T) (*PermissionBaseline, *permissionPort,
	*permissionVerifier, *activationVerifier,
) {
	t.Helper()
	defer assert.PushTester(t)()
	b, base, activation := baselineDomain(t)
	s := &permissionPort{baselinePort: base}
	b.store = s
	v := &permissionVerifier{}
	return try.To1(b.PermissionBaseline(v)), s, v, activation
}

func TestPermissionBaselineDomain(t *testing.T) {
	defer assert.PushTester(t)()
	p, s, v, activation := permissionDomain(t)
	raw := []byte("exact assertion")
	got, found := try.To2(p.ReadConfirmedPermissionBaseline(t.Context()))
	assert.ThatNot(found)
	assert.Equal(got, ConfirmedPermissionBaseline{})
	_, err := p.ConfirmPermissionBaseline(t.Context(), raw)
	assert.ErrorIs(err, ErrIncompleteBaseline)
	assert.Equal(v.calls, 0)
	assert.Equal(activation.calls, 0)
	try.To1(p.base.ConfirmBaselineRecoveryPoint(t.Context()))
	_, found = try.To2(p.ReadConfirmedPermissionBaseline(t.Context()))
	assert.ThatNot(found)
	got = try.To1(p.ConfirmPermissionBaseline(t.Context(), raw))
	assert.Equal(got, confirmedPermissionBaseline())
	assert.Equal(v.calls, 1)
	assert.Equal(activation.calls, 2)
	assert.That(bytes.Equal(v.root, p.base.wallet.root))
	assert.That(bytes.Equal(v.local, p.base.wallet.local))
	assert.Equal(v.role, p.base.wallet.role)
	assert.That(bytes.Equal(v.assertion, raw))
	assert.That(bytes.Equal(v.history.Companion, s.c.History.Companion))
	assert.That(
		bytes.Equal(v.history.AcceptedRecord, s.c.History.AcceptedRecord),
	)
	assert.Equal(s.publications, 1)
	assert.Equal(s.puts, 1) // Extension never rewrites the base marker.
	got, found = try.To2(p.ReadConfirmedPermissionBaseline(t.Context()))
	assert.That(found)
	assert.Equal(got, confirmedPermissionBaseline())
	assert.Equal(v.calls, 2)
	assert.Equal(activation.calls, 3) // Full validation on readback too.
	_, err = p.ConfirmPermissionBaseline(
		t.Context(),
		[]byte("different assertion"),
	)
	assert.Error(err)
	assert.Equal(s.publications, 1)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reads := s.reads
	_, err = p.ConfirmPermissionBaseline(ctx, raw)
	assert.ErrorIs(err, context.Canceled)
	_, _, err = p.ReadConfirmedPermissionBaseline(ctx)
	assert.ErrorIs(err, context.Canceled)
	assert.Equal(s.reads, reads)
}

func TestPermissionBaselineDomainRefusalsAndCleanup(t *testing.T) {
	defer assert.PushTester(t)()
	p, s, v, _ := permissionDomain(t)
	try.To1(p.base.ConfirmBaselineRecoveryPoint(t.Context()))
	try.To1(p.ConfirmPermissionBaseline(t.Context(), []byte("assertion")))
	refuse := func() {
		t.Helper()
		defer assert.PushTester(t)()
		got, found, err := p.ReadConfirmedPermissionBaseline(t.Context())
		assert.Error(err)
		assert.ThatNot(found)
		assert.Equal(got, ConfirmedPermissionBaseline{})
		assert.That(bytes.Equal(s.last.Base.Candidate.Identity.WrappedRecord,
			make([]byte, len(s.last.Base.Candidate.Identity.WrappedRecord))))
		assert.That(bytes.Equal(s.last.Base.Candidate.Activation.Token,
			make([]byte, len(s.last.Base.Candidate.Activation.Token))))
		assert.That(bytes.Equal(s.last.Record.Assertion,
			make([]byte, len(s.last.Record.Assertion))))
	}
	s.err = errors.New("storage unavailable")
	refuse()
	s.err = nil
	m := s.m
	s.m = nil
	refuse()
	s.m = m
	for _, mutate := range []func(*PermissionBaselineRecord){
		func(r *PermissionBaselineRecord) { r.Version++ },
		func(r *PermissionBaselineRecord) { r.Base.Binding[0] ^= 1 },
		func(r *PermissionBaselineRecord) { r.Assertion = nil },
	} {
		original := *s.record
		mutate(s.record)
		refuse()
		*s.record = original
	}
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	const private = "synthetic-private-permission-verifier"
	v.err = errors.New(private)
	refuse()
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(private)))
	v.err = nil
	v.panicValue = "unexpected verifier panic"
	func() {
		defer func() {
			assert.Equal(recover(), v.panicValue)
			assert.That(bytes.Equal(s.last.Base.Candidate.Activation.Token,
				make([]byte, len(s.last.Base.Candidate.Activation.Token))))
		}()
		_, _, _ = p.ReadConfirmedPermissionBaseline(t.Context())
		t.Fatal("unexpected panic was swallowed")
	}()
}

func TestPermissionBaselineConfiguration(t *testing.T) {
	defer assert.PushTester(t)()
	b, _, _ := baselineDomain(t)
	for _, base := range []*BaselineRecovery{nil, {}, b} {
		p, err := base.PermissionBaseline(&permissionVerifier{})
		assert.ErrorIs(err, ErrConfiguration)
		assert.Nil(p)
	}
	b.store = &permissionPort{baselinePort: &baselinePort{}}
	_, err := b.PermissionBaseline(nil)
	assert.ErrorIs(err, ErrConfiguration)
}
