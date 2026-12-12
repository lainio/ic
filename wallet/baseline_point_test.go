package wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

// These doubles test transaction/error orchestration, not evidence validity.
type baselinePort struct {
	c    BaselineRecoveryCandidate
	m    *BaselineRecoveryMarker
	err  error
	puts int
}

func (s *baselinePort) ReadBaselineRecoveryState(context.Context) (
	BaselineRecoveryState, error,
) {
	return BaselineRecoveryState{s.c.Clone(), s.m}, s.err
}

func (s *baselinePort) PublishBaselineRecoveryPoint(_ context.Context,
	_ BaselineRecoveryCandidate, m BaselineRecoveryMarker,
) error {
	if s.err != nil {
		return s.err // Inject a failed commit.
	}
	s.m = &m
	s.puts++
	return nil
}

type baselineIdentityVerifier struct{ err error }

func (v baselineIdentityVerifier) VerifyIdentityMaterial(_, _ []byte) error {
	return v.err
}

func baselineDomain(t *testing.T) (*BaselineRecovery, *baselinePort,
	*activationVerifier,
) {
	t.Helper()
	defer assert.PushTester(t)()
	w := try.To1(New([]byte("root"), []byte("local"), Requester,
		&contactHistoryPort{}, &contactHistoryVerifier{}))
	s := &baselinePort{c: BaselineRecoveryCandidate{
		History: EstablishedPWHistoryV2{Requester, []byte("accepted"),
			[]byte("attempt")},
		Identity:   IdentityMaterial{[]byte("wrapped")},
		Contacts:   RecoveryContactsV2{[]byte("own"), []byte("peer")},
		Activation: ActivationMaterial{[]byte(activationTestToken)},
	}}
	v := &activationVerifier{}
	b := try.To1(w.BaselineRecoveryPoint(s, baselineIdentityVerifier{},
		&contactVerifier{}, v))
	t.Cleanup(s.c.Clear)
	return b, s, v
}

func TestBaselinePointFraming(t *testing.T) {
	defer assert.PushTester(t)()
	b, s, _ := baselineDomain(t)
	m := b.marker(s.c)
	// Independent framing oracle for the documented version-1 field order.
	var frame []byte
	for _, value := range []string{
		"IntroTree/Wallet/BaselineRecoveryPoint/SHA256/v1", "\x01",
		BaselineRecoveryProfile, "\x00", "root", "local", "\x01", "\x01",
		"accepted", "attempt", "wrapped", "own", "peer", activationTestToken,
	} {
		frame = binary.BigEndian.AppendUint64(frame, uint64(len(value)))
		frame = append(frame, value...)
	}
	defer clear(frame)
	assert.That(m.Binding == sha256.Sum256(frame))
	for _, mutate := range []func(*BaselineRecoveryCandidate){
		func(c *BaselineRecoveryCandidate) { c.History.Role = Target },
		func(c *BaselineRecoveryCandidate) { c.History.AcceptedRecord[0] ^= 1 },
		func(c *BaselineRecoveryCandidate) { c.History.Companion[0] ^= 1 },
		func(c *BaselineRecoveryCandidate) { c.Identity.WrappedRecord[0] ^= 1 },
		func(c *BaselineRecoveryCandidate) { c.Contacts.OwnDeclaration[0] ^= 1 },
		func(c *BaselineRecoveryCandidate) { c.Contacts.PeerDeclaration[0] ^= 1 },
		func(c *BaselineRecoveryCandidate) { c.Activation.Token[0] ^= 1 },
	} {
		c := s.c.Clone()
		mutate(&c)
		assert.That(b.marker(c) != m)
		assert.ThatNot(c.Equal(s.c))
		c.Clear()
	}
	for _, field := range []*[]byte{&b.wallet.root, &b.wallet.local} {
		(*field)[0] ^= 1
		assert.That(b.marker(s.c) != m)
		(*field)[0] ^= 1
	}
	b.wallet.role = Target
	assert.That(b.marker(s.c) != m)
	b.wallet.role = Requester
	a, c := s.c.Clone(), s.c.Clone()
	defer a.Clear()
	defer c.Clear()
	a.Contacts.OwnDeclaration, a.Contacts.PeerDeclaration = []byte("ab"), []byte("c")
	c.Contacts.OwnDeclaration, c.Contacts.PeerDeclaration = []byte("a"), []byte("bc")
	assert.That(b.marker(a) != b.marker(c))
}

func TestBaselinePointDomainBoundaries(t *testing.T) {
	defer assert.PushTester(t)()
	b, s, v := baselineDomain(t)
	got, found := try.To2(b.ReadConfirmedBaselineRecoveryPoint(t.Context()))
	assert.ThatNot(found)
	assert.Equal(got, ConfirmedBaselineRecoveryPoint{})
	assert.Equal(v.calls, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := b.ConfirmBaselineRecoveryPoint(ctx)
	assert.ErrorIs(err, context.Canceled)
	assert.Equal(s.puts, 0)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	assert.Equal(v.calls, 1)
	assert.Equal(string(v.own), "own")
	got, found = try.To2(b.ReadConfirmedBaselineRecoveryPoint(t.Context()))
	assert.That(found)
	assert.Equal(got.Status, RecoveryConfirmedBaseline)
	assert.Equal(s.c.History.RecoveryStatus(), RecoveryUnconfirmed)
	assert.Equal(s.c.Identity.RecoveryStatus(), RecoveryUnconfirmed)
	assert.Equal(s.c.Contacts.RecoveryStatus(), RecoveryUnconfirmed)
	assert.Equal(s.c.Activation.RecoveryStatus(), RecoveryUnconfirmed)
	assert.Equal(s.puts, 1)

	s.err = errors.New("storage failure")
	got, found, err = b.ReadConfirmedBaselineRecoveryPoint(t.Context())
	assert.Equal(err, s.err)
	assert.ThatNot(found)
	assert.Equal(got, ConfirmedBaselineRecoveryPoint{})
	s.err = nil
	for _, mutate := range []func(*BaselineRecoveryMarker){
		func(m *BaselineRecoveryMarker) { m.Version++ },
		func(m *BaselineRecoveryMarker) { m.Profile = "other" },
		func(m *BaselineRecoveryMarker) { m.Point++ },
		func(m *BaselineRecoveryMarker) { m.Binding[0] ^= 1 },
	} {
		original := *s.m
		mutate(s.m)
		got, found, err = b.ReadConfirmedBaselineRecoveryPoint(t.Context())
		assert.Error(err)
		assert.ThatNot(found)
		assert.Equal(got, ConfirmedBaselineRecoveryPoint{})
		_, err = b.ConfirmBaselineRecoveryPoint(t.Context())
		assert.Error(err)
		*s.m = original
	}
	assert.Equal(s.puts, 1)
}

func TestBaselinePointSensitiveErrorsAndPanic(t *testing.T) {
	defer assert.PushTester(t)()
	b, s, v := baselineDomain(t)
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	secretError := errors.New(activationTestToken)
	for _, identityFailure := range []bool{true, false} {
		b.identity = baselineIdentityVerifier{}
		v.err = nil
		if identityFailure {
			b.identity = baselineIdentityVerifier{secretError}
		} else {
			v.err = secretError
		}
		got, err := b.ConfirmBaselineRecoveryPoint(t.Context())
		assert.Equal(err, ErrInvalidBaseline)
		assert.Equal(got, ConfirmedBaselineRecoveryPoint{})
		assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(activationTestToken)))
		assert.Equal(s.puts, 0)
	}
	v.err, v.panicValue = nil, "unexpected verifier panic"
	func() {
		defer func() { assert.Equal(recover(), v.panicValue) }()
		_, _ = b.ConfirmBaselineRecoveryPoint(t.Context())
	}()
	assert.Equal(s.puts, 0)
}
