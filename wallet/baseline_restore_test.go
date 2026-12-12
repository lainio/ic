package wallet

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

// This port observes read ownership and counts reads, not evidence authenticity.
type restoreReadPort struct {
	*baselinePort
	reads           int
	last            BaselineRecoveryCandidate
	changeAfterRead bool
}

func (s *restoreReadPort) ReadBaselineRecoveryState(context.Context) (
	BaselineRecoveryState, error,
) {
	s.reads++
	s.last = s.c.Clone()
	if s.changeAfterRead {
		s.c.Identity.WrappedRecord[0] ^= 1
	}
	return BaselineRecoveryState{s.last, s.m}, s.err
}

func restoreCredential(t *testing.T) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	credential := make([]byte, 32)
	try.To1(rand.Read(credential))
	t.Cleanup(func() { clear(credential) })
	return credential
}

func TestRestoreBaselineAuthorization(t *testing.T) {
	defer assert.PushTester(t)()
	b, original, v := baselineDomain(t)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	s := &restoreReadPort{baselinePort: original}
	b.store = s
	credential, otherWalletCredential := restoreCredential(t), restoreCredential(t)
	a := try.To1(NewBaselineRestoreAccess(b, b.wallet.root, b.wallet.local,
		Requester, sha256.Sum256(credential)))
	oversized := make([]byte, 33)
	copy(oversized, credential)
	defer clear(oversized)
	for _, presented := range [][]byte{nil, {}, credential[:31],
		oversized, otherWalletCredential,
		[]byte(activationTestToken), b.wallet.root, s.c.Identity.WrappedRecord,
		s.m.Binding[:]} {
		got, err := a.ReleaseConfirmedBaseline(t.Context(), presented)
		assert.Equal(err, ErrRestoreAuthorization)
		assert.ThatNot(got.Complete())
		assert.SNil(got.Identity.WrappedRecord)
		assert.SNil(got.Activation.Token)
	}
	assert.Equal(s.reads, 0)
	assert.Equal(s.puts, 1)
	assert.Equal(v.calls, 1)

	// Changing storage after its one aggregate read cannot substitute an
	// independent unchecked second read into the returned material.
	expected := s.c.Clone()
	defer expected.Clear()
	s.changeAfterRead = true
	got := try.To1(a.ReleaseConfirmedBaseline(t.Context(), credential))
	defer got.Clear()
	assert.That(got.Equal(expected))
	assert.Equal(s.reads, 1)
	assert.Equal(s.puts, 1)
	assert.Equal(v.calls, 2)
	assert.ThatNot(got.Equal(s.c))
}

func TestRestoreBaselineConfiguration(t *testing.T) {
	defer assert.PushTester(t)()
	b, _, _ := baselineDomain(t)
	digest := sha256.Sum256(restoreCredential(t))
	for _, config := range []struct {
		b           *BaselineRecovery
		root, local []byte
		role        Role
		digest      [32]byte
	}{
		{nil, b.wallet.root, b.wallet.local, Requester, digest},
		{&BaselineRecovery{}, b.wallet.root, b.wallet.local, Requester, digest},
		{b, []byte("other"), b.wallet.local, Requester, digest},
		{b, b.wallet.root, []byte("other"), Requester, digest},
		{b, b.wallet.root, b.wallet.local, Target, digest},
		{b, b.wallet.root, b.wallet.local, Requester, [32]byte{}},
	} {
		a, err := NewBaselineRestoreAccess(config.b, config.root, config.local,
			config.role, config.digest)
		assert.Equal(err, ErrConfiguration)
		assert.Nil(a)
	}
	for _, a := range []*BaselineRestoreAccess{nil, {}} {
		_, err := a.ReleaseConfirmedBaseline(t.Context(), restoreCredential(t))
		assert.Equal(err, ErrRestoreAuthorization)
	}
}

type restoreCancelVerifier struct{ cancel context.CancelFunc }

func (v restoreCancelVerifier) VerifyActivationMaterial(context.Context,
	[]byte, []byte,
) error {
	v.cancel()
	return nil
}

func TestRestoreBaselineReadFailureAndCleanup(t *testing.T) {
	defer assert.PushTester(t)()
	b, original, v := baselineDomain(t)
	s := &restoreReadPort{baselinePort: original}
	b.store = s
	credential := restoreCredential(t)
	a := try.To1(NewBaselineRestoreAccess(b, b.wallet.root, b.wallet.local,
		Requester, sha256.Sum256(credential)))
	refuse := func(ctx context.Context) error {
		got, err := a.ReleaseConfirmedBaseline(ctx, credential)
		assert.Error(err)
		assert.SNil(got.Identity.WrappedRecord)
		assert.SNil(got.Activation.Token)
		assert.That(bytes.Equal(s.last.Identity.WrappedRecord,
			make([]byte, len(s.last.Identity.WrappedRecord))))
		assert.That(bytes.Equal(s.last.Activation.Token,
			make([]byte, len(s.last.Activation.Token))))
		return err
	}
	assert.Equal(refuse(t.Context()), ErrIncompleteBaseline)
	assert.Equal(v.calls, 0)
	marker := b.marker(s.c)
	s.m = &marker
	for _, mutate := range []func(*BaselineRecoveryMarker){
		func(m *BaselineRecoveryMarker) { m.Version++ },
		func(m *BaselineRecoveryMarker) { m.Point++ },
		func(m *BaselineRecoveryMarker) { m.Profile = "other" },
		func(m *BaselineRecoveryMarker) { m.Binding[0] ^= 1 },
	} {
		wrong := marker
		mutate(&wrong)
		s.m = &wrong
		assert.Error(refuse(t.Context()))
	}
	s.m = &marker
	s.err = errors.New("unavailable source")
	assert.Equal(refuse(t.Context()), s.err)
	s.err = nil
	s.c.Contacts.PeerDeclaration[0] ^= 1
	assert.Error(refuse(t.Context()))
	s.c.Contacts.PeerDeclaration[0] ^= 1

	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	for _, identityFailure := range []bool{true, false} {
		b.identity = baselineIdentityVerifier{}
		v.err = nil
		if identityFailure {
			b.identity = baselineIdentityVerifier{errors.New(activationTestToken)}
		} else {
			v.err = errors.New(activationTestToken)
		}
		assert.Equal(refuse(t.Context()), ErrInvalidBaseline)
		assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(activationTestToken)))
	}
	b.identity = baselineIdentityVerifier{}
	v.err, v.panicValue = nil, "unexpected verifier panic"
	func() {
		defer func() { assert.Equal(recover(), v.panicValue) }()
		_, _ = a.ReleaseConfirmedBaseline(t.Context(), credential)
	}()
	assert.That(bytes.Equal(s.last.Activation.Token,
		make([]byte, len(s.last.Activation.Token))))
	ctx, cancel := context.WithCancel(t.Context())
	b.activation = restoreCancelVerifier{cancel}
	assert.ErrorIs(refuse(ctx), context.Canceled)
	reads := s.reads
	assert.ErrorIs(refuse(ctx), context.Canceled)
	assert.Equal(s.reads, reads)
	assert.Equal(s.puts, 0)
}
