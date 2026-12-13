package wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

type permissionReleasePort struct {
	*permissionPort
	change bool
}

func (s *permissionReleasePort) ReadPermissionBaselineState(
	ctx context.Context,
) (
	PermissionBaselineState, error,
) {
	state, err := s.permissionPort.ReadPermissionBaselineState(ctx)
	if s.change {
		s.c.Identity.WrappedRecord[0] ^= 1
		s.record.Assertion[0] ^= 1
	}
	return state, err
}

func TestPermissionRestoreAuthorizationAndExactRead(t *testing.T) {
	defer assert.PushTester(t)()
	p, s, verifier, activation := permissionDomain(t)
	try.To1(p.base.ConfirmBaselineRecoveryPoint(t.Context()))
	try.To1(p.ConfirmPermissionBaseline(t.Context(), []byte("owned assertion")))
	source := &permissionReleasePort{permissionPort: s}
	p.base.store = source
	credential := restoreCredential(t)
	a := try.To1(NewBaselineRestoreAccess(p.base, p.base.wallet.root,
		p.base.wallet.local, Requester, sha256.Sum256(credential)))
	access := try.To1(a.PermissionRestore(verifier))
	reads, calls := s.reads, activation.calls
	for _, wrong := range [][]byte{nil, {}, credential[:31], make([]byte, 33),
		restoreCredential(t)} {
		got, err := access.ReleaseConfirmedPermission(t.Context(), wrong)
		assert.ErrorIs(err, ErrRestoreAuthorization)
		assert.SNil(got.Assertion)
		assert.SNil(got.Base.Activation.Token)
	}
	assert.Equal(s.reads, reads)
	assert.Equal(activation.calls, calls)
	expected := s.c.Clone()
	defer expected.Clear()
	assertion := bytes.Clone(s.record.Assertion)
	defer clear(assertion)
	source.change = true
	got := try.To1(access.ReleaseConfirmedPermission(t.Context(), credential))
	defer got.Clear()
	assert.That(got.Base.Equal(expected))
	assert.That(bytes.Equal(got.Assertion, assertion))
	assert.Equal(s.reads, reads+1)
	assert.Equal(activation.calls, calls+1)
	assert.Equal(s.publications, 1)
	assert.Equal(s.puts, 1)
	assert.ThatNot(got.Base.Equal(s.c))
}

func TestPermissionRestoreFailuresAndCleanup(t *testing.T) {
	for _, mode := range []string{"no-base", "no-permission", "record-version",
		"base-binding", "record-binding", "history", "partial-error", "verifier",
		"panic", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			p, s, v, _ := permissionDomain(t)
			try.To1(p.base.ConfirmBaselineRecoveryPoint(t.Context()))
			try.To1(
				p.ConfirmPermissionBaseline(
					t.Context(),
					[]byte("owned assertion"),
				),
			)
			credential := restoreCredential(t)
			a := try.To1(NewBaselineRestoreAccess(p.base, p.base.wallet.root,
				p.base.wallet.local, Requester, sha256.Sum256(credential)))
			access := try.To1(a.PermissionRestore(v))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "no-base":
				s.m = nil
			case "no-permission":
				s.record = nil
			case "record-version":
				s.record.Version++
			case "base-binding":
				s.m.Binding[0] ^= 1
			case "record-binding":
				s.record.Base.Binding[0] ^= 1
			case "history":
				s.c.History.AcceptedRecord[0] ^= 1
			case "partial-error":
				s.err = errors.New("source unavailable")
			case "verifier":
				v.err = errors.New("synthetic private diagnostic")
			case "panic":
				v.panicValue = "unexpected verifier panic"
			case "cancel":
				p.base.activation = restoreCancelVerifier{cancel}
			}
			var trace bytes.Buffer
			oldTracer := err2.ErrorTracer()
			err2.SetErrorTracer(&trace)
			defer err2.SetErrorTracer(oldTracer)
			if mode == "panic" {
				func() {
					defer func() { assert.Equal(recover(), v.panicValue) }()
					_, _ = access.ReleaseConfirmedPermission(ctx, credential)
					t.Fatal("panic swallowed")
				}()
			} else {
				got, err := access.ReleaseConfirmedPermission(ctx, credential)
				assert.Error(err)
				assert.SNil(got.Assertion)
				assert.SNil(got.Base.Identity.WrappedRecord)
				if mode == "partial-error" {
					assert.Equal(err, s.err)
				}
				if mode == "cancel" {
					assert.ErrorIs(err, context.Canceled)
				}
				if mode == "verifier" {
					assert.ErrorIs(err, ErrPermissionBaseline)
				}
			}
			assert.That(
				bytes.Equal(
					s.last.Base.Candidate.Identity.WrappedRecord,
					make(
						[]byte,
						len(s.last.Base.Candidate.Identity.WrappedRecord),
					),
				),
			)
			assert.That(bytes.Equal(s.last.Base.Candidate.Activation.Token,
				make([]byte, len(s.last.Base.Candidate.Activation.Token))))
			if s.last.Record != nil {
				assert.That(bytes.Equal(s.last.Record.Assertion,
					make([]byte, len(s.last.Record.Assertion))))
			}
			assert.ThatNot(
				bytes.Contains(
					trace.Bytes(),
					[]byte("synthetic private diagnostic"),
				),
			)
			assert.Equal(s.publications, 1)
		})
	}
}

func TestPermissionRestoreConfiguration(t *testing.T) {
	defer assert.PushTester(t)()
	p, _, v, _ := permissionDomain(t)
	for _, a := range []*BaselineRestoreAccess{nil, {}} {
		got, err := a.PermissionRestore(v)
		assert.ErrorIs(err, ErrConfiguration)
		assert.Nil(got)
	}
	a := try.To1(NewBaselineRestoreAccess(p.base, p.base.wallet.root,
		p.base.wallet.local, Requester, sha256.Sum256(restoreCredential(t))))
	_, err := a.PermissionRestore(nil)
	assert.ErrorIs(err, ErrConfiguration)
	var absent *PermissionRestoreAccess
	_, err = absent.ReleaseConfirmedPermission(t.Context(), nil)
	assert.ErrorIs(err, ErrRestoreAuthorization)
}
