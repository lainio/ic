package wallet

import (
	"context"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

// PermissionRestoreMaterial owns the exact validated aggregate, without either
// private marker binding. Successful callers must Clear it.
type PermissionRestoreMaterial struct {
	Base      BaselineRecoveryCandidate
	Assertion []byte
}

func (m PermissionRestoreMaterial) Clear() {
	m.Base.Clear()
	clear(m.Assertion)
}

// PermissionRestoreAccess derives only from the same configured source and
// credential boundary. The verifier is trusted composition, never request data.
type PermissionRestoreAccess struct {
	access     *BaselineRestoreAccess
	permission *PermissionBaseline
}

func (a *BaselineRestoreAccess) PermissionRestore(
	verifier PermissionBaselineVerifier,
) (_ *PermissionRestoreAccess, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return ErrConfiguration })
	assert.NotNil(a)
	assert.NotNil(a.baseline)
	p := try.To1(a.baseline.PermissionBaseline(verifier))
	return &PermissionRestoreAccess{a, p}, nil
}

// ReleaseConfirmedPermission authorizes before reading, then transfers owned
// base material and assertion from ONE fully validated aggregate. No write,
// repair, status-based release or independently selected source is possible.
func (a *PermissionRestoreAccess) ReleaseConfirmedPermission(
	ctx context.Context, credential []byte,
) (_ PermissionRestoreMaterial, err error) {
	defer assert.PushAsserter(assert.Plain)()
	var s PermissionBaselineState
	defer err2.Handle(&err, err2.Err(func(error) { s.Clear() }),
		func(p any) { s.Clear(); panic(p) })
	try.To(ctx.Err())
	assert.NotNil(a, ErrRestoreAuthorization)
	try.To(a.access.authorize(credential))
	var readErr error
	s, readErr = a.permission.store.ReadPermissionBaselineState(ctx)
	try.To(readErr)
	assert.NotNil(s.Record, ErrPermissionBaseline)
	try.To(s.Record.Validate())
	try.To(a.permission.validate(ctx, s, s.Record.Assertion))
	try.To(ctx.Err())
	return PermissionRestoreMaterial{s.Base.Candidate, s.Record.Assertion}, nil
}
