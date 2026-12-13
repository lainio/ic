package wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

var ErrRestoreAuthorization = errors.New("wallet: restore authorization refused")

// BaselineRestoreAccess is a development local bearer-capability boundary.
// Trusted composition fixes the designated source and independent identity.
// Provision a separate random 32-byte owner recovery credential and retain it
// independently; configure only its SHA-256 digest here. Never reuse a wrapping
// key, storage key, Node API token, public pin, Tor key or confirmation marker.
// This neither selects production authentication nor resists copied credentials
// or compromised composition. No credential is stored or sent by this component.
type BaselineRestoreAccess struct {
	baseline         *BaselineRecovery
	credentialDigest [sha256.Size]byte
}

func NewBaselineRestoreAccess(b *BaselineRecovery, root, local []byte,
	role Role, credentialDigest [sha256.Size]byte,
) (_ *BaselineRestoreAccess, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return ErrConfiguration })
	assert.NotNil(b)
	assert.NotNil(b.wallet)
	assert.That(bytes.Equal(root, b.wallet.root))
	assert.That(bytes.Equal(local, b.wallet.local))
	assert.Equal(role, b.wallet.role)
	assert.That(credentialDigest != [sha256.Size]byte{})
	return &BaselineRestoreAccess{b, credentialDigest}, nil
}

// ReleaseConfirmedBaseline returns owned material from the SAME aggregate read
// whose marker and complete evidence were validated. The request supplies only
// a credential; it cannot select a source, verifier, identity or role. The caller
// owns successful material and must Clear it. No status flag authorizes release.
func (a *BaselineRestoreAccess) ReleaseConfirmedBaseline(ctx context.Context,
	credential []byte,
) (_ BaselineRecoveryCandidate, err error) {
	defer assert.PushAsserter(assert.Plain)()
	var s BaselineRecoveryState
	defer err2.Handle(&err,
		err2.Err(func(error) { s.Candidate.Clear() }),
		func(p any) {
			s.Candidate.Clear()
			panic(p) // Cleanup must not swallow unexpected verifier panics.
		})
	try.To(ctx.Err())
	try.To(a.authorize(credential))

	// Clear partial values even if a trusted port returns material with an error.
	var readErr error
	s, readErr = a.baseline.store.ReadBaselineRecoveryState(ctx)
	try.To(readErr)
	assert.NotNil(s.Marker, ErrIncompleteBaseline)
	try.To(a.baseline.checkMarker(s))
	try.To(a.baseline.validate(ctx, s.Candidate))
	try.To(ctx.Err())
	// Transfer ownership without retaining a second private-material copy.
	return s.Candidate, nil
}

func (a *BaselineRestoreAccess) authorize(credential []byte) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.NotNil(a, ErrRestoreAuthorization)
	assert.NotNil(a.baseline, ErrRestoreAuthorization)
	assert.SLen(credential, sha256.Size, ErrRestoreAuthorization)

	digest := sha256.Sum256(credential)
	defer clear(digest[:])
	assert.That(
		subtle.ConstantTimeCompare(digest[:], a.credentialDigest[:]) == 1,
		ErrRestoreAuthorization,
	)

	return nil
}
