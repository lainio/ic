package pw

import (
	"context"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/torcontrol"
	"github.com/lainio/ic/wallet"
)

// RecoveryActivationVerifierV2 is a development adapter. Its Client must use
// a disposable offline Tor selected by trusted composition. The Wallet calls
// this only after authenticating the exact own declaration against its history.
// No production Node, service activation or mobile custody decision is implied.
type RecoveryActivationVerifierV2 struct{ Tor torcontrol.Client }

var _ wallet.ActivationMaterialVerifier = RecoveryActivationVerifierV2{}

func (v RecoveryActivationVerifierV2) VerifyActivationMaterial(
	ctx context.Context, ownDeclaration, token []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(
		&err,
		func(error) error { return wallet.ErrInvalidActivationMaterial },
	)
	assert.SNotEmpty(ownDeclaration, wallet.ErrInvalidActivationMaterial)
	assert.SShorter(ownDeclaration, wallet.MaxRecoveryContactBytes+1,
		wallet.ErrInvalidActivationMaterial)
	var own SignedRecoveryContactV2
	try.To(wire.UnmarshalCanonical(&own, ownDeclaration))
	assert.Equal(own.Payload.Version, 1, wallet.ErrInvalidActivationMaterial)
	assert.Equal(
		own.Payload.Generation,
		uint64(0),
		wallet.ErrInvalidActivationMaterial,
	)
	try.To(validateRecoveryServiceID(own.Payload.ServiceID))
	try.To(v.Tor.Match(ctx, own.Payload.ServiceID, token))
	return nil
}
