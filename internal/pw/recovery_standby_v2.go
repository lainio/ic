package pw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/netip"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/torcontrol"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

var errStandbyActivation = errors.New("standby activation refused")

// One component per replacement, constructed only by trusted local composition.
// The restore binding fixes Vault, designated Wallet, independent pins/role and
// the shared owner mutation/lifecycle mutex. The digest MUST be the same digest
// provisioned into that Wallet access. Service Tor MUST be dedicated and separate
// from Wallet verification Tor. No production call site or endpoint exists.
type standbyActivationV2 struct {
	restore     *inactiveBaselineRestoreV2
	tor         torcontrol.Client
	credential  [sha256.Size]byte
	service     *torcontrol.Standby
	stopErr     error
	closed      bool
	liveBackend netip.AddrPort
}

// newLiveStandbyActivationV2 fixes the sole live backend in trusted composition.
// Requests cannot select the mode or destination. All Start guards are shared.
func newLiveStandbyActivationV2(r *inactiveBaselineRestoreV2,
	service torcontrol.Client, credentialDigest [sha256.Size]byte,
	backend netip.AddrPort,
) (_ *standbyActivationV2, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.That(backend.Addr() == netip.MustParseAddr("127.0.0.1"),
		errStandbyActivation)
	assert.That(backend.Port() != 0, errStandbyActivation)
	s := try.To1(newStandbyActivationV2(r, service, credentialDigest))
	s.liveBackend = backend
	return s, nil
}

func newStandbyActivationV2(r *inactiveBaselineRestoreV2,
	service torcontrol.Client, credentialDigest [sha256.Size]byte,
) (_ *standbyActivationV2, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return errStandbyActivation })
	assert.NotNil(r)
	assert.NotNil(r.access)
	assert.NotNil(r.destination)
	assert.NotNil(r.owner)
	assert.NotEmpty(service.SocketPath)
	assert.NotEmpty(service.CookiePath)
	assert.That(credentialDigest != [sha256.Size]byte{})
	return &standbyActivationV2{restore: r, tor: service,
		credential: credentialDigest}, nil
}

func (s *standbyActivationV2) authorize(credential []byte) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.SLen(credential, 32, wallet.ErrRestoreAuthorization)
	digest := sha256.Sum256(credential)
	assert.Equal(subtle.ConstantTimeCompare(digest[:], s.credential[:]), 1,
		wallet.ErrRestoreAuthorization)
	return nil
}

// Start requires explicit local authorization and exact independently validated
// Wallet and Node copies. All I/O is outside the one Node View; the owner mutex
// spans release, validation and service handoff. No persistent state is written.
func (s *standbyActivationV2) Start(ctx context.Context,
	credential []byte,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	r := s.restore
	r.owner.Lock()
	defer r.owner.Unlock()
	try.To(s.authorize(credential))
	assert.ThatNot(s.closed, errStandbyActivation)
	assert.Nil(s.service, errStandbyActivation)
	try.To(s.stopErr)
	try.To(ctx.Err())
	c := try.To1(r.access.ReleaseConfirmedBaseline(ctx, credential))
	defer c.Clear()
	assert.Equal(c.History.Role, r.role, errStandbyActivation)
	try.To((HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(r.root, r.local,
		c.History))
	try.To((RecoveryContactsVerifierV2{}).VerifyRecoveryContactsV2(r.root,
		r.local, r.role, c.History, c.Contacts))
	var material inactiveRecoveryMaterial
	defer func() { material.clear() }()
	try.To(r.destination.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		try.To(ctx.Err())
		h := try.To1(readLocalHistoryV2(tx, r.root, r.local,
			r.role == wallet.Requester))
		assert.That(h.accepted, errStandbyActivation)
		assert.Equal(h.version, uint8(2), errStandbyActivation)
		assert.ThatNot(h.held, errStandbyActivation)
		assert.ThatNot(h.useSeen, errStandbyActivation)
		assert.Equal(h.firstUse.Version, uint8(0), errStandbyActivation)
		companion := invitationKey
		if r.role == wallet.Requester {
			companion = attemptKey
		}
		for name, expected := range map[string][]byte{
			acceptedKey: c.History.AcceptedRecord, companion: c.History.Companion,
		} {
			raw, found := try.To2(tx.Get([]byte(name)))
			defer clear(raw)
			assert.That(found, errStandbyActivation)
			assert.That(bytes.Equal(raw, expected), errStandbyActivation)
		}
		// Require the restored profile, including absence of operational state.
		try.To(tx.Each(func(k, raw []byte) (err error) {
			defer clear(raw)
			defer err2.Handle(&err, nil)
			assert.That(string(k) == acceptedKey || string(k) == companion,
				errStandbyActivation)
			return nil
		}))
		for _, name := range inactiveForbiddenNamespaces {
			if name != inactiveRecoveryNamespace && name != acceptedKey &&
				name != companion {
				assert.ThatNot(try.To1(tx.HasChild([]byte(name))),
					errStandbyActivation)
			}
		}
		material = try.To1(readInactiveRecoveryMaterial(tx))
		ns := try.To1(tx.Child([]byte(inactiveRecoveryNamespace)))
		try.To(ns.Each(func(k, raw []byte) (err error) {
			defer clear(raw)
			defer err2.Handle(&err, nil)
			if string(k) == inactivePermissionKey {
				record := try.To1(readInactivePermission(tx))
				assert.NotNil(record, errStandbyActivation)
				assert.That(
					record.State == recoveryPending,
					errStandbyActivation,
				)
				_, staged := try.To2(
					validateInactivePermission(tx, r.root, r.local,
						r.role, *record),
				)
				defer staged.clear()
				return nil
			}
			assert.That(string(k) == inactiveRecoveryKey, errStandbyActivation)
			return nil
		}))
		assert.That(bytes.Equal(material.Identity, c.Identity.WrappedRecord),
			errStandbyActivation)
		assert.That(bytes.Equal(material.Own, c.Contacts.OwnDeclaration),
			errStandbyActivation)
		assert.That(bytes.Equal(material.Peer, c.Contacts.PeerDeclaration),
			errStandbyActivation)
		assert.That(bytes.Equal(material.Token, c.Activation.Token),
			errStandbyActivation)
		return nil
	}))
	var own SignedRecoveryContactV2
	try.To(wire.UnmarshalCanonical(&own, c.Contacts.OwnDeclaration))
	try.To(ctx.Err())
	// Start itself owns failure/panic cleanup. Assignment publishes only success.
	if s.liveBackend.IsValid() {
		s.service = try.To1(s.tor.StartLive(ctx, own.Payload.ServiceID,
			material.Token, s.liveBackend))
	} else {
		s.service = try.To1(s.tor.Start(ctx, own.Payload.ServiceID, material.Token))
	}
	return nil
}

func (s *standbyActivationV2) Observe(ctx context.Context) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	s.restore.owner.Lock()
	defer s.restore.owner.Unlock()
	assert.NotNil(s.service, errStandbyActivation)
	return s.service.Observe(ctx)
}

// Stop authorizes against the local digest only, even when Wallet/verifier or
// staged state is unavailable. It can release only this component's handle.
func (s *standbyActivationV2) Stop(credential []byte) (err error) {
	defer err2.Handle(&err, nil)
	s.restore.owner.Lock()
	defer s.restore.owner.Unlock()
	try.To(s.authorize(credential))
	return s.stop()
}

func (s *standbyActivationV2) stop() error {
	if s.service != nil {
		defer func() { s.service = nil }()
		s.stopErr = torcontrol.ErrCleanup // Also retained if Close panics.
		s.stopErr = s.service.Close()
	}
	return s.stopErr
}

// Close is unconditional component shutdown, distinct from authorized Stop.
// Trusted composition calls it before closing the Vault, without holding owner.
// This component cannot start again after shutdown, including after failure.
func (s *standbyActivationV2) Close() error {
	s.restore.owner.Lock()
	defer s.restore.owner.Unlock()
	s.closed = true
	return s.stop()
}
