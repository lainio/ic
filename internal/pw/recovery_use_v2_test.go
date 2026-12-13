package pw

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/nodeidentity"
	"github.com/lainio/ic/internal/policy"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

type useSurvivor struct {
	wallet                            vaultFixture
	root, local, wrapping, credential []byte
	role                              wallet.Role
	publicEvidence                    [3]key.Hash
}

// Compose BOTH Wallets from one original exchange. Return no original Node,
// signer, token or aggregate. The two public replay probes carry no authority.
func recoveryUseBeforeLoss(t *testing.T, selected wallet.Role, realTor bool) (
	[2]useSurvivor, []byte, []byte,
) {
	t.Helper()
	defer assert.PushTester(t)()
	var generator *offlineTor
	if realTor {
		generator = startOfflineTor(t)
	}
	a := newBaselineFixture(t, wallet.Requester, generator)
	b := baselineFixture{source: a.source, destination: newVault(t),
		root: bytes.Clone(a.root), local: bytes.Clone(a.source.local.public),
		activation: a.activation}
	b.candidate.History = captureHistory(t, a.source, wallet.Target)
	b.candidate.Contacts = wallet.RecoveryContactsV2{
		OwnDeclaration:  bytes.Clone(a.candidate.Contacts.PeerDeclaration),
		PeerDeclaration: bytes.Clone(a.candidate.Contacts.OwnDeclaration)}
	b.candidate.Activation.Token = bytes.Clone(a.candidate.Activation.Token)
	if realTor {
		b.candidate.Activation.Token = bytes.Clone(a.peerToken)
	}
	b.wrappingKey = try.To1(os.ReadFile(a.source.local.unlock))
	b.candidate.Identity.WrappedRecord = try.To1(
		nodeidentity.ReadRecoveryMaterial(
			filepath.Join(
				a.source.local.dir,
				"identity.json",
			),
			b.wrappingKey,
			b.local,
		),
	)
	defer b.candidate.Clear()
	w := historyWallet(t, b.destination.vault, b.root, b.local, wallet.Target)
	store := try.To1(vaultstore.New(b.destination.vault))
	try.To(w.PreserveEstablishedPWHistoryV2(b.candidate.History))
	try.To(
		try.To1(w.IdentityMaterial(store, identityRecoveryVerifier{b.wrappingKey})).
			PreserveIdentityMaterial(b.candidate.Identity),
	)
	try.To(contactArchive(t, w, b.destination.vault).
		PreserveRecoveryContactsV2(b.candidate.Contacts))
	try.To(activationArchive(t, w, b.destination.vault, b.activation).
		PreserveActivationMaterial(t.Context(), b.candidate.Activation))
	assert.ThatNot(
		bytes.Equal(a.destination.lease.secret, b.destination.lease.secret),
	)
	assert.ThatNot(bytes.Equal(a.wrappingKey, b.wrappingKey))
	var survivors [2]useSurvivor
	for i, f := range []baselineFixture{a, b} {
		credential := newOwnerRecoveryCredential(t)
		confirmedPermissionAccess(t, f, credential)
		survivors[i] = useSurvivor{
			wallet:     f.destination,
			root:       bytes.Clone(f.root),
			local:      bytes.Clone(f.local),
			wrapping:   bytes.Clone(f.wrappingKey),
			credential: credential,
			role:       f.candidate.History.Role,
			publicEvidence: [3]key.Hash{
				key.HashTagged(
					"test-original/v1",
					f.candidate.History.AcceptedRecord,
				),
				key.HashTagged(
					"test-original/v1",
					f.candidate.Contacts.OwnDeclaration,
				),
				key.HashTagged(
					"test-original/v1",
					f.candidate.Contacts.PeerDeclaration,
				)},
		}
	}
	// Genuine separately signed pre-loss recovery-response PROBE. No recovery
	// use exchange or recovery Node is constructed before loss.
	initiator, responder := a, b
	if selected == wallet.Target {
		initiator, responder = b, a
	}
	var contact SignedRecoveryContactV2
	try.To(
		wire.UnmarshalCanonical(
			&contact,
			responder.candidate.Contacts.OwnDeclaration,
		),
	)
	digest := key.HashTagged(
		outgoingHistoryPurposeV2,
		a.candidate.History.AcceptedRecord,
	)
	binding := recoveryUseBindingV2{
		Version:        1,
		Root:           a.root,
		Requester:      a.local,
		Target:         b.local,
		AcceptedDigest: digest[:],
		Initiator:      initiator.local,
		Responder:      responder.local,
		Hostname:       contact.Payload.ServiceID,
	}
	p := recoveryUseRequestV2{Binding: binding, Nonce: make([]byte, 32)}
	try.To1(rand.Read(p.Nonce))
	request := signedUseRequest(
		t,
		p,
		permissionSigner(initiator),
		recoveryUseRequestPurposeV2,
	)
	response := signedUseResponse(t, recoveryUseResponse(p, request),
		permissionSigner(responder), recoveryUseResponsePurposeV2)
	try.To(verifyRecoveryUseResponse(response, recoveryUseResponse(p, request)))
	// Actual legacy v2 first-use response from the SAME original establishment.
	old := &firstUseFixtureV2{
		a.source,
		ContactRuntimeV2{true, aliceServiceOrigin},
		ContactRuntimeV2{true, "http://127.0.0.1:12345"},
	}
	saved := try.To1(old.startUseV2())
	legacy := try.To1(old.bobUseV2(saved.request, a.source.local.handle))
	try.To1(old.receiveUseV2(legacy))
	a.candidate.Clear()
	b.candidate.Clear()
	clear(a.peerToken)
	clear(b.wrappingKey)
	if generator != nil {
		generator.stop(t)
	}
	for _, source := range []*vaultFixture{&a.source.alice, &a.source.f} {
		try.To(source.db.Close())
		try.To(os.Remove(source.path))
		_, err := os.Stat(source.path)
		assert.ErrorIs(err, os.ErrNotExist)
		clear(source.lease.secret)
	}
	for _, identity := range []*savedSigner{
		&a.source.peer, &a.source.local, &a.source.root,
	} {
		for _, path := range []string{identity.dir, identity.unlock} {
			try.To(os.RemoveAll(path))
			_, err := os.Stat(path)
			assert.ErrorIs(err, os.ErrNotExist)
		}
		identity.handle = nil
	}
	a.source.signer.Handle = nil
	return survivors, response, legacy
}

func signedUseRequest(t *testing.T, p recoveryUseRequestV2, signer key.Handle,
	purpose string,
) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(wire.Marshal(signedRecoveryUseRequestV2{Payload: p,
		Signature: try.To1(signRecoveryUse(signer, purpose, p))}))
}

func signedUseResponse(t *testing.T, p recoveryUseResponseV2, signer key.Handle,
	purpose string,
) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(wire.Marshal(signedRecoveryUseResponseV2{Payload: p,
		Signature: try.To1(signRecoveryUse(signer, purpose, p))}))
}

type useEndpoint struct {
	survivor useSurvivor
	d        *restoreDestination
	p        *permissionRecoveryV2
	u        *recoveryUseV2
}

type usePair struct {
	initiator, responder *useEndpoint
	preLoss, legacy      []byte
	verifier, service    *offlineTor
	standby              *standbyActivationV2
}

func restoreRecoveryUsePair(
	t *testing.T,
	selected wallet.Role,
	realTor bool,
) *usePair {
	t.Helper()
	defer assert.PushTester(t)()
	survivors, preLoss, legacy := recoveryUseBeforeLoss(t, selected, realTor)
	f := &usePair{preLoss: preLoss, legacy: legacy}
	if realTor {
		f.verifier = startOfflineTor(t)
	}
	for _, s := range survivors {
		s.wallet.reopen(t)
		// Cover restore and activation too, from immediately after Wallet reopen.
		walletBytes := try.To1(os.ReadFile(s.wallet.path))
		remaining := s.wallet.lease.remaining.Load()
		t.Cleanup(func() {
			defer assert.PushTester(t)()
			assert.That(bytes.Equal(walletBytes,
				try.To1(os.ReadFile(s.wallet.path))))
			assert.Equal(s.wallet.lease.remaining.Load(), remaining)
		})
		t.Cleanup(func() { clear(s.wrapping); clear(s.credential) })
		w := historyWallet(t, s.wallet.vault, s.root, s.local, s.role)
		var verifier wallet.ActivationMaterialVerifier = &activationProbe{}
		if realTor {
			verifier = RecoveryActivationVerifierV2{Tor: f.verifier.client}
		}
		b := try.To1(
			w.BaselineRecoveryPoint(
				try.To1(vaultstore.New(s.wallet.vault)),
				identityRecoveryVerifier{
					s.wrapping,
				},
				RecoveryContactsVerifierV2{},
				verifier,
			),
		)
		a := restoreAccess(t, b, s.root, s.local, s.role, s.credential)
		d := newRestoreDestination(t)
		p := permissionRecoveryOperation(t, d, a, s.root, s.local, s.role)
		try.To(p.Restore(t.Context(), s.credential))
		e := &useEndpoint{survivor: s, d: d, p: p}
		if s.role == selected {
			f.initiator = e
		} else {
			f.responder = e
		}
	}
	return f
}

func newRecoveryUsePair(
	t *testing.T,
	selected wallet.Role,
	realTor bool,
) *usePair {
	t.Helper()
	defer assert.PushTester(t)()
	f := restoreRecoveryUsePair(t, selected, realTor)
	if realTor {
		f.service = startOfflineTor(t)
	}
	r := f.responder
	if realTor {
		f.standby = standbyOperation(
			t,
			r.p.restore,
			f.service.client,
			r.survivor.credential,
		)
	} else {
		// Local controller protocol probe, explicitly not Tor evidence.
		m := try.To1(r.p.access.ReleaseConfirmedPermission(
			t.Context(), r.survivor.credential))
		probe := newStandbyServiceProbe(t, m.Base)
		m.Clear()
		f.standby = standbyOperation(t, r.p.restore, probe.client,
			r.survivor.credential)
	}
	try.To(f.standby.Start(t.Context(), r.survivor.credential)) // Pending only.
	for _, e := range []*useEndpoint{f.initiator, r} {
		var standby *standbyActivationV2
		if e == r {
			standby = f.standby
		}
		e.u = try.To1(
			newRecoveryUseV2(e.p, selected, e.survivor.wrapping, standby),
		)
		t.Cleanup(e.u.Close)
	}
	return f
}

func (e *useEndpoint) authorize(t *testing.T) {
	t.Helper()
	defer assert.PushTester(t)()
	try.To(e.p.Reauthorize(t.Context(), e.survivor.credential))
}

func (e *useEndpoint) reopen(t *testing.T) {
	t.Helper()
	defer assert.PushTester(t)()
	selected, standby := e.u.initiatorRole, e.u.standby
	e.u.Close()
	e.d.reopen(t)
	e.p.restore.destination = e.d.vault
	e.u = try.To1(newRecoveryUseV2(e.p, selected, e.survivor.wrapping, standby))
	t.Cleanup(e.u.Close)
}

func (e *useEndpoint) state(
	t *testing.T,
	state recoveryuse.State,
) *recoveryuse.Record {
	t.Helper()
	defer assert.PushTester(t)()
	r := try.To1(e.u.Read())
	if state == "" {
		assert.Nil(r)
		return nil
	}
	assert.NotNil(r)
	assert.Equal(r.State, state)
	return r
}

func (e *useEndpoint) noLegacy(t *testing.T) {
	t.Helper()
	defer assert.PushTester(t)()
	s := e.survivor
	try.To(e.d.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		history, found := try.To2(tx.Get([]byte(acceptedKey)))
		assert.That(found)
		material := try.To1(readInactiveRecoveryMaterial(tx))
		defer material.clear()
		for i, raw := range [][]byte{history, material.Own, material.Peer} {
			assert.That(
				key.HashTagged("test-original/v1", raw) == s.publicEvidence[i],
			)
		}
		try.To(noFirstUseV2(tx))
		for _, name := range []string{
			"local-device-auth-v1", "known-introductions-v1",
			"verified-ad-claims-v1", outgoingKey, messageEnvelopeKey, messageSentKey,
			inboxKey, messageACKKey} {
			_, found := try.To2(tx.Get([]byte(name)))
			assert.ThatNot(found)
			assert.ThatNot(try.To1(tx.HasChild([]byte(name))))
		}
		_, _, messageErr := outgoingHistoryV2(tx, s.root, s.local)
		assert.Error(messageErr)
		return nil
	}))
	e.d.owner.Lock()
	defer e.d.owner.Unlock()
	_, err := SaveFirstUseV2(e.d.vault, s.root, s.local, e.u.signer,
		ContactRuntimeV2{true, aliceServiceOrigin})
	assert.Error(err)
}

func exerciseRecoveryUse(t *testing.T, f *usePair) {
	t.Helper()
	defer assert.PushTester(t)()
	i, r := f.initiator, f.responder
	i.d.unchanged(t, func() {
		raw, err := i.u.SendUse(t.Context())
		assert.Error(err)
		assert.SNil(raw)
	})
	i.authorize(t)
	var request0 []byte
	r.d.unchanged(t, func() { request0 = try.To1(i.u.SendUse(t.Context())) })
	r.d.unchanged(t, func() {
		raw, err := r.u.RespondUse(t.Context(), bytes.Clone(request0))
		assert.Error(err)
		assert.SNil(raw)
	})
	r.authorize(t)
	for _, e := range []*useEndpoint{i, r} {
		try.To(e.survivor.wallet.db.Close())
	}
	if f.verifier != nil {
		f.verifier.stop(t)
	}
	i.state(t, recoveryuse.Await)
	r.state(t, "")
	var response0 []byte
	i.d.unchanged(
		t,
		func() {
			response0 = try.To1(r.u.RespondUse(t.Context(),
				bytes.Clone(request0)))
		},
	)
	r.state(t, recoveryuse.Seen)
	r.reopen(t)
	r.state(t, recoveryuse.Seen)
	r.d.unchanged(t, func() { try.To(i.u.TimeoutUse(t.Context())) })
	i.state(t, recoveryuse.Idle)
	i.reopen(t)
	i.state(t, recoveryuse.Idle)
	request1 := try.To1(i.u.SendUse(t.Context()))
	i.reopen(t)
	i.state(t, recoveryuse.Await)
	p0 := try.To1(verifyRecoveryUseRequest(request0, i.u.binding))
	p1 := try.To1(verifyRecoveryUseRequest(request1, i.u.binding))
	assert.ThatNot(bytes.Equal(p0.Nonce, p1.Nonce))
	assert.That(p0.Binding.Hostname == p1.Binding.Hostname)
	assert.Equal(p1.Attempt, uint8(1))
	for _, stale := range [][]byte{response0, f.preLoss, f.legacy} {
		i.d.unchanged(
			t,
			func() { assert.Error(i.u.ReceiveUse(t.Context(), bytes.Clone(stale))) },
		)
	}
	response1 := try.To1(r.u.RespondUse(t.Context(), bytes.Clone(request1)))
	try.To(
		verifyRecoveryUseResponse(response1, recoveryUseResponse(p1, request1)),
	)
	i.state(t, recoveryuse.Await)
	r.d.unchanged(
		t,
		func() { try.To(i.u.ReceiveUse(t.Context(), bytes.Clone(response1))) },
	)
	ready, seen := i.state(t, recoveryuse.Ready), r.state(t, recoveryuse.Seen)
	assert.That(bytes.Equal(ready.Request, seen.Request))
	assert.That(bytes.Equal(ready.Response, seen.Response))
	for _, request := range [][]byte{request0, request1} {
		r.d.unchanged(t, func() {
			raw, err := r.u.RespondUse(t.Context(), bytes.Clone(request))
			assert.Error(err)
			assert.SNil(raw)
		})
	}
	i.d.unchanged(t, func() {
		assert.Error(i.u.ReceiveUse(t.Context(), response1))
		assert.Error(i.u.TimeoutUse(t.Context()))
		_, err := i.u.SendUse(t.Context())
		assert.Error(err)
	})
	for _, e := range []*useEndpoint{i, r} {
		before := try.To1(wire.Marshal(try.To1(e.u.Read())))
		e.reopen(t)
		assert.That(
			bytes.Equal(before, try.To1(wire.Marshal(try.To1(e.u.Read())))),
		)
		e.noLegacy(t)
	}
	// Delivery is owned bytes only. No request or response used Tor transport.
}

func TestRecoveryUseBothRolesV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			f := newRecoveryUsePair(t, role, false)
			f.initiator.survivor.wallet.unchanged(t, func() {
				f.responder.survivor.wallet.unchanged(
					t,
					func() { exerciseRecoveryUse(t, f) },
				)
			})
		})
	}
}

func TestRecoveryUseRealTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_REAL_TOR") != "1" {
		t.Skip("explicit offline Tor opt-in required")
	}
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newRecoveryUsePair(t, role, true)
			f.initiator.survivor.wallet.unchanged(t, func() {
				f.responder.survivor.wallet.unchanged(
					t,
					func() { exerciseRecoveryUse(t, f) },
				)
			})
			try.To(f.standby.Close())
			f.service.stop(t)
			t.Log(
				"both originals removed; recovered signatures; " +
					"two local attempts; offline owning service observed; " +
					"all Tor children reaped",
			)
		})
	}
	t.Run("stopped-service", func(t *testing.T) {
		defer assert.PushTester(t)()
		f := newRecoveryUsePair(t, wallet.Requester, true)
		f.initiator.authorize(t)
		f.responder.authorize(t)
		request := try.To1(f.initiator.u.SendUse(t.Context()))
		try.To(f.standby.Stop(f.responder.survivor.credential))
		f.responder.d.unchanged(t, func() {
			raw, err := f.responder.u.RespondUse(t.Context(), request)
			assert.Error(err)
			assert.SNil(raw)
		})
		try.To(f.standby.Close())
		f.verifier.stop(t)
		f.service.stop(t)
	})
}

func TestRecoveryUseLostRequestAndTerminalTimeoutV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, wallet.Target, false)
	i, r := f.initiator, f.responder
	i.authorize(t)
	r.authorize(t)
	request0 := try.To1(i.u.SendUse(t.Context())) // Never delivered.
	try.To(i.u.TimeoutUse(t.Context()))
	request1 := try.To1(i.u.SendUse(t.Context()))
	response1 := try.To1(r.u.RespondUse(t.Context(), request1))
	try.To(i.u.TimeoutUse(t.Context())) // Response remains independently owned.
	assert.SNotEmpty(response1)
	i.state(t, recoveryuse.Canceled)
	assert.Error(i.u.ReceiveUse(t.Context(), response1))
	assert.Error(i.u.TimeoutUse(t.Context()))
	_, err := i.u.SendUse(t.Context())
	assert.Error(err)
	_, err = r.u.RespondUse(t.Context(), request0)
	assert.Error(err)
	i.reopen(t)
	r.reopen(t)
	i.state(t, recoveryuse.Canceled)
	r.state(t, recoveryuse.Seen)
}

func TestRecoveryUseCorruptRecordsV2(t *testing.T) {
	for _, mode := range []string{"wire", "state", "binding", "prior", "canonical",
		"oversized", "wrong-kind", "permission", "staging", "deny-set"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newRecoveryUsePair(t, wallet.Requester, false)
			e := f.initiator
			e.authorize(t)
			try.To1(e.u.SendUse(t.Context()))
			r := try.To1(e.u.Read())
			switch mode {
			case "permission":
				putRecord(t, e.d.vault, inactiveRecoveryNamespace,
					[]byte(inactivePermissionKey), []byte{0xff})
			case "staging":
				putRecord(t, e.d.vault, inactiveRecoveryNamespace,
					[]byte(inactiveRecoveryKey), []byte{0xff})
			case "deny-set":
				permissionPutRoot(t, e.d.vault, "local-denied-peers-v1",
					try.To1(wire.Marshal([]any{1, e.survivor.root,
						e.survivor.local, [][]byte{{1}}})))
			case "wrong-kind":
				try.To(e.d.vault.Update(func(tx storage.WriteTx) (err error) {
					defer err2.Handle(&err, nil)
					try.To(tx.Delete([]byte(recoveryuse.Key)))
					try.To1(tx.EnsureChild([]byte(recoveryuse.Key)))
					return nil
				}))
			default:
				switch mode {
				case "wire":
					r.Request[len(r.Request)-1] ^= 1
				case "state":
					r.State = "unknown"
				case "binding":
					r.Binding.AcceptedDigest[0] ^= 1
				case "prior":
					r.PreviousNonce = make([]byte, 32)
				}
				raw := try.To1(wire.Marshal(r))
				if mode == "canonical" {
					raw = append(raw, 0)
				}
				if mode == "oversized" {
					raw = make([]byte, recoveryuse.MaxRecordBytes+1)
				}
				permissionPutRoot(t, e.d.vault, recoveryuse.Key, raw)
			}
			e.d.unchanged(t, func() {
				got, err := e.u.Read()
				assert.Error(err)
				assert.Nil(got)
				assert.Error(e.u.TimeoutUse(t.Context()))
				_, err = newRecoveryUseV2(
					e.p,
					wallet.Requester,
					e.survivor.wrapping,
					nil,
				)
				assert.Error(err)
				// Policy validates structure, PW validates cryptographic evidence.
				// A signature-only fault does not prevent protective cancellation.
				if mode == "state" || mode == "prior" || mode == "canonical" ||
					mode == "oversized" || mode == "wrong-kind" {
					_, err = e.security("deny")
					assert.Error(err)
					_, err = e.security("delete")
					assert.Error(err)
				}
			})
		})
	}
}

type useFaultSigner struct {
	key.Handle
	failure    error
	panicValue any
	before     func()
}

func (s useFaultSigner) Sign(data []byte) ([]byte, error) {
	if s.before != nil {
		s.before()
	}
	if s.panicValue != nil {
		panic(s.panicValue)
	}
	if s.failure != nil {
		return nil, s.failure
	}
	return s.Handle.Sign(data)
}

func TestRecoveryUseSignerAndFinalRecheckV2(t *testing.T) {
	for _, mode := range []string{"error", "panic", "deny", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newRecoveryUsePair(t, wallet.Requester, false)
			e := f.initiator
			e.authorize(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			private := "synthetic-private-recovery-signer"
			s := useFaultSigner{Handle: e.u.signer}
			panicValue := &struct{}{}
			switch mode {
			case "error":
				s.failure = errors.New(private)
			case "panic":
				s.panicValue = panicValue
			case "cancel":
				s.before = cancel
			case "deny":
				s.before = func() {
					defer assert.PushTester(t)()
					b := e.u.recordBinding()
					// Deliberate reentrant fault, outside any Node transaction.
					try.To1(
						policy.DenyLocal(e.d.vault, b.Root, b.Local, b.Peer),
					)
				}
			}
			e.u.signer = s
			var trace bytes.Buffer
			old := err2.ErrorTracer()
			err2.SetErrorTracer(&trace)
			defer err2.SetErrorTracer(old)
			func() {
				if mode == "panic" {
					defer func() { assert.That(recover() == panicValue) }()
				}
				raw, err := e.u.SendUse(ctx)
				assert.Error(err)
				assert.SNil(raw)
			}()
			assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(private)))
			e.state(t, "")
		})
	}
}

func TestRecoveryUseStoppedServiceV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, wallet.Requester, false)
	f.initiator.authorize(t)
	f.responder.authorize(t)
	request := try.To1(f.initiator.u.SendUse(t.Context()))
	try.To(f.standby.Stop(f.responder.survivor.credential))
	f.responder.d.unchanged(t, func() {
		raw, err := f.responder.u.RespondUse(t.Context(), request)
		assert.Error(err)
		assert.SNil(raw)
	})
	assert.Error(f.standby.Start(t.Context(), f.responder.survivor.credential))
	f.initiator.u.Close()
	assert.Error(f.initiator.u.TimeoutUse(t.Context()))
}

func TestRecoveryUseConcurrentSendV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, wallet.Requester, false)
	f.initiator.authorize(t)
	var wg sync.WaitGroup
	done := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			defer err2.Catch(func(err error) error { done <- err; return nil },
				func(p any) { panic(p) })
			try.To1(f.initiator.u.SendUse(t.Context()))
			done <- nil
		})
	}
	wg.Wait()
	close(done)
	winners := 0
	for err := range done {
		if err == nil {
			winners++
		}
	}
	assert.Equal(winners, 1)
	f.initiator.state(t, recoveryuse.Await)
}

func TestRecoveryUseConcurrentRespondV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, wallet.Target, false)
	f.initiator.authorize(t)
	f.responder.authorize(t)
	request := try.To1(f.initiator.u.SendUse(t.Context()))
	var wg sync.WaitGroup
	done := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			defer err2.Catch(func(err error) error { done <- err; return nil },
				func(p any) { panic(p) })
			try.To1(f.responder.u.RespondUse(t.Context(), request))
			done <- nil
		})
	}
	wg.Wait()
	close(done)
	winners := 0
	for err := range done {
		if err == nil {
			winners++
		}
	}
	assert.Equal(winners, 1)
	f.responder.state(t, recoveryuse.Seen)
	f.initiator.state(t, recoveryuse.Await)
}

func (e *useEndpoint) security(action string) (_ bool, err error) {
	defer err2.Handle(&err, nil)
	e.d.owner.Lock()
	defer e.d.owner.Unlock()
	if action == "delete" {
		return DeleteHeldLocal(e.d.vault, e.survivor.root, e.survivor.local)
	}
	b := e.u.recordBinding()
	return policy.DenyLocal(e.d.vault, b.Root, b.Local, b.Peer)
}

func TestRecoveryUseSecurityCancellationV2(t *testing.T) {
	for _, action := range []string{"deny", "delete"} {
		for _, phase := range []string{
			"absent", "Await", "Idle", "Await1", "Ready", "Seen",
		} {
			t.Run(action+"/"+phase, func(t *testing.T) {
				defer assert.PushTester(t)()
				f := newRecoveryUsePair(t, wallet.Requester, false)
				i, r := f.initiator, f.responder
				i.authorize(t)
				r.authorize(t)
				var request, response []byte
				if phase != "absent" {
					request = try.To1(i.u.SendUse(t.Context()))
				}
				if phase == "Ready" || phase == "Seen" {
					response = try.To1(r.u.RespondUse(t.Context(), request))
				}
				if phase == "Ready" {
					try.To(i.u.ReceiveUse(t.Context(), response))
				}
				if phase == "Idle" || phase == "Await1" {
					try.To(i.u.TimeoutUse(t.Context()))
					if phase == "Await1" {
						request = try.To1(i.u.SendUse(t.Context()))
					}
				}
				e, other := i, r
				if phase == "Seen" {
					e, other = r, i
				}
				for _, e := range []*useEndpoint{i, r} {
					try.To(e.survivor.wallet.db.Close())
				}
				other.d.unchanged(
					t,
					func() { assert.That(try.To1(e.security(action))) },
				)
				if phase == "absent" {
					e.state(t, "")
				} else {
					e.state(t, recoveryuse.Canceled)
				}
				try.To(e.d.vault.View(func(tx storage.ReadTx) (err error) {
					defer err2.Handle(&err, nil)
					h := try.To1(
						readLocalHistoryV2(
							tx,
							e.survivor.root,
							e.survivor.local,
							e.survivor.role == wallet.Requester,
						),
					)
					assert.Equal(h.held, action == "deny")
					p := try.To1(readInactivePermission(tx))
					assert.Equal(p.State == recoveryDeleted, action == "delete")
					return nil
				}))
				e.d.unchanged(
					t,
					func() { assert.ThatNot(try.To1(e.security(action))) },
				)
				b := e.u.recordBinding()
				e.d.owner.Lock()
				try.To1(policy.AllowLocal(e.d.vault, b.Root, b.Local, b.Peer))
				e.d.owner.Unlock()
				e.reopen(t)
				if phase == "absent" && action == "deny" {
					// Explicit Allow before first use can still permit the first
					// attempt. This slice models no Allow/reset after use exists.
					try.To1(e.u.SendUse(t.Context()))
					return
				}
				e.d.unchanged(t, func() {
					_, err := e.u.SendUse(t.Context())
					assert.Error(err)
					_, err = e.u.RespondUse(t.Context(), request)
					assert.Error(err)
					assert.Error(e.u.ReceiveUse(t.Context(), response))
					assert.Error(e.u.TimeoutUse(t.Context()))
				})
				if phase != "absent" {
					e.state(t, recoveryuse.Canceled)
				}
				if phase == "Seen" {
					// A response already emitted before remote Deny/Delete can
					// still reach a permitted Await initiator. No remote oracle.
					try.To(i.u.ReceiveUse(t.Context(), response))
					i.state(t, recoveryuse.Ready)
				}
			})
		}
	}
}

func TestRecoveryUseDeniedInitiatorAndWrongPeerV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, wallet.Target, false)
	i, r := f.initiator, f.responder
	i.authorize(t)
	r.authorize(t)
	request := try.To1(i.u.SendUse(t.Context()))
	response := try.To1(r.u.RespondUse(t.Context(), request))
	before := try.To1(wire.Marshal(try.To1(i.u.Read())))
	b := i.u.recordBinding()
	i.d.owner.Lock()
	try.To1(policy.DenyLocal(i.d.vault, b.Root, b.Local, b.Root))
	i.d.owner.Unlock()
	assert.That(bytes.Equal(before, try.To1(wire.Marshal(try.To1(i.u.Read())))))
	assert.That(try.To1(i.security("deny")))
	assert.Error(i.u.ReceiveUse(t.Context(), response))
	i.state(t, recoveryuse.Canceled)
	i.reopen(t)
	i.state(t, recoveryuse.Canceled)
}

func TestRecoveryUseCommitRollbackV2(t *testing.T) {
	for _, action := range []string{
		"send", "respond", "receive", "timeout", "deny", "delete",
	} {
		for _, cancelCommit := range []bool{false, true} {
			if cancelCommit && (action == "deny" || action == "delete") {
				continue
			}
			t.Run(
				fmt.Sprintf("%s/cancel=%t", action, cancelCommit),
				func(t *testing.T) {
					defer assert.PushTester(t)()
					f := newRecoveryUsePair(t, wallet.Requester, false)
					i, r := f.initiator, f.responder
					i.authorize(t)
					r.authorize(t)
					var request, response []byte
					if action != "send" {
						request = try.To1(i.u.SendUse(t.Context()))
					}
					if action == "receive" {
						response = try.To1(r.u.RespondUse(t.Context(), request))
					}
					e := i
					if action == "respond" {
						e = r
					}
					before := try.To1(os.ReadFile(e.d.path))
					state := try.To1(wire.Marshal(try.To1(e.u.Read())))
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					spent := int64(0)
					if cancelCommit {
						e.d.provider.cancel = cancel
						e.d.provider.cancelAt = e.d.lease.remaining.Load() - 1
						spent = 1
					} else if action == "deny" || action == "delete" {
						// Cancellation seals; policy/lifecycle fails.
						e.d.lease.remaining.Store(1)
						spent = 1
					} else {
						e.d.lease.remaining.Store(0)
					}
					remaining := e.d.lease.remaining.Load()
					var err error
					var raw []byte
					switch action {
					case "send":
						raw, err = e.u.SendUse(ctx)
					case "respond":
						raw, err = e.u.RespondUse(ctx, request)
					case "receive":
						err = e.u.ReceiveUse(ctx, response)
					case "timeout":
						err = e.u.TimeoutUse(ctx)
					default:
						var changed bool
						changed, err = e.security(action)
						assert.ThatNot(changed)
					}
					assert.Error(err)
					assert.SNil(raw)
					if cancelCommit {
						assert.ErrorIs(err, context.Canceled)
					} else if action != "delete" {
						assert.ErrorIs(err, storage.ErrKeyUsageExhausted)
					}
					assert.That(
						bytes.Equal(before, try.To1(os.ReadFile(e.d.path))),
					)
					assert.Equal(e.d.lease.remaining.Load(), remaining-spent)
					e.reopen(t)
					assert.That(
						bytes.Equal(
							state,
							try.To1(wire.Marshal(try.To1(e.u.Read()))),
						),
					)
					assert.Equal(e.d.lease.remaining.Load(), remaining-spent)
				},
			)
		}
	}
}

type useSignerGate struct {
	key.Handle
	entered, release chan struct{}
}

func (s useSignerGate) Sign(data []byte) ([]byte, error) {
	close(s.entered)
	<-s.release
	return s.Handle.Sign(data)
}

func TestRecoveryUseOwnerOrderingV2(t *testing.T) {
	for _, first := range []bool{false, true} {
		for _, action := range []string{"deny", "delete"} {
			t.Run(
				fmt.Sprintf("%s/use-first=%t", action, first),
				func(t *testing.T) {
					defer assert.PushTester(t)()
					f := newRecoveryUsePair(t, wallet.Requester, false)
					e := f.initiator
					e.authorize(t)
					done, security := make(chan error, 1), make(chan error, 1)
					gate := useSignerGate{
						e.u.signer,
						make(chan struct{}),
						make(chan struct{}),
					}
					if first {
						e.u.signer = gate
					} else {
						try.To1(e.security(action))
					}
					go func() {
						defer err2.Catch(
							func(err error) error { done <- err; return nil },
							func(p any) { panic(p) },
						)
						try.To1(e.u.SendUse(t.Context()))
						done <- nil
					}()
					if first {
						<-gate.entered
						assert.ThatNot(e.d.owner.TryLock())
						go func() {
							defer err2.Catch(
								func(err error) error {
									security <- err
									return nil
								},
								func(p any) { panic(p) },
							)
							try.To1(e.security(action))
							security <- nil
						}()
						close(gate.release)
						assert.NoError(<-done)
						assert.NoError(<-security)
						e.state(t, recoveryuse.Canceled)
					} else {
						assert.Error(<-done)
						e.state(t, "")
					}
				},
			)
		}
	}
}
