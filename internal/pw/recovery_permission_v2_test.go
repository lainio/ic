package pw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/policy"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

const permissionTestNamespace = "wallet-permission-baseline-v1"

func permissionPutRoot(
	t *testing.T,
	v *storage.Vault,
	name string,
	raw []byte,
) {
	t.Helper()
	defer assert.PushTester(t)()
	try.To(v.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		try.To(tx.Put([]byte(name), raw))
		return nil
	}))
}

func permissionSigner(f baselineFixture) key.Handle {
	if f.candidate.History.Role == wallet.Target {
		return f.source.local.handle
	}
	return f.source.peer.handle
}

func permissionCapture(t *testing.T, f baselineFixture) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	v, _ := historySource(f.source, f.candidate.History.Role)
	return try.To1(capturePermissionBaselineV2(t.Context(), v.vault,
		&sync.Mutex{}, permissionSigner(f), f.root, f.local,
		f.candidate.History.Role))
}

func permissionComponent(t *testing.T, b *wallet.BaselineRecovery,
) *wallet.PermissionBaseline {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(b.PermissionBaseline(PermissionBaselineVerifierV2{}))
}

func TestPermissionBaselineBothRolesV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			// The explicitly named activationProbe covers orchestration only.
			f := newBaselineFixture(t, role, nil)
			b := baselineComponent(t, f)
			p := permissionComponent(t, b)
			var raw []byte
			f.source.alice.unchanged(t, func() {
				f.source.f.unchanged(
					t,
					func() { raw = permissionCapture(t, f) },
				)
			})
			defer clear(raw)
			try.To((PermissionBaselineVerifierV2{}).VerifyPermissionBaseline(
				f.root, f.local, role, f.candidate.History, raw))
			f.destination.unchanged(t, func() {
				_, err := p.ConfirmPermissionBaseline(t.Context(), raw)
				assert.ErrorIs(err, wallet.ErrIncompleteBaseline)
			})
			try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
			_, found := try.To2(p.ReadConfirmedPermissionBaseline(t.Context()))
			assert.ThatNot(
				found,
			) // Old point alone is never permission evidence.
			s := try.To1(vaultstore.New(f.destination.vault))
			before := try.To1(s.ReadBaselineRecoveryState(t.Context()))
			defer before.Candidate.Clear()
			remaining := f.destination.lease.remaining.Load()
			f.source.alice.unchanged(t, func() {
				f.source.f.unchanged(t, func() {
					got := try.To1(
						p.ConfirmPermissionBaseline(t.Context(), raw),
					)
					assert.Equal(got.Policy, wallet.BaselineAllow)
					assert.Equal(
						got.TrustProfile,
						wallet.NoRecordedTrustProfile,
					)
					assert.Equal(got.Point, 0)
				})
			})
			assert.Equal(f.destination.lease.remaining.Load(), remaining-1)
			after := try.To1(s.ReadBaselineRecoveryState(t.Context()))
			defer after.Candidate.Clear()
			assert.That(after.Candidate.Equal(before.Candidate))
			assert.That(*after.Marker == *before.Marker)
			f.destination.unchanged(t, func() {
				want := try.To1(p.ConfirmPermissionBaseline(t.Context(), raw))
				got, found := try.To2(
					p.ReadConfirmedPermissionBaseline(t.Context()),
				)
				assert.That(found)
				assert.Equal(got, want)
				assert.Equal(
					try.To1(b.ConfirmBaselineRecoveryPoint(t.Context())).
						Status,
					wallet.RecoveryConfirmedBaseline,
				)
			})
			// Signatures are randomized: another authentic assertion is not an
			// exact retry and cannot replace the retained capture.
			other := permissionCapture(t, f)
			defer clear(other)
			assert.ThatNot(bytes.Equal(raw, other))
			try.To((PermissionBaselineVerifierV2{}).VerifyPermissionBaseline(
				f.root, f.local, role, f.candidate.History, other))
			f.destination.unchanged(t, func() {
				_, err := p.ConfirmPermissionBaseline(t.Context(), other)
				assert.Error(err)
			})
		})
	}
}

func TestPermissionBaselineSourceRefusalsV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		for _, mode := range []string{"deny", "deleted", "policy", "history",
			"companion", "root", "local", "role", "signer", "sign-error",
			"restored", "missing", "pending", "legacy"} {
			t.Run(fmt.Sprintf("%d/%s", role, mode), func(t *testing.T) {
				defer assert.PushTester(t)()
				f := newBaselineFixture(t, role, nil)
				source, _ := historySource(f.source, role)
				root, local, selected := f.root, f.local, role
				signer := permissionSigner(f)
				peer := f.source.local.public
				companion := attemptKey
				if role == wallet.Target {
					peer, companion = f.source.peer.public, invitationKey
				}
				switch mode {
				case "deny":
					try.To1(policy.DenyLocal(source.vault, root, local, peer))
				case "deleted":
					try.To1(DeleteHeldLocal(source.vault, root, local))
				case "policy":
					// A malformed OTHER entry must fail even without the peer.
					permissionPutRoot(
						t,
						source.vault,
						"local-denied-peers-v1",
						try.To1(
							wire.Marshal([]any{1, root, local, [][]byte{{1}}}),
						),
					)
				case "history":
					permissionPutRoot(
						t,
						source.vault,
						acceptedKey,
						[]byte{0xff},
					)
				case "companion":
					permissionPutRoot(t, source.vault, companion, []byte{0xff})
				case "root":
					root = local
				case "local":
					local = peer
				case "role":
					selected = wallet.Target
					if role == wallet.Target {
						selected = wallet.Requester
					}
				case "signer":
					signer = key.New()
				case "sign-error":
					signer = &probeSigner{Handle: signer,
						signErr: errors.New("synthetic-private-signer")}
				case "restored":
					b := baselineComponent(t, f)
					try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
					credential := newOwnerRecoveryCredential(t)
					defer clear(credential)
					d := newRestoreDestination(t)
					access := restoreAccess(t, b, root, local, role, credential)
					try.To(restoreOperation(t, d, access, root, local, role).
						RestoreInactiveBaselineV2(t.Context(), credential))
					source = &vaultFixture{vault: d.vault, path: d.path,
						lease: d.provider.testLease}
				case "missing":
					empty := newVault(t)
					source = &empty
				case "pending":
					pending := newRequester(t, true)
					try.To1(pending.saveV2(aliceServiceOrigin))
					source, local = historySource(pending, role)
					root = pending.root.public
				case "legacy":
					legacy := newRequester(t, true)
					try.To1(legacy.receive(legacy.response(t)))
					source, local = historySource(legacy, role)
					root = legacy.root.public
				}
				var trace bytes.Buffer
				old := err2.ErrorTracer()
				err2.SetErrorTracer(&trace)
				defer err2.SetErrorTracer(old)
				source.unchanged(t, func() {
					raw, err := capturePermissionBaselineV2(
						t.Context(),
						source.vault,
						&sync.Mutex{},
						signer,
						root,
						local,
						selected,
					)
					assert.Error(err)
					assert.SLen(raw, 0)
				})
				assert.ThatNot(bytes.Contains(trace.Bytes(),
					[]byte("synthetic-private-signer")))
			})
		}
	}
}

func signPermissionTest(t *testing.T, p localPermissionV2, signer key.Handle,
	purpose string,
) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	digest := key.HashTagged(purpose, try.To1(wire.Marshal(p)))
	return try.To1(wire.Marshal(signedLocalPermissionV2{Payload: p,
		Signature: try.To1(signer.Sign(digest[:]))}))
}

func TestPermissionBaselineEvidenceRefusalsV2(t *testing.T) {
	defer assert.PushTester(t)()
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		f := newBaselineFixture(t, role, nil)
		b := baselineComponent(t, f)
		try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
		p := permissionComponent(t, b)
		raw := permissionCapture(t, f)
		defer clear(raw)
		var signed signedLocalPermissionV2
		try.To(wire.UnmarshalCanonical(&signed, raw))
		bad := [][]byte{
			nil,
			{0xff},
			make([]byte, wallet.MaxPermissionAssertionBytes+1),
			append(bytes.Clone(raw), 0),
			append([]byte{0x98, 2}, raw[1:]...),
			signPermissionTest(
				t,
				signed.Payload,
				permissionSigner(f),
				"wrong-purpose",
			),
			signPermissionTest(
				t,
				signed.Payload,
				key.New(),
				permissionPurposeV2,
			),
		}
		for _, mutate := range []func(*localPermissionV2){
			func(p *localPermissionV2) { p.Version++ },
			func(p *localPermissionV2) { p.Generation++ },
			func(p *localPermissionV2) { p.Policy = "Deny" },
			func(p *localPermissionV2) { p.TrustProfile = "unknown" },
			func(p *localPermissionV2) { p.Role = 0 },
			func(p *localPermissionV2) { p.Root = f.local },
			func(p *localPermissionV2) { p.Local = f.root },
			func(p *localPermissionV2) { p.Peer = f.local },
			func(p *localPermissionV2) { p.AcceptedDigest = make([]byte, 32) },
			func(p *localPermissionV2) { p.CompanionDigest = make([]byte, 32) },
		} {
			payload := signed.Payload
			mutate(&payload)
			bad = append(
				bad,
				signPermissionTest(t, payload, permissionSigner(f),
					permissionPurposeV2),
			)
		}
		for _, invalid := range bad {
			f.destination.unchanged(t, func() {
				_, err := p.ConfirmPermissionBaseline(t.Context(), invalid)
				assert.Error(err)
			})
		}
		other := changedArchive(
			t,
			f.source,
			f.candidate.History,
			"different valid",
		)
		try.To(
			(HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(
				f.root,
				f.local,
				other,
			),
		)
		assert.Error((PermissionBaselineVerifierV2{}).VerifyPermissionBaseline(
			f.root, f.local, role, other, raw))
		// Target companion expiry is not part of matchesInvitation. Another
		// valid historical companion still cannot inherit the exact assertion.
		if role == wallet.Target {
			h := f.candidate.History.Clone()
			var row Invitation
			try.To(wire.UnmarshalCanonical(&row, h.Companion))
			row.ExpiresUnixNano++
			h.Companion = try.To1(wire.Marshal(row))
			try.To(
				(HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(
					f.root,
					f.local,
					h,
				),
			)
			assert.Error(
				(PermissionBaselineVerifierV2{}).VerifyPermissionBaseline(
					f.root, f.local, role, h, raw),
			)
		}
		for _, slot := range append(append([][2]string{}, baselineSlots...),
			[2]string{"wallet-confirmed-baseline-v1", "point-0"}) {
			original := readRecord(
				t,
				f.destination.vault,
				slot[0],
				[]byte(slot[1]),
			)
			for _, remove := range []bool{true, false} {
				if remove {
					deleteRecord(
						t,
						f.destination.vault,
						slot[0],
						[]byte(slot[1]),
					)
				} else {
					putRecord(t, f.destination.vault, slot[0],
						[]byte(slot[1]), []byte{0xff})
				}
				f.destination.unchanged(t, func() {
					_, err := p.ConfirmPermissionBaseline(t.Context(), raw)
					assert.Error(err)
				})
			}
			putRecord(
				t,
				f.destination.vault,
				slot[0],
				[]byte(slot[1]),
				original,
			)
			clear(original)
		}
	}
}

func TestPermissionBaselineConcurrentAndLaterDenyV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	b := baselineComponent(t, f)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	p := permissionComponent(t, b)
	raw := permissionCapture(t, f)
	defer clear(raw)
	remaining := f.destination.lease.remaining.Load()
	results := make(chan error, 8)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			defer err2.Catch(func(err error) { results <- err },
				func(p any) { panic(p) })
			_, err := p.ConfirmPermissionBaseline(t.Context(), raw)
			results <- err
		})
	}
	workers.Wait()
	close(results)
	for err := range results {
		assert.NoError(err)
	}
	assert.Equal(f.destination.lease.remaining.Load(), remaining-1)
	// This separate disposable fixture is deliberately NOT the loss drill.
	// Later original Deny is immediate and is not part of the captured point.
	try.To1(policy.DenyLocal(f.source.alice.vault, f.root, f.local,
		f.source.local.public))
	f.destination.unchanged(t, func() {
		got, found := try.To2(p.ReadConfirmedPermissionBaseline(t.Context()))
		assert.That(found)
		assert.Equal(got.Policy, wallet.BaselineAllow) // Historical only.
		_, err := capturePermissionBaselineV2(
			t.Context(),
			f.source.alice.vault,
			&sync.Mutex{},
			permissionSigner(f),
			f.root,
			f.local,
			wallet.Requester,
		)
		assert.Error(err)
	})
}

func TestPermissionBaselineOwnerBoundaryV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	var owner sync.Mutex
	probe := &probeSigner{Handle: permissionSigner(f)}
	unchanged := errors.New("test transaction unchanged")
	probe.sign = func(data []byte) (_ []byte, err error) {
		defer err2.Handle(&err, nil)
		assert.ThatNot(owner.TryLock())
		// A writer can enter here only after the capture View has ended.
		assert.ErrorIs(f.source.alice.vault.Update(func(storage.WriteTx) error {
			return unchanged
		}), unchanged)
		return try.To1(probe.Handle.Sign(data)), nil
	}
	f.source.alice.unchanged(t, func() {
		raw := try.To1(
			capturePermissionBaselineV2(t.Context(), f.source.alice.vault,
				&owner, probe, f.root, f.local, wallet.Requester),
		)
		clear(raw)
	})
	assert.Equal(probe.publicCalls.Load(), int64(0))
	assert.Equal(probe.signCalls.Load(), int64(1))
	assert.That(owner.TryLock())
	owner.Unlock()
	probe.sign = func([]byte) ([]byte, error) { panic("unexpected signer panic") }
	func() {
		defer func() {
			assert.Equal(recover(), "unexpected signer panic")
			assert.That(owner.TryLock())
			owner.Unlock()
		}()
		_, _ = capturePermissionBaselineV2(t.Context(), f.source.alice.vault,
			&owner, probe, f.root, f.local, wallet.Requester)
		t.Fatal("unexpected signer panic swallowed")
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	probe.sign = func(data []byte) ([]byte, error) {
		cancel()
		return probe.Handle.Sign(data)
	}
	raw, err := capturePermissionBaselineV2(ctx, f.source.alice.vault,
		&owner, probe, f.root, f.local, wallet.Requester)
	assert.Error(err)
	assert.SLen(raw, 0)
}

func TestPermissionBaselineReadbackV2(t *testing.T) {
	for _, mode := range []string{"missing", "corrupt", "binding", "assertion",
		"base-missing", "base-changed", "archive-missing", "wrong-root",
		"wrong-local", "wrong-role", "identity-unavailable", "match-unavailable"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newBaselineFixture(t, wallet.Requester, nil)
			b := baselineComponent(t, f)
			try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
			raw := permissionCapture(t, f)
			defer clear(raw)
			try.To1(
				permissionComponent(
					t,
					b,
				).ConfirmPermissionBaseline(t.Context(), raw),
			)
			switch mode {
			case "missing":
				deleteRecord(
					t,
					f.destination.vault,
					permissionTestNamespace,
					[]byte("point-0"),
				)
			case "corrupt":
				putRecord(t, f.destination.vault, permissionTestNamespace,
					[]byte("point-0"), []byte{0xff})
			case "binding", "assertion":
				s := try.To1(vaultstore.New(f.destination.vault))
				state := try.To1(s.ReadPermissionBaselineState(t.Context()))
				defer state.Clear()
				r := *state.Record
				if mode == "binding" {
					r.Base.Binding[0] ^= 1
				} else {
					r.Assertion = []byte{0xff}
				}
				encoded := try.To1(wire.Marshal([]any{r.Version,
					[]any{
						r.Base.Version,
						r.Base.Profile,
						r.Base.Point,
						r.Base.Binding[:],
					},
					r.Assertion}))
				defer clear(encoded)
				putRecord(t, f.destination.vault, permissionTestNamespace,
					[]byte("point-0"), encoded)
			case "base-missing":
				deleteRecord(
					t,
					f.destination.vault,
					"wallet-confirmed-baseline-v1",
					[]byte("point-0"),
				)
			case "base-changed":
				other := f.candidate.Clone()
				defer other.Clear()
				other.Identity.WrappedRecord = append(
					other.Identity.WrappedRecord,
					'\n',
				)
				putBaselineCandidate(t, f.destination.vault, other)
			case "archive-missing":
				deleteRecord(t, f.destination.vault, baselineSlots[0][0],
					[]byte(baselineSlots[0][1]))
			case "wrong-root":
				f.root = f.local
			case "wrong-local":
				f.local = f.root
			case "wrong-role":
				f.candidate.History.Role = wallet.Target
			case "identity-unavailable":
				f.wrappingKey = nil
			case "match-unavailable":
				f.activation = RecoveryActivationVerifierV2{}
			}
			f.destination.reopen(t)
			p := permissionComponent(t, baselineComponent(t, f))
			f.destination.unchanged(t, func() {
				got, found, err := p.ReadConfirmedPermissionBaseline(
					t.Context(),
				)
				assert.ThatNot(found)
				assert.Equal(got, wallet.ConfirmedPermissionBaseline{})
				if mode == "missing" {
					assert.NoError(err)
				} else {
					assert.Error(err)
				}
				if mode != "missing" {
					_, err = p.ConfirmPermissionBaseline(t.Context(), raw)
					assert.Error(err)
				}
			})
		})
	}
}

type permissionRecheckPort struct {
	*vaultstore.Store
	destination   *vaultstore.Store
	beforePublish func()
}

func (s permissionRecheckPort) PublishPermissionBaseline(ctx context.Context,
	c wallet.BaselineRecoveryCandidate, r wallet.PermissionBaselineRecord,
) error {
	if s.beforePublish != nil {
		s.beforePublish()
	}
	return s.destination.PublishPermissionBaseline(ctx, c, r)
}

func TestPermissionBaselineDestinationRecheckV2(t *testing.T) {
	defer assert.PushTester(t)()
	for _, mode := range []string{
		"changed", "marker", "different-vault", "canceled",
	} {
		f := newBaselineFixture(t, wallet.Requester, nil)
		try.To1(
			baselineComponent(t, f).ConfirmBaselineRecoveryPoint(t.Context()),
		)
		s := try.To1(vaultstore.New(f.destination.vault))
		port := permissionRecheckPort{Store: s, destination: s}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		switch mode {
		case "changed":
			port.beforePublish = func() {
				other := f.candidate.Clone()
				defer other.Clear()
				other.Identity.WrappedRecord = append(
					other.Identity.WrappedRecord,
					'\n',
				)
				putBaselineCandidate(t, f.destination.vault, other)
			}
		case "marker":
			port.beforePublish = func() {
				deleteRecord(
					t,
					f.destination.vault,
					"wallet-confirmed-baseline-v1",
					[]byte("point-0"),
				)
			}
		case "different-vault":
			other := newBaselineFixture(t, wallet.Requester, nil)
			try.To1(
				baselineComponent(
					t,
					other,
				).ConfirmBaselineRecoveryPoint(t.Context()),
			)
			port.destination = try.To1(vaultstore.New(other.destination.vault))
		case "canceled":
			port.beforePublish = cancel
		}
		w := historyWallet(
			t,
			f.destination.vault,
			f.root,
			f.local,
			wallet.Requester,
		)
		b := try.To1(
			w.BaselineRecoveryPoint(
				port,
				identityRecoveryVerifier{f.wrappingKey},
				RecoveryContactsVerifierV2{},
				f.activation,
			),
		)
		raw := permissionCapture(t, f)
		_, err := permissionComponent(t, b).ConfirmPermissionBaseline(ctx, raw)
		clear(raw)
		assert.Error(err)
		state := try.To1(
			port.destination.ReadPermissionBaselineState(t.Context()),
		)
		assert.Nil(state.Record)
		state.Clear()
	}
}

// Only the independently keyed Wallet, public pins, wrapping key and public
// historical status escape. No signer, source candidate or assertion copy does.
func permissionBeforeLoss(t *testing.T) (vaultFixture, []byte, []byte, []byte,
	wallet.ConfirmedPermissionBaseline,
) {
	t.Helper()
	defer assert.PushTester(t)()
	generator := startOfflineTor(t)
	f := newBaselineFixture(t, wallet.Requester, generator)
	b := baselineComponent(t, f)
	raw := permissionCapture(t, f)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	got := try.To1(
		permissionComponent(t, b).ConfirmPermissionBaseline(t.Context(), raw),
	)
	clear(raw)
	f.candidate.Clear()
	clear(f.peerToken)
	generator.stop(t)
	for _, source := range []*vaultFixture{&f.source.alice, &f.source.f} {
		try.To(source.db.Close())
		try.To(os.Remove(source.path))
		_, err := os.Stat(source.path)
		assert.ErrorIs(err, os.ErrNotExist)
		clear(source.lease.secret)
	}
	for _, identity := range []*savedSigner{
		&f.source.peer, &f.source.local, &f.source.root,
	} {
		for _, path := range []string{identity.dir, identity.unlock} {
			try.To(os.RemoveAll(path))
			_, err := os.Stat(path)
			assert.ErrorIs(err, os.ErrNotExist)
		}
		identity.handle = nil
	}
	f.source.signer.Handle = nil
	t.Log("original Node databases and identities removed; generator reaped")
	return f.destination, f.root, f.local, f.wrappingKey, got
}

func TestPermissionBaselineRealTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_REAL_TOR") != "1" {
		t.Skip("explicit offline Tor opt-in required")
	}
	defer assert.PushTester(t)()
	destination, root, local, wrapping, want := permissionBeforeLoss(t)
	defer clear(wrapping)
	provider, remaining := destination.lease, destination.lease.remaining.Load()
	destination.reopen(t)
	assert.Equal(destination.lease, provider)
	assert.Equal(destination.lease.remaining.Load(), remaining)
	verifier := startOfflineTor(t)
	w := historyWallet(t, destination.vault, root, local, wallet.Requester)
	b := try.To1(
		w.BaselineRecoveryPoint(try.To1(vaultstore.New(destination.vault)),
			identityRecoveryVerifier{wrapping}, RecoveryContactsVerifierV2{},
			RecoveryActivationVerifierV2{Tor: verifier.client}),
	)
	p := permissionComponent(t, b)
	destination.lease.remaining.Store(0) // Never refund prior expenditure.
	destination.unchanged(t, func() {
		got, found := try.To2(p.ReadConfirmedPermissionBaseline(t.Context()))
		assert.That(found)
		assert.Equal(got, want)
		assert.Equal(got.Policy, wallet.BaselineAllow)
		state := recoveryContactWalletState(t, destination.vault)
		assert.Equal(len(state), 4)
		assert.Equal(len(state["root"]), 0)
		_, found = try.To2(b.ReadConfirmedBaselineRecoveryPoint(t.Context()))
		assert.That(found)
	})
	verifier.stop(t)
	destination.unchanged(t, func() {
		got, found, err := p.ReadConfirmedPermissionBaseline(t.Context())
		assert.Error(err)
		assert.ThatNot(found)
		assert.Equal(got, wallet.ConfirmedPermissionBaseline{})
	})
	t.Log(
		"Wallet-only historical Allow revalidated with fresh offline C Tor; " +
			"no Node lookup, holding, trust or current-policy authority",
	)
}
