package pw

import (
	"bytes"
	"context"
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
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

func permissionRecoveryOperation(t *testing.T, d *restoreDestination,
	a *wallet.BaselineRestoreAccess, root, local []byte, role wallet.Role,
) *permissionRecoveryV2 {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(newPermissionRecoveryV2(restoreOperation(t, d, a,
		root, local, role)))
}

func confirmedPermissionAccess(t *testing.T, f baselineFixture,
	credential []byte,
) *wallet.BaselineRestoreAccess {
	t.Helper()
	defer assert.PushTester(t)()
	b := baselineComponent(t, f)
	try.To1(b.ConfirmBaselineRecoveryPoint(t.Context()))
	raw := permissionCapture(t, f)
	defer clear(raw)
	try.To1(
		permissionComponent(t, b).ConfirmPermissionBaseline(t.Context(), raw),
	)
	return restoreAccess(
		t,
		b,
		f.root,
		f.local,
		f.candidate.History.Role,
		credential,
	)
}

// Inspect exact history/staging and the only added authority (holding). No
// signer is supplied; known/device/session/message namespaces remain absent.
func assertPermissionReplacement(t *testing.T, d *restoreDestination,
	root, local []byte, m wallet.PermissionRestoreMaterial,
	state recoveryPermissionState, held bool,
) {
	t.Helper()
	defer assert.PushTester(t)()
	try.To(d.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		record := try.To1(readInactivePermission(tx))
		assert.NotNil(record)
		assert.Equal(record.State, state)
		assert.That(bytes.Equal(record.Assertion, m.Assertion))
		h, material := try.To2(validateInactivePermission(tx, root, local,
			m.Base.History.Role, *record))
		defer material.clear()
		actual := wallet.BaselineRecoveryCandidate{History: h,
			Identity: wallet.IdentityMaterial{WrappedRecord: material.Identity},
			Contacts: wallet.RecoveryContactsV2{OwnDeclaration: material.Own,
				PeerDeclaration: material.Peer},
			Activation: wallet.ActivationMaterial{Token: material.Token}}
		assert.That(actual.Equal(m.Base))
		saved := try.To1(readLocalHistoryV2(tx, root, local,
			h.Role == wallet.Requester))
		assert.That(saved.accepted)
		assert.Equal(saved.version, uint8(2))
		assert.Equal(saved.held, held)
		assert.ThatNot(saved.useSeen)
		assert.Equal(saved.firstUse.Version, uint8(0))
		try.To(noFirstUseV2(tx))
		companion := invitationKey
		if h.Role == wallet.Requester {
			companion = attemptKey
		}
		if held {
			raw, found := try.To2(tx.Get([]byte(heldKey)))
			assert.That(found)
			digest := acceptedPayloadV2(
				saved.binding,
				saved.request,
			).RequestDigest
			expected := try.To1(wire.Marshal(heldRecord{Version: 2,
				RequestDigest: digest}))
			assert.That(bytes.Equal(raw, expected))
		}
		try.To(tx.Each(func(k, raw []byte) (err error) {
			defer clear(raw)
			defer err2.Handle(&err, nil)
			name := string(k)
			assert.That(name == acceptedKey || name == companion ||
				name == heldKey || name == "local-denied-peers-v1")
			return nil
		}))
		for _, name := range inactiveForbiddenNamespaces {
			if name == inactiveRecoveryNamespace || name == acceptedKey ||
				name == companion || name == heldKey ||
				name == "local-denied-peers-v1" {
				continue
			}
			assert.ThatNot(try.To1(tx.HasChild([]byte(name))))
		}
		return nil
	}))
}

func TestReauthorizeBaselineBothRolesV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newBaselineFixture(
				t,
				role,
				nil,
			) // Explicit activation probe only.
			credential := newOwnerRecoveryCredential(t)
			a := confirmedPermissionAccess(t, f, credential)
			d := newRestoreDestination(t)
			p := permissionRecoveryOperation(t, d, a, f.root, f.local, role)
			m := try.To1(
				p.access.ReleaseConfirmedPermission(t.Context(), credential),
			)
			defer m.Clear()
			f.destination.unchanged(t, func() {
				f.source.alice.unchanged(t, func() {
					f.source.f.unchanged(t, func() {
						try.To(p.Restore(t.Context(), credential))
						d.reopen(t)
						p = permissionRecoveryOperation(
							t,
							d,
							a,
							f.root,
							f.local,
							role,
						)
						assertPermissionReplacement(t, d, f.root, f.local, m,
							recoveryPending, false)
						d.unchanged(
							t,
							func() {
								assert.Error(p.Restore(t.Context(), credential))
							},
						)
						remaining := d.lease.remaining.Load()
						try.To(p.Reauthorize(t.Context(), credential))
						assert.Equal(d.lease.remaining.Load(), remaining-2)
						d.reopen(t)
						p = permissionRecoveryOperation(
							t,
							d,
							a,
							f.root,
							f.local,
							role,
						)
						assertPermissionReplacement(t, d, f.root, f.local, m,
							recoveryApplied, true)
						d.unchanged(t, func() {
							assert.Error(p.Reauthorize(t.Context(), credential))
						})
						// Applied cannot repair a holding that disappears
						// independently.
						try.To(d.vault.Update(func(tx storage.WriteTx) error {
							return tx.Delete([]byte(heldKey))
						}))
						d.unchanged(t, func() {
							assert.Error(p.Reauthorize(t.Context(), credential))
						})
						assertPermissionReplacement(t, d, f.root, f.local, m,
							recoveryApplied, false)
					})
				})
			})
			old := newRestoreDestination(t)
			r := restoreOperation(t, old, a, f.root, f.local, role)
			try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
			old.unchanged(t, func() {
				assert.Error(
					permissionRecoveryOperation(t, old, a, f.root, f.local,
						role).Reauthorize(t.Context(), credential),
				)
			})
			assertRestoredBaseline(
				t,
				old,
				f.root,
				f.local,
				f.wrappingKey,
				f.candidate,
			)
		})
	}
}

func TestReauthorizeBaselineDenyDeleteV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		for _, applied := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("%d/applied=%t", role, applied),
				func(t *testing.T) {
					defer assert.PushTester(t)()
					f := newBaselineFixture(t, role, nil)
					credential := newOwnerRecoveryCredential(t)
					a := confirmedPermissionAccess(t, f, credential)
					d := newRestoreDestination(t)
					p := permissionRecoveryOperation(
						t,
						d,
						a,
						f.root,
						f.local,
						role,
					)
					m := try.To1(
						p.access.ReleaseConfirmedPermission(
							t.Context(),
							credential,
						),
					)
					defer m.Clear()
					try.To(p.Restore(t.Context(), credential))
					peer := f.source.local.public
					if role == wallet.Target {
						peer = f.source.peer.public
					}
					d.owner.Lock()
					changed, policyErr := policy.DenyLocal(
						d.vault,
						f.root,
						f.local,
						peer,
					)
					d.owner.Unlock()
					try.To(policyErr)
					assert.That(changed)
					assert.That(
						try.To1(
							policy.IsDenied(d.vault, f.root, f.local, peer),
						),
					)
					d.unchanged(
						t,
						func() {
							assert.Error(p.Reauthorize(t.Context(), credential))
						},
					)
					assertPermissionReplacement(
						t,
						d,
						f.root,
						f.local,
						m,
						recoveryPending,
						false,
					)
					d.owner.Lock()
					changed, policyErr = policy.AllowLocal(
						d.vault,
						f.root,
						f.local,
						peer,
					)
					d.owner.Unlock()
					try.To(policyErr)
					assert.That(changed)
					assert.ThatNot(
						try.To1(
							policy.IsDenied(d.vault, f.root, f.local, peer),
						),
					)
					assertPermissionReplacement(
						t,
						d,
						f.root,
						f.local,
						m,
						recoveryPending,
						false,
					)
					if applied {
						try.To(p.Reauthorize(t.Context(), credential))
					}
					d.owner.Lock()
					changed, policyErr = policy.DenyLocal(
						d.vault, f.root, f.local, peer)
					d.owner.Unlock()
					try.To(policyErr)
					assert.That(changed)
					// Protective Delete is independent of Wallet and current policy.
					try.To(f.destination.db.Close())
					d.owner.Lock()
					changed, deleteErr := DeleteHeldLocal(
						d.vault,
						f.root,
						f.local,
					)
					d.owner.Unlock()
					try.To(deleteErr)
					assert.That(
						changed,
					) // Pending deletion is a committed local cancellation.
					d.reopen(t)
					assertPermissionReplacement(
						t,
						d,
						f.root,
						f.local,
						m,
						recoveryDeleted,
						false,
					)
					d.unchanged(t, func() {
						changed = try.To1(
							DeleteHeldLocal(d.vault, f.root, f.local),
						)
						assert.ThatNot(changed)
					})
					// Clearing the independent Deny cannot undo terminal deletion.
					d.owner.Lock()
					changed, policyErr = policy.AllowLocal(
						d.vault, f.root, f.local, peer)
					d.owner.Unlock()
					try.To(policyErr)
					assert.That(changed)
					assert.ThatNot(try.To1(policy.IsDenied(
						d.vault, f.root, f.local, peer)))
					assertPermissionReplacement(t, d, f.root, f.local, m,
						recoveryDeleted, false)
					f.destination.reopen(t)
					a = restoreAccess(
						t,
						baselineComponent(t, f),
						f.root,
						f.local,
						role,
						credential,
					)
					p = permissionRecoveryOperation(
						t,
						d,
						a,
						f.root,
						f.local,
						role,
					)
					d.unchanged(t, func() {
						assert.Error(p.Reauthorize(t.Context(), credential))
						assert.Error(p.Restore(t.Context(), credential))
						history := try.To1(
							decodeHistoryRecord(m.Base.History.AcceptedRecord),
						)
						if role == wallet.Requester {
							_, err := ReceiveAcceptanceV2(
								d.vault,
								f.root,
								f.local,
								nil,
								history.Response,
							)
							assert.Error(err)
						} else {
							assert.Error(BobAcceptV2(d.vault, f.root, f.local, nil,
								establishmentEndpoint, history.Request))
						}
					})
					assertPermissionReplacement(
						t,
						d,
						f.root,
						f.local,
						m,
						recoveryDeleted,
						false,
					)
				},
			)
		}
	}
}

func TestReauthorizeBaselineRollbackV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		for _, mode := range []string{"restore-seal", "restore-cancel", "held-seal",
			"held-cancel", "delete-seal-pending", "delete-seal-applied",
			"cancel-before"} {
			t.Run(fmt.Sprintf("%d/%s", role, mode), func(t *testing.T) {
				defer assert.PushTester(t)()
				f := newBaselineFixture(t, role, nil)
				credential := newOwnerRecoveryCredential(t)
				a := confirmedPermissionAccess(t, f, credential)
				d := newRestoreDestination(t)
				p := permissionRecoveryOperation(t, d, a, f.root, f.local, role)
				m := try.To1(
					p.access.ReleaseConfirmedPermission(
						t.Context(),
						credential,
					),
				)
				defer m.Clear()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				restore := mode == "restore-seal" || mode == "restore-cancel"
				if !restore {
					try.To(p.Restore(t.Context(), credential))
				}
				applied := mode == "delete-seal-applied"
				if applied {
					try.To(p.Reauthorize(t.Context(), credential))
				}
				spent := int64(0)
				switch mode {
				case "restore-seal":
					d.lease.remaining.Store(3)
					spent = 3
				case "restore-cancel":
					d.provider.cancel = cancel
					d.provider.cancelAt = d.lease.remaining.Load() - 4
					spent = 4
				case "held-seal":
					d.lease.remaining.Store(1)
					spent = 1
				case "held-cancel":
					d.provider.cancel = cancel
					d.provider.cancelAt = d.lease.remaining.Load() - 2
					spent = 2
				case "delete-seal-pending", "delete-seal-applied":
					d.lease.remaining.Store(0)
				case "cancel-before":
					cancel()
				}
				remaining := d.lease.remaining.Load()
				before := try.To1(os.ReadFile(d.path))
				var err error
				switch mode {
				case "restore-seal", "restore-cancel":
					err = p.Restore(ctx, credential)
				case "delete-seal-pending", "delete-seal-applied":
					_, err = DeleteHeldLocal(d.vault, f.root, f.local)
				default:
					err = p.Reauthorize(ctx, credential)
				}
				assert.Error(err)
				if mode == "restore-cancel" || mode == "held-cancel" ||
					mode == "cancel-before" {
					assert.ErrorIs(err, context.Canceled)
				}
				if mode == "restore-seal" || mode == "held-seal" {
					assert.ErrorIs(err, storage.ErrKeyUsageExhausted)
				}
				assert.That(bytes.Equal(before, try.To1(os.ReadFile(d.path))))
				assert.Equal(d.lease.remaining.Load(), remaining-spent)
				d.reopen(t)
				assert.Equal(d.lease.remaining.Load(), remaining-spent)
				if restore {
					assertRestoreEmpty(t, d)
				} else {
					state := recoveryPending
					if applied {
						state = recoveryApplied
					}
					assertPermissionReplacement(t, d, f.root, f.local, m,
						state, applied)
				}
			})
		}
	}
}

func TestReauthorizeBaselineConcurrentV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	credential := newOwnerRecoveryCredential(t)
	a := confirmedPermissionAccess(t, f, credential)
	d := newRestoreDestination(t)
	p := permissionRecoveryOperation(t, d, a, f.root, f.local, wallet.Requester)
	try.To(p.Restore(t.Context(), credential))
	remaining := d.lease.remaining.Load()
	results := make(chan error, 8)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			defer err2.Catch(
				func(err error) error { results <- err; return nil },
				func(p any) { panic(p) },
			)
			try.To(p.Reauthorize(t.Context(), credential))
			results <- nil
		})
	}
	workers.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else {
			assert.ErrorIs(err, errInactiveBaseline)
		}
	}
	assert.Equal(winners, 1)
	assert.Equal(d.lease.remaining.Load(), remaining-2)
}

func TestReauthorizeBaselineRealTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_REAL_TOR") != "1" {
		t.Skip("explicit offline Tor opt-in required")
	}
	defer assert.PushTester(t)()
	credential := newOwnerRecoveryCredential(t) // Independent, before loss.
	source, root, local, wrapping, _ := permissionBeforeLoss(t)
	defer clear(wrapping)
	remaining := source.lease.remaining.Load()
	source.reopen(t)
	assert.Equal(source.lease.remaining.Load(), remaining)
	verifier := startOfflineTor(t)
	w := historyWallet(t, source.vault, root, local, wallet.Requester)
	b := try.To1(w.BaselineRecoveryPoint(try.To1(vaultstore.New(source.vault)),
		identityRecoveryVerifier{wrapping}, RecoveryContactsVerifierV2{},
		RecoveryActivationVerifierV2{Tor: verifier.client}))
	a := restoreAccess(t, b, root, local, wallet.Requester, credential)
	d := newRestoreDestination(t)
	p := permissionRecoveryOperation(t, d, a, root, local, wallet.Requester)
	source.unchanged(t, func() { try.To(p.Restore(t.Context(), credential)) })
	d.reopen(t)
	p = permissionRecoveryOperation(t, d, a, root, local, wallet.Requester)
	serviceTor := startOfflineTor(t)
	assert.That(serviceTor.dir != verifier.dir)
	standby := standbyOperation(t, p.restore, serviceTor.client, credential)
	source.unchanged(t, func() {
		try.To(standby.Start(t.Context(), credential))
		try.To(standby.Observe(t.Context()))
		m := try.To1(
			p.access.ReleaseConfirmedPermission(t.Context(), credential),
		)
		defer m.Clear() // Comparison only, obtained after restore and activation.
		assertPermissionReplacement(
			t,
			d,
			root,
			local,
			m,
			recoveryPending,
			false,
		)
		handle := standby.service
		try.To(p.Reauthorize(t.Context(), credential))
		assert.Equal(standby.service, handle)
		try.To(standby.Observe(t.Context()))
		assertPermissionReplacement(t, d, root, local, m, recoveryApplied, true)
		verifier.stop(t)
		d.unchanged(
			t,
			func() { assert.Error(p.Reauthorize(t.Context(), credential)) },
		)
		try.To(standby.Observe(t.Context()))
		try.To(standby.Stop(credential))
		assert.Nil(standby.service)
		assert.Error(handle.Observe(t.Context()))
		try.To(standby.Stop(credential))
		try.To(standby.Close())
		serviceTor.stop(t)
		d.reopen(t)
		assertPermissionReplacement(t, d, root, local, m, recoveryApplied, true)
	})
	assert.Equal(source.lease.remaining.Load(), remaining)
	t.Log(
		"Wallet-only permission restore; live offline standby stayed present " +
			"through explicit reauthorization; independent stop; " +
			"all Tor children reaped",
	)
}

func TestReauthorizeBaselineSourceRefusalsV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newBaselineFixture(t, role, nil)
			credential := newOwnerRecoveryCredential(t)
			a := confirmedPermissionAccess(t, f, credential)
			d := newRestoreDestination(t)
			p := permissionRecoveryOperation(t, d, a, f.root, f.local, role)
			refuse := func(op *permissionRecoveryV2, presented []byte) {
				t.Helper()
				defer assert.PushTester(t)()
				f.destination.unchanged(t, func() {
					d.unchanged(
						t,
						func() { assert.Error(op.Restore(t.Context(), presented)) },
					)
				})
				assertRestoreEmpty(t, d)
			}
			for _, wrong := range [][]byte{nil, credential[:31],
				newOwnerRecoveryCredential(t)} {
				refuse(p, wrong)
			}
			for _, pin := range []struct {
				root, local []byte
				role        wallet.Role
			}{
				{f.local, f.local, role}, {f.root, f.root, role},
				{f.root, f.local, wallet.Requester + wallet.Target - role},
			} {
				refuse(
					permissionRecoveryOperation(
						t,
						d,
						a,
						pin.root,
						pin.local,
						pin.role,
					),
					credential,
				)
			}
			slots := append(append([][2]string{}, baselineSlots...),
				[2]string{"wallet-confirmed-baseline-v1", "point-0"},
				[2]string{permissionTestNamespace, "point-0"})
			for _, slot := range slots {
				original := readRecord(
					t,
					f.destination.vault,
					slot[0],
					[]byte(slot[1]),
				)
				deleteRecord(t, f.destination.vault, slot[0], []byte(slot[1]))
				refuse(p, credential)
				putRecord(
					t,
					f.destination.vault,
					slot[0],
					[]byte(slot[1]),
					[]byte{0xff},
				)
				refuse(p, credential)
				putRecord(
					t,
					f.destination.vault,
					slot[0],
					[]byte(slot[1]),
					original,
				)
				clear(original)
			}
			try.To(p.Restore(t.Context(), credential))
			for _, wrong := range [][]byte{nil, credential[:31],
				newOwnerRecoveryCredential(t)} {
				d.unchanged(t, func() {
					assert.ErrorIs(
						p.Reauthorize(t.Context(), wrong),
						wallet.ErrRestoreAuthorization,
					)
				})
			}
			for _, slot := range slots {
				original := readRecord(
					t,
					f.destination.vault,
					slot[0],
					[]byte(slot[1]),
				)
				deleteRecord(t, f.destination.vault, slot[0], []byte(slot[1]))
				d.unchanged(
					t,
					func() { assert.Error(p.Reauthorize(t.Context(), credential)) },
				)
				putRecord(
					t,
					f.destination.vault,
					slot[0],
					[]byte(slot[1]),
					[]byte{0xff},
				)
				d.unchanged(
					t,
					func() { assert.Error(p.Reauthorize(t.Context(), credential)) },
				)
				putRecord(
					t,
					f.destination.vault,
					slot[0],
					[]byte(slot[1]),
					original,
				)
				clear(original)
			}
			try.To(f.destination.db.Close())
			d.unchanged(t, func() {
				assert.ErrorIs(
					p.Reauthorize(t.Context(), credential),
					storage.ErrClosed,
				)
			})
		})
	}
}

func TestReauthorizeBaselineLocalRefusalsV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		for _, mode := range []string{"missing", "malformed", "version", "state",
			"noncanonical", "oversized", "assertion", "different-assertion",
			"identity", "different-material", "own", "peer", "token",
			"material", "extra-staging",
			"history", "companion", "deny-set", "old-use", "old-message", "device"} {
			t.Run(fmt.Sprintf("%d/%s", role, mode), func(t *testing.T) {
				defer assert.PushTester(t)()
				f := newBaselineFixture(t, role, nil)
				credential := newOwnerRecoveryCredential(t)
				a := confirmedPermissionAccess(t, f, credential)
				d := newRestoreDestination(t)
				p := permissionRecoveryOperation(t, d, a, f.root, f.local, role)
				try.To(p.Restore(t.Context(), credential))
				var record *inactivePermissionRecord
				try.To(d.vault.View(func(tx storage.ReadTx) (err error) {
					defer err2.Handle(&err, nil)
					record = try.To1(readInactivePermission(tx))
					return nil
				}))
				switch mode {
				case "missing":
					deleteRecord(t, d.vault, inactiveRecoveryNamespace,
						[]byte(inactivePermissionKey))
				case "malformed":
					putRecord(t, d.vault, inactiveRecoveryNamespace,
						[]byte(inactivePermissionKey), []byte{0xff})
				case "version",
					"state",
					"assertion",
					"different-assertion",
					"noncanonical",
					"oversized":
					switch mode {
					case "version":
						record.Version++
					case "state":
						record.State = "unknown"
					case "assertion":
						record.Assertion[0] ^= 1
					case "different-assertion":
						record.Assertion = permissionCapture(t, f)
					case "oversized":
						record.Assertion = make(
							[]byte,
							wallet.MaxPermissionAssertionBytes+1,
						)
					}
					raw := try.To1(wire.Marshal(record))
					if mode == "noncanonical" {
						raw = append(raw, 0)
					}
					putRecord(
						t,
						d.vault,
						inactiveRecoveryNamespace,
						[]byte(inactivePermissionKey),
						raw,
					)
					clear(raw)
				case "material":
					putRecord(t, d.vault, inactiveRecoveryNamespace,
						[]byte(inactiveRecoveryKey), []byte{0xff})
				case "identity", "different-material", "own", "peer", "token":
					staged := stagedRecovery(t, d.vault)
					switch mode {
					case "identity", "different-material":
						staged.Identity = append(staged.Identity, '\n')
					case "own":
						staged.Own[0] ^= 1
					case "peer":
						staged.Peer[0] ^= 1
					case "token":
						staged.Token = []byte("ED25519-V3:b3RoZXI=")
					}
					raw := try.To1(wire.Marshal(staged))
					if mode == "different-material" {
						digest := key.HashTagged(
							"pw-inactive-recovery-material/v1", raw)
						record.MaterialDigest = digest[:]
						permission := try.To1(wire.Marshal(record))
						putRecord(t, d.vault, inactiveRecoveryNamespace,
							[]byte(inactivePermissionKey), permission)
						clear(permission)
					}
					putRecord(
						t,
						d.vault,
						inactiveRecoveryNamespace,
						[]byte(inactiveRecoveryKey),
						raw,
					)
					clear(raw)
					staged.clear()
				case "extra-staging":
					putRecord(t, d.vault, inactiveRecoveryNamespace,
						[]byte("extra"), []byte{1})
				case "history":
					permissionPutRoot(t, d.vault, acceptedKey, []byte{0xff})
				case "companion":
					name := invitationKey
					if role == wallet.Requester {
						name = attemptKey
					}
					permissionPutRoot(t, d.vault, name, []byte{0xff})
				case "deny-set":
					permissionPutRoot(
						t,
						d.vault,
						"local-denied-peers-v1",
						try.To1(
							wire.Marshal(
								[]any{1, f.root, f.local, [][]byte{{1}}},
							),
						),
					)
				case "old-use":
					permissionPutRoot(t, d.vault, firstUseKey, []byte{0xff})
				case "old-message":
					permissionPutRoot(t, d.vault, outgoingKey, []byte{0xff})
				case "device":
					putRecord(
						t,
						d.vault,
						"local-device-auth-v1",
						[]byte("unexpected"),
						[]byte{1},
					)
				}
				d.reopen(t)
				p = permissionRecoveryOperation(t, d, a, f.root, f.local, role)
				f.destination.unchanged(t, func() {
					d.unchanged(
						t,
						func() {
							assert.Error(p.Reauthorize(t.Context(), credential))
						},
					)
				})
				switch mode {
				case "malformed",
					"version",
					"state",
					"noncanonical",
					"oversized",
					"assertion",
					"material",
					"identity",
					"token",
					"own",
					"peer",
					"extra-staging",
					"history",
					"companion":
					d.unchanged(t, func() {
						_, err := DeleteHeldLocal(d.vault, f.root, f.local)
						assert.Error(err)
					})
				}
			})
		}
	}
}

type reauthorizationGate struct {
	entered chan struct{}
	release chan struct{}
}

func (g *reauthorizationGate) VerifyActivationMaterial(ctx context.Context,
	_, _ []byte,
) error {
	close(g.entered)
	select {
	case <-g.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestReauthorizeBaselineOwnerOrderingV2(t *testing.T) {
	for _, action := range []string{"deny", "delete"} {
		for _, first := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("%s/reauthorize-first=%t", action, first),
				func(t *testing.T) {
					defer assert.PushTester(t)()
					f := newBaselineFixture(t, wallet.Requester, nil)
					credential := newOwnerRecoveryCredential(t)
					a := confirmedPermissionAccess(t, f, credential)
					d := newRestoreDestination(t)
					p := permissionRecoveryOperation(
						t,
						d,
						a,
						f.root,
						f.local,
						wallet.Requester,
					)
					try.To(p.Restore(t.Context(), credential))
					m := try.To1(
						p.access.ReleaseConfirmedPermission(
							t.Context(),
							credential,
						),
					)
					defer m.Clear()
					gate := &reauthorizationGate{
						make(chan struct{}),
						make(chan struct{}),
					}
					f.activation = gate
					a = restoreAccess(
						t,
						baselineComponent(t, f),
						f.root,
						f.local,
						wallet.Requester,
						credential,
					)
					p = permissionRecoveryOperation(
						t,
						d,
						a,
						f.root,
						f.local,
						wallet.Requester,
					)
					done := make(chan error, 1)
					security := make(chan error, 1)
					mutate := func() (err error) {
						defer err2.Handle(&err, nil)
						if action == "deny" {
							try.To1(
								policy.DenyLocal(
									d.vault,
									f.root,
									f.local,
									f.source.local.public,
								),
							)
						} else {
							try.To1(DeleteHeldLocal(d.vault, f.root, f.local))
						}
						return nil
					}
					if !first {
						d.owner.Lock()
					}
					go func() {
						defer err2.Catch(
							func(err error) error { done <- err; return nil },
							func(p any) { panic(p) },
						)
						try.To(p.Reauthorize(t.Context(), credential))
						done <- nil
					}()
					if first {
						<-gate.entered
						assert.ThatNot(d.owner.TryLock())
						go func() {
							defer err2.Catch(
								func(err error) error {
									security <- err
									return nil
								},
								func(p any) { panic(p) },
							)
							d.owner.Lock()
							defer d.owner.Unlock()
							try.To(mutate())
							security <- nil
						}()
						close(gate.release)
						assert.NoError(<-done)
						assert.NoError(<-security)
					} else {
						try.To(mutate())
						d.owner.Unlock()
						<-gate.entered
						assert.ThatNot(d.owner.TryLock())
						close(gate.release)
						assert.Error(<-done)
					}
					state, held := recoveryPending, false
					if first {
						state, held = recoveryApplied, true
					}
					if action == "delete" {
						state, held = recoveryDeleted, false
					}
					assertPermissionReplacement(
						t,
						d,
						f.root,
						f.local,
						m,
						state,
						held,
					)
					assert.Equal(
						try.To1(policy.IsDenied(d.vault, f.root, f.local,
							f.source.local.public)),
						action == "deny",
					)
				},
			)
		}
	}
}

func TestReauthorizeBaselinePeerWalletV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newBaselineFixture(t, wallet.Requester, nil)
	// The actual other participant, not an unrelated fake Wallet. The existing
	// activationProbe covers orchestration; identity/history/assertions are real.
	peer := baselineFixture{source: f.source, destination: newVault(t),
		root: bytes.Clone(f.root), local: bytes.Clone(f.source.local.public),
		activation: &activationProbe{}}
	peer.candidate.History = captureHistory(t, f.source, wallet.Target)
	peer.candidate.Contacts = wallet.RecoveryContactsV2{
		OwnDeclaration:  bytes.Clone(f.candidate.Contacts.PeerDeclaration),
		PeerDeclaration: bytes.Clone(f.candidate.Contacts.OwnDeclaration)}
	peer.candidate.Activation = f.candidate.Activation.Clone()
	peer.wrappingKey = try.To1(os.ReadFile(f.source.local.unlock))
	defer clear(peer.wrappingKey)
	peer.candidate.Identity.WrappedRecord = try.To1(
		nodeidentity.ReadRecoveryMaterial(
			filepath.Join(
				f.source.local.dir,
				"identity.json",
			),
			peer.wrappingKey,
			peer.local,
		),
	)
	defer peer.candidate.Clear()
	w := historyWallet(
		t,
		peer.destination.vault,
		peer.root,
		peer.local,
		wallet.Target,
	)
	store := try.To1(vaultstore.New(peer.destination.vault))
	try.To(w.PreserveEstablishedPWHistoryV2(peer.candidate.History))
	try.To(
		try.To1(w.IdentityMaterial(store,
			identityRecoveryVerifier{peer.wrappingKey})).
			PreserveIdentityMaterial(peer.candidate.Identity),
	)
	try.To(contactArchive(t, w, peer.destination.vault).
		PreserveRecoveryContactsV2(peer.candidate.Contacts))
	try.To(activationArchive(t, w, peer.destination.vault, peer.activation).
		PreserveActivationMaterial(t.Context(), peer.candidate.Activation))
	credential, peerCredential := newOwnerRecoveryCredential(
		t,
	), newOwnerRecoveryCredential(
		t,
	)
	a := confirmedPermissionAccess(t, f, credential)
	peerAccess := confirmedPermissionAccess(t, peer, peerCredential)
	d := newRestoreDestination(t)
	p := permissionRecoveryOperation(t, d, a, f.root, f.local, wallet.Requester)
	wrongSource := permissionRecoveryOperation(t, d, peerAccess, f.root,
		f.local, wallet.Requester)
	f.destination.unchanged(t, func() {
		peer.destination.unchanged(t, func() {
			own := try.To1(
				try.To1(peerAccess.PermissionRestore(
					PermissionBaselineVerifierV2{})).
					ReleaseConfirmedPermission(t.Context(), peerCredential),
			)
			defer own.Clear()
			assert.That(own.Base.Equal(peer.candidate))
			d.unchanged(t, func() {
				assert.ErrorIs(
					p.Restore(t.Context(), peerCredential),
					wallet.ErrRestoreAuthorization,
				)
				assert.Error(wrongSource.Restore(t.Context(), peerCredential))
			})
			assertRestoreEmpty(t, d)
			try.To(p.Restore(t.Context(), credential))
			d.unchanged(t, func() {
				assert.ErrorIs(
					p.Reauthorize(t.Context(), peerCredential),
					wallet.ErrRestoreAuthorization,
				)
				assert.Error(
					wrongSource.Reauthorize(t.Context(), peerCredential),
				)
			})
		})
	})
}

func TestReauthorizeBaselineStandbyCompatibilityV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		for _, mode := range []string{"pending-without-wallet-extension",
			"applied", "deleted", "corrupt"} {
			t.Run(fmt.Sprintf("%d/%s", role, mode), func(t *testing.T) {
				defer assert.PushTester(t)()
				f := newBaselineFixture(t, role, nil)
				credential := newOwnerRecoveryCredential(t)
				a := confirmedPermissionAccess(t, f, credential)
				d := newRestoreDestination(t)
				p := permissionRecoveryOperation(t, d, a, f.root, f.local, role)
				try.To(p.Restore(t.Context(), credential))
				switch mode {
				case "pending-without-wallet-extension":
					deleteRecord(
						t,
						f.destination.vault,
						permissionTestNamespace,
						[]byte("point-0"),
					)
				case "applied":
					try.To(p.Reauthorize(t.Context(), credential))
				case "deleted":
					try.To1(DeleteHeldLocal(d.vault, f.root, f.local))
				case "corrupt":
					putRecord(t, d.vault, inactiveRecoveryNamespace,
						[]byte(inactivePermissionKey), []byte{0xff})
				}
				probe := newStandbyServiceProbe(t, f.candidate)
				standby := standbyOperation(
					t,
					p.restore,
					probe.client,
					credential,
				)
				f.destination.unchanged(t, func() {
					d.unchanged(t, func() {
						if mode == "pending-without-wallet-extension" {
							try.To(standby.Start(t.Context(), credential))
							try.To(standby.Observe(t.Context()))
							try.To(standby.Stop(credential))
							assert.Equal(probe.imports.Load(), int64(1))
						} else {
							assert.Error(standby.Start(t.Context(), credential))
							assert.Equal(probe.imports.Load(), int64(0))
						}
					})
				})
			})
		}
	}
}
