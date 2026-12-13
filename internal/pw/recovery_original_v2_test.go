package pw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/nodeidentity"
	"github.com/lainio/ic/internal/policy"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

type originalPeerFixture struct {
	original          vaultFixture
	identity          savedSigner
	owner             sync.Mutex
	u                 *recoveryUseV2
	r                 *useEndpoint
	verifier, service *offlineTor
	standby           *standbyActivationV2
	frame             map[string]map[string][]byte
	walletBytes       []byte
	walletRemaining   int64
}

// Compose one real establishment, retain on the surviving Node BEFORE loss,
// then destroy only the other Node and its installed identity. No aggregate
// candidate, lost signer or standby token is returned from this loss boundary.
func originalPeerBeforeLoss(t *testing.T, selected wallet.Role,
	realTor bool,
) *originalPeerFixture {
	t.Helper()
	defer assert.PushTester(t)()

	var generator *offlineTor
	if realTor {
		generator = startOfflineTor(t)
	}
	a := newBaselineFixture(t, wallet.Requester, generator)
	lost := a
	f := &originalPeerFixture{original: a.source.f, identity: a.source.local}
	pair := wallet.RecoveryContactsV2{
		OwnDeclaration:  a.candidate.Contacts.PeerDeclaration,
		PeerDeclaration: a.candidate.Contacts.OwnDeclaration}
	lostNode, lostIdentity := &a.source.alice, &a.source.peer
	if selected == wallet.Requester {
		f.original, f.identity = a.source.alice, a.source.peer
		pair = a.candidate.Contacts
		lostNode, lostIdentity = &a.source.f, &a.source.local
		lost = baselineFixture{source: a.source, destination: newVault(t),
			root: bytes.Clone(a.root), local: bytes.Clone(a.source.local.public),
			activation: a.activation}
		t.Cleanup(func() {
			lost.candidate.Clear()
			clear(lost.wrappingKey)
		})

		lost.candidate.History = captureHistory(t, a.source, wallet.Target)
		lost.candidate.Contacts = wallet.RecoveryContactsV2{
			OwnDeclaration:  bytes.Clone(pair.PeerDeclaration),
			PeerDeclaration: bytes.Clone(pair.OwnDeclaration)}
		lost.candidate.Activation.Token = bytes.Clone(
			a.candidate.Activation.Token,
		)
		if realTor {
			lost.candidate.Activation.Token = bytes.Clone(a.peerToken)
		}
		lost.wrappingKey = try.To1(os.ReadFile(lostIdentity.unlock))
		lost.candidate.Identity.WrappedRecord = try.To1(
			nodeidentity.ReadRecoveryMaterial(
				filepath.Join(
					lostIdentity.dir,
					"identity.json",
				),
				lost.wrappingKey,
				lost.local,
			),
		)

		w := historyWallet(
			t,
			lost.destination.vault,
			lost.root,
			lost.local,
			wallet.Target,
		)
		store := try.To1(vaultstore.New(lost.destination.vault))
		try.To(w.PreserveEstablishedPWHistoryV2(lost.candidate.History))
		try.To(
			try.To1(w.IdentityMaterial(store,
				identityRecoveryVerifier{lost.wrappingKey})).
				PreserveIdentityMaterial(lost.candidate.Identity),
		)
		try.To(contactArchive(t, w, lost.destination.vault).
			PreserveRecoveryContactsV2(lost.candidate.Contacts))
		try.To(activationArchive(t, w, lost.destination.vault, lost.activation).
			PreserveActivationMaterial(t.Context(), lost.candidate.Activation))
	}

	// Existing valid legacy v2 first-use history survives without reset.
	old := &firstUseFixtureV2{a.source,
		ContactRuntimeV2{true, aliceServiceOrigin},
		ContactRuntimeV2{true, "http://127.0.0.1:12345"}}
	saved := try.To1(old.startUseV2())
	try.To1(
		old.receiveUseV2(
			try.To1(old.bobUseV2(saved.request, a.source.local.handle)),
		),
	)
	try.To1(retainOriginalRecoveryContactsV2(t.Context(), f.original.vault,
		&f.owner, a.root, f.identity.public, selected, f.identity.handle, pair))
	runtime := old.bobRuntime
	if selected == wallet.Requester {
		runtime = old.aliceRuntime
	}
	try.To1(CreateOutgoingV2(f.original.vault, a.root, f.identity.public,
		f.identity.handle, runtime, "Pre-loss local message"))
	credential := newOwnerRecoveryCredential(t)
	confirmedPermissionAccess(t, lost, credential)
	s := useSurvivor{wallet: lost.destination, root: bytes.Clone(lost.root),
		local: bytes.Clone(lost.local), wrapping: bytes.Clone(lost.wrappingKey),
		credential: credential, role: lost.candidate.History.Role}
	t.Cleanup(func() { clear(s.wrapping) })
	f.frame = originalPeerFrame(t, f.original.vault)

	lost.candidate.Clear()
	a.candidate.Clear()
	clear(lost.wrappingKey)
	clear(a.wrappingKey)
	clear(a.peerToken)
	if generator != nil {
		generator.stop(t)
	}
	try.To(lostNode.db.Close())
	try.To(os.Remove(lostNode.path))
	_, err := os.Stat(lostNode.path)
	assert.ErrorIs(err, os.ErrNotExist)
	clear(lostNode.lease.secret)
	for _, path := range []string{lostIdentity.dir, lostIdentity.unlock} {
		try.To(os.RemoveAll(path))
		_, err := os.Stat(path)
		assert.ErrorIs(err, os.ErrNotExist)
	}
	lostIdentity.handle = nil
	a.source.signer.Handle = nil
	a.source.root.handle = nil

	s.wallet.reopen(t)
	f.walletBytes = try.To1(os.ReadFile(s.wallet.path))
	f.walletRemaining = s.wallet.lease.remaining.Load()
	f.r = &useEndpoint{survivor: s, d: newRestoreDestination(t)}
	return f
}

func restoreOriginalPeer(t *testing.T, selected wallet.Role,
	realTor bool,
) *originalPeerFixture {
	t.Helper()
	defer assert.PushTester(t)()

	f := originalPeerBeforeLoss(t, selected, realTor)
	s := f.r.survivor
	var verifier wallet.ActivationMaterialVerifier = &activationProbe{}
	if realTor {
		f.verifier = startOfflineTor(t)
		verifier = RecoveryActivationVerifierV2{Tor: f.verifier.client}
	}
	w := historyWallet(t, s.wallet.vault, s.root, s.local, s.role)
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
	f.r.p = permissionRecoveryOperation(t, f.r.d, a, s.root, s.local, s.role)
	try.To(f.r.p.Restore(t.Context(), s.credential))
	f.u = try.To1(newOriginalRecoveryUseV2(f.original.vault, &f.owner,
		s.root, f.identity.public, selected, f.identity.handle))
	t.Cleanup(f.u.Close)
	return f
}

func newOriginalPeer(t *testing.T, selected wallet.Role,
	realTor bool,
) *originalPeerFixture {
	t.Helper()
	defer assert.PushTester(t)()

	f := restoreOriginalPeer(t, selected, realTor)
	r := f.r
	if realTor {
		f.service = startOfflineTor(t)
		f.standby = standbyOperation(
			t,
			r.p.restore,
			f.service.client,
			r.survivor.credential,
		)
	} else {
		m := try.To1(r.p.access.ReleaseConfirmedPermission(t.Context(),
			r.survivor.credential))
		probe := newStandbyServiceProbe(t, m.Base)
		m.Clear()
		f.standby = standbyOperation(t, r.p.restore, probe.client,
			r.survivor.credential)
	}
	try.To(f.standby.Start(t.Context(), r.survivor.credential))
	r.u = try.To1(
		newRecoveryUseV2(r.p, selected, r.survivor.wrapping, f.standby),
	)
	t.Cleanup(r.u.Close)
	return f
}

func originalPeerFrame(
	t *testing.T,
	v *storage.Vault,
) map[string]map[string][]byte {
	t.Helper()
	state := outgoingTestState(t, v)
	delete(state["root"], recoveryuse.Key)
	delete(state["root"], recoveryMessageKey)
	return state
}

func originalPeerUnchanged(t *testing.T, v vaultFixture, fn func()) {
	t.Helper()
	defer assert.PushTester(t)()

	before := try.To1(os.ReadFile(v.path))
	remaining := v.lease.remaining.Load()
	fn()
	assert.That(bytes.Equal(before, try.To1(os.ReadFile(v.path))))
	assert.Equal(v.lease.remaining.Load(), remaining)
}

func (f *originalPeerFixture) checkFrame(t *testing.T) {
	t.Helper()
	defer assert.PushTester(t)()

	assert.That(
		reflect.DeepEqual(f.frame, originalPeerFrame(t, f.original.vault)),
	)
	assert.That(
		bytes.Equal(
			f.walletBytes,
			try.To1(os.ReadFile(f.r.survivor.wallet.path)),
		),
	)
	assert.Equal(f.r.survivor.wallet.lease.remaining.Load(), f.walletRemaining)
}

func (f *originalPeerFixture) exchange(t *testing.T) {
	t.Helper()
	defer assert.PushTester(t)()

	request0 := try.To1(f.u.SendUse(t.Context()))
	originalPeerUnchanged(t, f.r.d.vaultFixture, func() {
		_, err := f.r.u.RespondUse(t.Context(), request0)
		assert.Error(err)
	})
	f.r.authorize(t)
	try.To(f.r.survivor.wallet.db.Close())
	response0 := try.To1(f.r.u.RespondUse(t.Context(), request0))
	try.To(f.u.TimeoutUse(t.Context()))
	request1 := try.To1(f.u.SendUse(t.Context()))
	p0 := try.To1(verifyRecoveryUseRequest(request0, f.u.binding))
	p1 := try.To1(verifyRecoveryUseRequest(request1, f.u.binding))
	assert.ThatNot(bytes.Equal(p0.Nonce, p1.Nonce))
	assert.Equal(p1.Attempt, uint8(1))
	assert.That(p0.Binding.Hostname == p1.Binding.Hostname)
	originalPeerUnchanged(t, f.original, func() {
		assert.Error(f.u.ReceiveUse(t.Context(), response0))
	})
	response1 := try.To1(f.r.u.RespondUse(t.Context(), request1))
	try.To(f.u.ReceiveUse(t.Context(), response1))
	assert.Equal(try.To1(f.u.Read()).State, recoveryuse.Ready)
	f.r.state(t, recoveryuse.Seen)
	f.checkFrame(t)
}

func (f *originalPeerFixture) message(t *testing.T, reopen bool) {
	t.Helper()
	defer assert.PushTester(t)()

	m := try.To1(newRecoveryMessageV2(f.u))
	r := messageComponent(t, f.r)
	envelope := try.To1(m.Prepare(t.Context(), recoveryTestText))
	receipt := try.To1(r.Accept(t.Context(), envelope))
	if reopen {
		f.reopen(t)
		f.r.reopen(t)
		m = try.To1(newRecoveryMessageV2(f.u))
		r = messageComponent(t, f.r)
	}
	originalPeerUnchanged(t, f.original, func() {
		assert.That(
			bytes.Equal(
				envelope,
				try.To1(m.Prepare(t.Context(), recoveryTestText)),
			),
		)
		_, err := f.u.RespondUse(t.Context(), try.To1(f.u.Read()).Request)
		assert.Error(err)
		_, err = m.Accept(t.Context(), envelope)
		assert.Error(err)
	})
	originalPeerUnchanged(t, f.r.d.vaultFixture, func() {
		assert.That(
			bytes.Equal(receipt, try.To1(r.Accept(t.Context(), envelope))),
		)
	})
	try.To(m.ObserveReceipt(t.Context(), receipt))
	if reopen {
		f.reopen(t)
		m = try.To1(newRecoveryMessageV2(f.u))
	}
	originalPeerUnchanged(t, f.original, func() {
		try.To(m.ObserveReceipt(t.Context(), receipt))
		assert.That(bytes.Equal(try.To1(m.Read(t.Context())).Receipt, receipt))
	})
	f.checkFrame(t)
}

func (f *originalPeerFixture) reopen(t *testing.T) {
	t.Helper()
	defer assert.PushTester(t)()

	role, root := f.u.initiatorRole, f.u.binding.Root
	f.u.Close()
	f.original.reopen(t)
	f.identity.handle = try.To1(
		nodeidentity.OpenDirectory(f.identity.dir, f.identity.unlock),
	)
	f.u = try.To1(newOriginalRecoveryUseV2(f.original.vault, &f.owner,
		root, f.identity.public, role, f.identity.handle))
	t.Cleanup(f.u.Close)
}

func TestOriginalPeerBothRolesV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()

			f := newOriginalPeer(t, role, false)
			f.exchange(t)
			f.message(t, false)
		})
	}
}

func TestOriginalPeerReopenV2(t *testing.T) {
	defer assert.PushTester(t)()

	f := newOriginalPeer(t, wallet.Target, false)
	f.exchange(t)
	f.message(t, true)
}

func TestOriginalPeerRecoveryRealTorV2(t *testing.T) {
	if os.Getenv("INTRO_TREE_REAL_TOR") != "1" {
		t.Skip("explicit offline C Tor opt-in required")
	}
	defer assert.PushTester(t)()

	f := newOriginalPeer(t, wallet.Requester, true)
	f.exchange(t)
	f.message(t, true)
	try.To(f.standby.Close())
	f.service.stop(t)
	f.verifier.stop(t)
	t.Log(
		"offline standby deleted; children reaped; private directories removed",
	)
}

func TestOriginalPeerCancellationV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		for _, action := range []string{"deny", "delete"} {
			for _, phase := range []string{"await", "prepared", "receipt", "ack"} {
				t.Run(
					fmt.Sprintf("%d/%s/%s", role, action, phase),
					func(t *testing.T) {
						defer assert.PushTester(t)()

						f := newOriginalPeer(t, role, false)
						f.r.authorize(t)
						request := try.To1(f.u.SendUse(t.Context()))
						response := try.To1(
							f.r.u.RespondUse(t.Context(), request),
						)
						m := try.To1(newRecoveryMessageV2(f.u))
						var receipt []byte
						if phase != "await" {
							try.To(f.u.ReceiveUse(t.Context(), response))
							envelope := try.To1(
								m.Prepare(t.Context(), recoveryTestText),
							)
							if phase != "prepared" {
								receipt = try.To1(
									messageComponent(
										t,
										f.r,
									).Accept(t.Context(), envelope),
								)
							}
							if phase == "ack" {
								try.To(m.ObserveReceipt(t.Context(), receipt))
							}
						}

						root, local := f.u.binding.Root, f.identity.public
						peer := f.r.survivor.local
						f.owner.Lock()
						if action == "deny" {
							try.To1(
								policy.DenyLocal(
									f.original.vault,
									root,
									local,
									peer,
								),
							)
							try.To1(
								policy.AllowLocal(
									f.original.vault,
									root,
									local,
									peer,
								),
							)
						} else {
							try.To1(DeleteHeldLocal(f.original.vault, root, local))
						}
						f.owner.Unlock()
						assert.Equal(
							try.To1(f.u.Read()).State,
							recoveryuse.Canceled,
						)
						originalPeerUnchanged(t, f.original, func() {
							assert.Error(f.u.ReceiveUse(t.Context(), response))
							assert.Error(m.ObserveReceipt(t.Context(), receipt))
							_, err := m.Prepare(t.Context(), recoveryTestText)
							assert.Error(err)
							_, err = f.u.SendUse(t.Context())
							assert.Error(err)
						})
					},
				)
			}
		}
	}
}

func TestOriginalPeerRetentionV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()

			f := newBaselineFixture(t, role, nil)
			v, local := historySource(f.source, role)
			var owner sync.Mutex
			retain := func(pair wallet.RecoveryContactsV2) (bool, error) {
				return retainOriginalRecoveryContactsV2(
					t.Context(),
					v.vault,
					&owner,
					f.root,
					local,
					role,
					permissionSigner(f),
					pair,
				)
			}
			assert.That(try.To1(retain(f.candidate.Contacts)))
			node := f.source.f
			if role == wallet.Requester {
				node = f.source.alice
			}
			originalPeerUnchanged(t, node, func() {
				assert.ThatNot(try.To1(retain(f.candidate.Contacts)))
				_, err := retain(
					recoveryContactPair(t, f.source, f.candidate.History),
				)
				assert.Error(
					err,
				) // Independently valid, differently signed pair.
			})

			n := try.To1(
				originalRecoveryNodeV2(v.vault, &owner, f.root, local, role),
			)
			try.To(v.vault.View(func(tx storage.ReadTx) (err error) {
				defer err2.Handle(&err, nil)

				_, h := try.To2(originalRecoveryHistoryV2(tx, n, true))
				pair, found := try.To2(readOriginalRecoveryContactsV2(tx, n, h))
				assert.That(found)
				clear(pair.Own)
				pair, found = try.To2(readOriginalRecoveryContactsV2(tx, n, h))
				assert.That(found)
				assert.That(
					bytes.Equal(pair.Own, f.candidate.Contacts.OwnDeclaration),
				)
				return nil
			}))
		})
	}
}

func TestOriginalPeerRetentionRefusalsV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		for _, mode := range []string{"signature", "role", "digest", "missing",
			"corrupt", "wrong-kind", "deny", "unheld", "staged", "wrong-root",
			"wrong-role", "missing-signer", "wrong-signer",
			"device", "known", "ad"} {
			t.Run(fmt.Sprintf("%d/%s", role, mode), func(t *testing.T) {
				defer assert.PushTester(t)()

				f := newBaselineFixture(t, role, nil)
				node, peer := f.source.f, f.source.peer.public
				if role == wallet.Requester {
					node, peer = f.source.alice, f.source.local.public
				}
				pair, root, local := f.candidate.Contacts, f.root, f.local
				signer, selected := permissionSigner(f), role
				var owner sync.Mutex
				switch mode {
				case "signature", "role", "digest":
					var signed SignedRecoveryContactV2
					try.To(
						wire.UnmarshalCanonical(&signed, pair.OwnDeclaration),
					)
					if mode == "signature" {
						signed.Signature[0] ^= 1
						pair.OwnDeclaration = try.To1(wire.Marshal(signed))
					} else {
						if mode == "role" {
							signed.Payload.OwnerRole = 0
						} else {
							signed.Payload.AcceptedDigest[0] ^= 1
						}
						pair.OwnDeclaration = signRecoveryContact(t, signed.Payload,
							signer, recoveryContactPurposeV2)
					}
				case "missing":
					pair.PeerDeclaration = nil
				case "corrupt":
					permissionPutRoot(
						t,
						node.vault,
						originalRecoveryContactsKey,
						[]byte{1},
					)
				case "wrong-kind", "staged":
					name := originalRecoveryContactsKey
					if mode == "staged" {
						name = inactiveRecoveryNamespace
					}
					try.To(
						node.vault.Update(func(tx storage.WriteTx) (err error) {
							defer err2.Handle(&err, nil)

							try.To1(tx.EnsureChild([]byte(name)))
							return nil
						}),
					)
				case "deny":
					try.To1(policy.DenyLocal(node.vault, root, local, peer))
				case "unheld":
					try.To1(DeleteHeldLocal(node.vault, root, local))
				case "wrong-root":
					root = local
				case "wrong-role":
					selected = wallet.Target
					if role == wallet.Target {
						selected = wallet.Requester
					}
				case "missing-signer":
					signer = nil
				case "wrong-signer":
					signer = f.source.root.handle
				case "device":
					deleteRecord(t, node.vault, authNS, []byte(authKey))
				case "known":
					deleteRecord(t, node.vault, knownNS, peer)
				case "ad":
					name := "local-current-ad-v1"
					if role == wallet.Requester {
						name = "verified-ad-claims-v1"
					}
					try.To(
						node.vault.Update(func(tx storage.WriteTx) (err error) {
							defer err2.Handle(&err, nil)

							if role == wallet.Target {
								ns := try.To1(tx.ChildForUpdate([]byte(name)))
								return ns.Delete([]byte("slot-1"))
							}
							return tx.Delete([]byte(name))
						}),
					)
				}

				originalPeerUnchanged(t, node, func() {
					changed, err := retainOriginalRecoveryContactsV2(
						t.Context(),
						node.vault,
						&owner,
						root,
						local,
						selected,
						signer,
						pair,
					)
					assert.Error(err)
					assert.ThatNot(changed)
					_, err = newOriginalRecoveryUseV2(node.vault, &owner,
						root, local, selected, signer)
					assert.Error(err)
				})
			})
		}
	}
}

func TestOriginalPeerAdmissionV2(t *testing.T) {
	for _, mode := range []string{"missing", "corrupt", "staged", "device",
		"known", "ad", "missing-signer", "wrong-signer", "closed"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()

			f := newOriginalPeer(t, wallet.Requester, false)
			f.exchange(t)
			m := try.To1(newRecoveryMessageV2(f.u))
			envelope := try.To1(m.Prepare(t.Context(), recoveryTestText))
			receipt := try.To1(
				messageComponent(t, f.r).Accept(t.Context(), envelope),
			)
			switch mode {
			case "missing":
				try.To(f.original.vault.Update(func(tx storage.WriteTx) error {
					return tx.Delete([]byte(originalRecoveryContactsKey))
				}))
			case "corrupt":
				permissionPutRoot(
					t,
					f.original.vault,
					originalRecoveryContactsKey,
					[]byte{1},
				)
			case "staged":
				try.To(
					f.original.vault.Update(
						func(tx storage.WriteTx) (err error) {
							defer err2.Handle(&err, nil)

							try.To1(
								tx.EnsureChild(
									[]byte(inactiveRecoveryNamespace),
								),
							)
							return nil
						},
					),
				)
			case "device":
				deleteRecord(t, f.original.vault, authNS, []byte(authKey))
			case "known":
				deleteRecord(t, f.original.vault, knownNS, f.r.survivor.local)
			case "ad":
				try.To(f.original.vault.Update(func(tx storage.WriteTx) error {
					return tx.Put([]byte("verified-ad-claims-v1"), []byte{1})
				}))
			case "missing-signer":
				f.u.signer = nil
			case "wrong-signer":
				f.u.signer = f.r.u.signer
			case "closed":
				f.u.Close()
			}

			originalPeerUnchanged(t, f.original, func() {
				_, err := m.Prepare(t.Context(), recoveryTestText)
				assert.Error(err)
				assert.Error(m.ObserveReceipt(t.Context(), receipt))
				_, err = m.Read(t.Context())
				assert.Error(err)
				_, err = f.u.Read()
				assert.Error(err)
			})
		})
	}
}

func TestOriginalPeerDeleteRollbackV2(t *testing.T) {
	for _, mode := range []string{"seal", "after-cancel"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()

			f := newOriginalPeer(t, wallet.Requester, false)
			try.To1(f.u.SendUse(t.Context()))
			if mode == "seal" {
				f.original.lease.remaining.Store(0)
			}
			before := try.To1(os.ReadFile(f.original.path))
			remaining := f.original.lease.remaining.Load()
			root, local := f.u.binding.Root, f.identity.public
			var err error
			if mode == "seal" {
				_, err = DeleteHeldLocal(f.original.vault, root, local)
				assert.ErrorIs(err, ErrDeleteHeld)
			} else {
				err = f.original.vault.Update(func(tx storage.WriteTx) (err error) {
					defer err2.Handle(&err, nil)

					try.To(deleteHeldInTx(tx, root, local))
					assert.Equal(try.To1(recoveryuse.Read(tx, root, local)).State,
						recoveryuse.Canceled)
					// Abort after both writes, before commit admission.
					return context.Canceled
				})
				assert.ErrorIs(err, context.Canceled)
				remaining--
			}
			assert.Error(err)
			assert.That(
				bytes.Equal(before, try.To1(os.ReadFile(f.original.path))),
			)
			assert.Equal(f.original.lease.remaining.Load(), remaining)
			f.reopen(t)
			assert.Equal(try.To1(f.u.Read()).State, recoveryuse.Await)
			f.checkFrame(t)
		})
	}
}

func TestOriginalPeerRetentionRollbackV2(t *testing.T) {
	for _, mode := range []string{"seal", "commit-admission"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()

			f := newBaselineFixture(t, wallet.Requester, nil)
			node := f.source.alice
			var owner sync.Mutex
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			spent := int64(0)
			if mode == "seal" {
				node.lease.remaining.Store(0)
			} else {
				try.To(node.vault.Close())
				p := &restoreProvider{testLease: node.lease,
					vaultID: storage.VaultID{1}, keyID: storage.KeyID{7},
					cancel: cancel, cancelAt: node.lease.remaining.Load() - 1}
				node.vault = try.To1(node.db.OpenVault(t.Context(),
					p.vaultID, p.keyID, p))
				spent = 1
			}
			before := try.To1(os.ReadFile(node.path))
			remaining := node.lease.remaining.Load()
			changed, err := retainOriginalRecoveryContactsV2(ctx, node.vault,
				&owner, f.root, f.local, wallet.Requester, permissionSigner(f),
				f.candidate.Contacts)
			assert.Error(err)
			assert.ThatNot(changed)
			if mode == "seal" {
				assert.ErrorIs(err, storage.ErrKeyUsageExhausted)
			} else {
				assert.ErrorIs(err, context.Canceled)
			}
			assert.That(bytes.Equal(before, try.To1(os.ReadFile(node.path))))
			assert.Equal(node.lease.remaining.Load(), remaining-spent)

			node.reopen(t)
			assert.Equal(node.lease.remaining.Load(), remaining-spent)
			try.To(node.vault.View(func(tx storage.ReadTx) (err error) {
				defer err2.Handle(&err, nil)

				_, found := try.To2(tx.Get([]byte(originalRecoveryContactsKey)))
				assert.ThatNot(found)
				return nil
			}))
		})
	}
}

func TestOriginalPeerFinalBindingV2(t *testing.T) {
	for _, message := range []bool{false, true} {
		t.Run(fmt.Sprint(message), func(t *testing.T) {
			defer assert.PushTester(t)()

			f := newOriginalPeer(t, wallet.Requester, false)
			if message {
				f.exchange(t)
			}
			var pair originalRecoveryContactsV2
			try.To(f.original.vault.View(func(tx storage.ReadTx) (err error) {
				defer err2.Handle(&err, nil)

				raw, _ := try.To2(tx.Get([]byte(originalRecoveryContactsKey)))
				try.To(wire.UnmarshalCanonical(&pair, raw))
				return nil
			}))
			var contact SignedRecoveryContactV2
			try.To(wire.UnmarshalCanonical(&contact, pair.Own))
			contact.Payload.ServiceID = recoveryServiceID(t)
			pair.Own = signRecoveryContact(
				t,
				contact.Payload,
				f.identity.handle,
				recoveryContactPurposeV2,
			)
			altered := try.To1(wire.Marshal(pair))
			probe := &probeSigner{Handle: f.identity.handle}
			probe.sign = func(data []byte) (_ []byte, err error) {
				defer err2.Handle(&err, nil)

				assert.ThatNot(
					f.owner.TryLock(),
					"owner boundary released before signing",
				)
				if probe.signCalls.Load() == 2 {
					// Simulate a hostile/reentrant mutation between snapshot
					// and commit. This is not an allowed owner operation.
					try.To(
						f.original.vault.Update(func(tx storage.WriteTx) error {
							return tx.Put(
								[]byte(originalRecoveryContactsKey),
								altered,
							)
						}),
					)
				}
				return f.identity.handle.Sign(data)
			}
			f.u.signer = probe
			remaining := f.original.lease.remaining.Load()
			var raw []byte
			var err error
			if message {
				raw, err = try.To1(newRecoveryMessageV2(f.u)).
					Prepare(t.Context(), recoveryTestText)
			} else {
				raw, err = f.u.SendUse(t.Context())
			}
			assert.Error(err)
			assert.SNil(raw)
			assert.Equal(f.original.lease.remaining.Load(), remaining-1)
		})
	}
}

func TestOriginalPeerProtectiveIndependenceV2(t *testing.T) {
	defer assert.PushTester(t)()

	f := newOriginalPeer(t, wallet.Requester, false)
	f.exchange(t)
	m := try.To1(newRecoveryMessageV2(f.u))
	envelope := try.To1(m.Prepare(t.Context(), recoveryTestText))
	receipt := try.To1(messageComponent(t, f.r).Accept(t.Context(), envelope))
	root, local, peer := f.u.binding.Root, f.identity.public, f.r.survivor.local
	unrelated := newSigner(t)
	before := try.To1(wire.Marshal(try.To1(f.u.Read())))
	try.To1(policy.DenyLocal(f.original.vault, root, local, unrelated.public))
	assert.That(bytes.Equal(before, try.To1(wire.Marshal(try.To1(f.u.Read())))))

	f.u.signer = nil
	try.To(f.standby.Close())
	try.To1(policy.DenyLocal(f.original.vault, root, local, peer))
	try.To1(policy.AllowLocal(f.original.vault, root, local, peer))
	f.reopen(t)
	assert.Equal(try.To1(f.u.Read()).State, recoveryuse.Canceled)
	m = try.To1(newRecoveryMessageV2(f.u))
	originalPeerUnchanged(t, f.original, func() {
		assert.Error(m.ObserveReceipt(t.Context(), receipt))
		_, err := m.Prepare(t.Context(), recoveryTestText)
		assert.Error(err)
	})
	f.u.signer = nil
	remaining := f.original.lease.remaining.Load()
	try.To1(DeleteHeldLocal(f.original.vault, root, local))
	assert.Equal(f.original.lease.remaining.Load(), remaining)
	originalPeerUnchanged(t, f.original, func() {
		assert.ThatNot(try.To1(DeleteHeldLocal(f.original.vault, root, local)))
	})
}

func TestOriginalPeerFreshRestoreSlotV2(t *testing.T) {
	defer assert.PushTester(t)()

	d := newRestoreDestination(t)
	try.To(d.vault.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)

		try.To1(tx.EnsureChild([]byte(originalRecoveryContactsKey)))
		return nil
	}))
	err := d.vault.View(func(tx storage.ReadTx) (err error) {
		defer assert.PushAsserter(assert.Plain)()
		defer err2.Handle(&err, nil)

		return requireInactiveDestination(tx)
	})
	assert.Error(err)
}

func TestOriginalPeerHistorySourcesV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		for _, mode := range []string{"pending", "legacy", "restored"} {
			t.Run(fmt.Sprintf("%d/%s", role, mode), func(t *testing.T) {
				defer assert.PushTester(t)()

				f := newRequester(t, true)
				if mode == "legacy" {
					try.To1(f.receive(f.response(t)))
				}
				node, local := historySource(f, role)
				root := f.root.public
				var owner sync.Mutex
				if mode == "restored" {
					b := newBaselineFixture(t, role, nil)
					credential := newOwnerRecoveryCredential(t)
					baseline := baselineComponent(t, b)
					try.To1(baseline.ConfirmBaselineRecoveryPoint(t.Context()))
					d := newRestoreDestination(t)
					a := restoreAccess(
						t,
						baseline,
						b.root,
						b.local,
						role,
						credential,
					)
					r := restoreOperation(t, d, a, b.root, b.local, role)
					try.To(r.RestoreInactiveBaselineV2(t.Context(), credential))
					node, root, local = &d.vaultFixture, b.root, b.local
				}

				n := try.To1(
					originalRecoveryNodeV2(
						node.vault,
						&owner,
						root,
						local,
						role,
					),
				)
				originalPeerUnchanged(t, *node, func() {
					err := node.vault.View(func(tx storage.ReadTx) (err error) {
						defer err2.Handle(&err, nil)

						try.To2(originalRecoveryHistoryV2(tx, n, false))
						return nil
					})
					assert.Error(err)
				})
			})
		}
	}
}

func TestOriginalPeerPairEncodingAndDiagnosticsV2(t *testing.T) {
	for _, mode := range []string{"version", "trailing", "noncanonical",
		"oversized", "wrong-kind", "diagnostic"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()

			f := newOriginalPeer(t, wallet.Requester, false)
			var raw []byte
			try.To(f.original.vault.View(func(tx storage.ReadTx) (err error) {
				defer err2.Handle(&err, nil)

				raw, _ = try.To2(tx.Get([]byte(originalRecoveryContactsKey)))
				return nil
			}))
			const marker = "synthetic-private-original-diagnostic"
			switch mode {
			case "version":
				raw[1] = 0
			case "trailing":
				raw = append(raw, 0)
			case "noncanonical":
				raw = append([]byte{0x98, 3}, raw[1:]...)
			case "oversized":
				raw = make([]byte, originalRecoveryContactsLimit+1)
			case "diagnostic":
				raw = try.To1(wire.Marshal([]any{marker, []byte{1}, []byte{1}}))
			}
			try.To(
				f.original.vault.Update(func(tx storage.WriteTx) (err error) {
					defer err2.Handle(&err, nil)

					if mode == "wrong-kind" {
						try.To(tx.Delete([]byte(originalRecoveryContactsKey)))
						try.To1(
							tx.EnsureChild([]byte(originalRecoveryContactsKey)),
						)
						return nil
					}
					return tx.Put([]byte(originalRecoveryContactsKey), raw)
				}),
			)

			var trace bytes.Buffer
			prior := err2.ErrorTracer()
			err2.SetErrorTracer(&trace)
			defer err2.SetErrorTracer(prior)
			originalPeerUnchanged(t, f.original, func() {
				_, err := f.u.SendUse(t.Context())
				assert.Error(err)
			})
			assert.ThatNot(strings.Contains(trace.String(), marker))
		})
	}
}

func TestOriginalPeerSignerFailureAndPanicV2(t *testing.T) {
	defer assert.PushTester(t)()

	f := newOriginalPeer(t, wallet.Requester, false)
	const marker = "synthetic-private-original-signer"
	probe := &probeSigner{
		Handle:  f.identity.handle,
		signErr: errors.New(marker),
	}
	f.u.signer = probe
	var trace bytes.Buffer
	prior := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(prior)
	originalPeerUnchanged(t, f.original, func() {
		_, err := f.u.SendUse(t.Context())
		assert.Error(err)
		assert.ThatNot(strings.Contains(err.Error(), marker))
	})
	assert.ThatNot(strings.Contains(trace.String(), marker))

	probe.signErr = nil
	probe.sign = func([]byte) ([]byte, error) {
		panic("unexpected original signer panic")
	}
	originalPeerUnchanged(t, f.original, func() {
		func() {
			defer func() {
				assert.Equal(recover(), "unexpected original signer panic")
			}()
			_, _ = f.u.SendUse(t.Context())
		}()
		assert.That(f.owner.TryLock(), "panic left owner locked")
		f.owner.Unlock()
	})
}
