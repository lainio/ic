package pw

import (
	"bytes"
	"fmt"
	"os"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/ads"
	"github.com/lainio/ic/internal/core/intro"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/device"
	"github.com/lainio/ic/internal/onboarding"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

func reconstructHistory(v *storage.Vault, root, local key.Public,
	h wallet.EstablishedPWHistoryV2,
) error {
	return v.Update(func(tx storage.WriteTx) error {
		return installInactiveHistoryV2(tx, root, local, h)
	})
}

func assertInactiveHistory(t *testing.T, v *storage.Vault,
	root, local key.Public, original wallet.EstablishedPWHistoryV2,
) {
	t.Helper()
	defer assert.PushTester(t)()
	assert.DeepEqual(try.To1(CaptureEstablishedPWHistoryV2(v, root, local,
		original.Role)), original)
	record := try.To1(decodeHistoryRecord(original.AcceptedRecord))
	try.To(v.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		h := try.To1(readLocalHistoryV2(tx, root, local,
			original.Role == wallet.Requester))
		assert.That(h.accepted)
		assert.ThatNot(h.held)
		assert.Equal(h.version, uint8(2))
		assert.DeepEqual(h.request, record.Request)
		assert.DeepEqual(h.response, record.Response)
		assert.DeepEqual(h.firstUse, firstUseRecord{})
		assert.ThatNot(h.useSeen)
		raw, found := try.To2(tx.Get([]byte(acceptedKey)))
		assert.That(found)
		assert.Equal(key.HashTagged(outgoingHistoryPurposeV2, raw),
			key.HashTagged(outgoingHistoryPurposeV2, original.AcceptedRecord))
		return nil
	}))
	var request SignedEstablishmentV2
	try.To(wire.UnmarshalCanonical(&request, record.Request))
	read, expected := BobContactV2, request.Payload.RequesterContact
	if original.Role == wallet.Requester {
		read, expected = RequesterContactV2, request.Payload.TargetContact
	}
	assert.Equal(try.To1(read(v, root, local)), expected)
}

func TestReconstructHistorySurvivesOriginalNodesV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newOutgoingV2(t) // Actual acceptance and completed first use.
			source, local := historySource(f.requesterFixture, role)
			assert.Equal(useRecordV2(t, f).State, useReady)
			assert.SNotEmpty(useRecords(t, f.f.vault)[1])
			original := captureHistory(t, f.requesterFixture, role)
			archive := newVault(t)
			assert.ThatNot(bytes.Equal(source.lease.secret, archive.lease.secret))
			w := historyWallet(t, archive.vault, f.root.public, local, role)
			try.To(w.PreserveEstablishedPWHistoryV2(original))

			// Neither original Node can supply data after this boundary.
			try.To(f.f.db.Close())
			try.To(f.alice.db.Close())
			try.To(os.Remove(f.f.path))
			try.To(os.Remove(f.alice.path))
			for _, path := range []string{f.f.path, f.alice.path} {
				_, err := os.Stat(path)
				assert.ErrorIs(err, os.ErrNotExist)
			}
			provider, remaining := archive.lease, archive.lease.remaining.Load()
			archive.reopen(t)
			assert.Equal(archive.lease, provider)
			assert.Equal(archive.lease.remaining.Load(), remaining)
			w = historyWallet(t, archive.vault, f.root.public, local, role)
			// Opening Bolt may update backend metadata. From this point, the
			// entire surviving Wallet file and its accounting remain unchanged.
			archive.unchanged(t, func() {
				retained, found := try.To2(w.ReadEstablishedPWHistoryV2())
				assert.That(found)
				assert.DeepEqual(retained, original)
				assert.Equal(retained.RecoveryStatus(), wallet.RecoveryUnconfirmed)

				replacement := newVault(t)
				assert.ThatNot(bytes.Equal(replacement.lease.secret,
					archive.lease.secret))
				assert.ThatNot(bytes.Equal(replacement.lease.secret,
					source.lease.secret))
				before := replacement.lease.remaining.Load()
				try.To(reconstructHistory(replacement.vault, f.root.public,
					local, retained))
				assert.Equal(before-replacement.lease.remaining.Load(), int64(2))
				// Caller-owned input can be discarded after the transaction.
				retained.AcceptedRecord[0] ^= 1
				retained.Companion[0] ^= 1
				replacement.reopen(t)
				assertInactiveHistory(t, replacement.vault, f.root.public,
					local, original)
				companion := invitationKey
				if role == wallet.Requester {
					companion = attemptKey
				} else {
					row, exists := try.To2(ReadInvitation(replacement.vault,
						f.root.public, local))
					assert.That(exists)
					assert.Equal(row.State, InvitationConsumed)
				}
				assert.DeepEqual(outgoingTestState(t, replacement.vault),
					map[string]map[string][]byte{"root": {
						acceptedKey: original.AcceptedRecord,
						companion:   original.Companion,
					}})
				replacement.unchanged(t, func() {
					assert.Equal(reconstructHistory(replacement.vault,
						f.root.public, local, original), ErrEstablishment)
				})
				replacement.reopen(t)
				assertInactiveHistory(t, replacement.vault, f.root.public,
					local, original)
				again, _ := try.To2(w.ReadEstablishedPWHistoryV2())
				assert.DeepEqual(again, original)
				assertArchiveOnly(t, archive.vault, again)
			})
		})
	}
}

func TestReconstructHistoryRejectsEvidenceV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newFirstUseV2(t)
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		_, local := historySource(f.requesterFixture, role)
		original := captureHistory(t, f.requesterFixture, role)
		for _, mode := range []string{"empty", "oversized", "malformed",
			"noncanonical", "role", "legacy", "companion missing",
			"companion malformed", "companion mismatch", "companion active",
			"companion canonical", "request signature", "response signature",
			"request purpose", "request canonical", "response canonical",
			"response purpose", "response signer", "request digest",
			"signed result mismatch", "signed contact swap", "root pin",
			"local pin", "missing root", "missing local", "other role"} {
			t.Run(fmt.Sprint(role, "/", mode), func(t *testing.T) {
				defer assert.PushTester(t)()
				h := changedArchive(t, f.requesterFixture, original, mode)
				root, pin := f.root.public, local
				switch mode {
				case "root pin":
					root = local
				case "local pin":
					pin = f.root.public
				case "missing root":
					root = nil
				case "missing local":
					pin = nil
				case "other role":
					h.Role = wallet.Requester + wallet.Target - role
				}
				destination := newVault(t)
				for range 2 {
					destination.unchanged(t, func() {
						assert.Error(reconstructHistory(destination.vault,
							root, pin, h))
					})
					assert.Equal(len(outgoingTestState(t, destination.vault)["root"]), 0)
					destination.reopen(t)
				}
			})
		}
	}
}

func TestReconstructHistoryOccupiedSlotsV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newFirstUseV2(t)
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		_, local := historySource(f.requesterFixture, role)
		h := captureHistory(t, f.requesterFixture, role)
		// Independent list of the current logical record names: catch omissions
		// from the production slot checks, including orphan message receipts.
		for _, name := range []string{"local-pw-attempt-v1",
			"local-pw-invitation-v1", "local-pw-accepted-v1", "local-pw-held-v1",
			"local-pw-first-use-v1", "local-pw-use-seen-v1",
			"local-pw-message-outgoing-v1", "local-pw-message-envelope-v1",
			"local-pw-message-sent-v1", "local-pw-message-inbox-v1",
			"local-pw-message-ack-v1"} {
			for _, kind := range []string{"empty", "corrupt", "namespace"} {
				t.Run(fmt.Sprint(role, "/", name, "/", kind), func(t *testing.T) {
					defer assert.PushTester(t)()
					destination := newVault(t)
					try.To(destination.vault.Update(func(tx storage.WriteTx) error {
						if kind == "namespace" {
							_, err := tx.EnsureChild([]byte(name))
							return err
						}
						var raw []byte
						if kind == "corrupt" {
							raw = []byte{0xff}
						}
						return tx.Put([]byte(name), raw)
					}))
					for range 2 {
						destination.unchanged(t, func() {
							err := reconstructHistory(destination.vault,
								f.root.public, local, h)
							if kind == "namespace" {
								assert.ErrorIs(err, storage.ErrConflict)
							} else {
								assert.Equal(err, ErrEstablishment)
							}
						})
						destination.reopen(t)
					}
				})
			}
		}
	}
}

func TestReconstructHistoryLegacyV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newRequester(t, true)
			try.To1(f.receive(f.response(t))) // Genuine signed v1 evidence.
			source, local := historySource(f, role)
			legacy := wallet.EstablishedPWHistoryV2{Role: role}
			try.To(source.vault.View(func(tx storage.ReadTx) (err error) {
				defer err2.Handle(&err, nil)
				legacy.AcceptedRecord, _ = try.To2(tx.Get([]byte(acceptedKey)))
				name := invitationKey
				if role == wallet.Requester {
					name = attemptKey
				}
				legacy.Companion, _ = try.To2(tx.Get([]byte(name)))
				return nil
			}))
			destination := newVault(t)
			for range 2 {
				destination.unchanged(t, func() {
					assert.Equal(reconstructHistory(destination.vault,
						f.root.public, local, legacy), ErrEstablishment)
				})
				destination.reopen(t)
			}
			// Valid v2 evidence also cannot replace a genuine occupied v1 slot.
			v2 := newFirstUseV2(t)
			_, v2local := historySource(v2.requesterFixture, role)
			h := captureHistory(t, v2.requesterFixture, role)
			for range 2 {
				source.unchanged(t, func() {
					assert.Equal(reconstructHistory(source.vault, v2.root.public,
						v2local, h), ErrEstablishment)
				})
				source.reopen(t)
			}
		})
	}
}

func TestReconstructHistoryPartialAndPendingV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newFirstUseV2(t)
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		_, local := historySource(f.requesterFixture, role)
		h := captureHistory(t, f.requesterFixture, role)
		companion := invitationKey
		if role == wallet.Requester {
			companion = attemptKey
		}
		// Real canonical rows, independently orphaned: neither an exact saved
		// attempt nor accepted evidence makes an occupied slot installable.
		for name, raw := range map[string][]byte{
			acceptedKey: h.AcceptedRecord, companion: h.Companion,
		} {
			t.Run(fmt.Sprint(role, "/", name), func(t *testing.T) {
				defer assert.PushTester(t)()
				destination := newVault(t)
				try.To(destination.vault.Update(func(tx storage.WriteTx) error {
					return tx.Put([]byte(name), raw)
				}))
				for range 2 {
					destination.unchanged(t, func() {
						assert.Equal(reconstructHistory(destination.vault,
							f.root.public, local, h), ErrEstablishment)
					})
					assert.DeepEqual(outgoingTestState(t, destination.vault)["root"],
						map[string][]byte{name: raw})
					destination.reopen(t)
				}
			})
		}
		// Independently issued Active invitation, without any accepted record.
		destination := newVault(t)
		try.To1(issueInvitation(destination.vault, f.root.public, local, nil,
			f.now))
		for range 2 {
			destination.unchanged(t, func() {
				assert.Equal(reconstructHistory(destination.vault, f.root.public,
					local, h), ErrEstablishment)
			})
			destination.reopen(t)
		}
	}
}

func TestReconstructHistoryRollbackV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newFirstUseV2(t)
			_, local := historySource(f.requesterFixture, role)
			h := captureHistory(t, f.requesterFixture, role)
			destination := newVault(t)
			destination.lease.remaining.Store(1) // First Put seals; second fails.
			before := try.To1(os.ReadFile(destination.path))
			assert.ErrorIs(reconstructHistory(destination.vault, f.root.public,
				local, h), storage.ErrKeyUsageExhausted)
			assert.Equal(destination.lease.remaining.Load(), int64(0))
			assert.DeepEqual(try.To1(os.ReadFile(destination.path)), before)
			assert.Equal(len(outgoingTestState(t, destination.vault)["root"]), 0)
			destination.reopen(t)
			assert.Equal(destination.lease.remaining.Load(), int64(0))
			destination.unchanged(t, func() {
				assert.ErrorIs(reconstructHistory(destination.vault,
					f.root.public, local, h), storage.ErrKeyUsageExhausted)
			})
			assert.Equal(len(outgoingTestState(t, destination.vault)["root"]), 0)
			try.To(destination.db.Close())
			assert.ErrorIs(reconstructHistory(destination.vault, f.root.public,
				local, h), storage.ErrClosed)
		})
	}
}

// Set up independent local prerequisites only in a disposable guard fixture.
// Introduction verification and device bootstrap are explicit fresh actions.
// As in newRequester, the exact public ad is fixture-supplied; this is neither
// online verification nor authority restored from Wallet history. Production
// reconstruction never calls this setup or writes any of these records.
func reconstructionPrerequisites(t *testing.T, v *storage.Vault,
	f *requesterFixture, role wallet.Role,
) {
	t.Helper()
	defer assert.PushTester(t)()
	base := intro.New(key.Info{Public: f.root.public})
	for _, subject := range []savedSigner{f.local, f.peer} {
		savePath(t, v, f.root.public,
			base.Introduce(f.root.handle, key.Info{Public: subject.public}),
			subject)
	}
	try.To1(onboarding.VerifyReceived(v, f.root.public))
	local := f.local
	if role == wallet.Requester {
		local = f.peer
	}
	try.To1(device.BootstrapLocal(v, f.root.public, local.public, local.handle))
	if role == wallet.Target {
		putRecord(t, v, "local-current-ad-v1", []byte("slot-1"),
			f.request.Payload.Ad)
		return
	}
	try.To1(ads.ReceiveClaim(v, f.root.public, f.local.public,
		f.request.Payload.Ad))
	try.To(v.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		claims := []any{uint8(1), []any{[]any{
			f.local.public, f.request.Payload.Ad,
		}}}
		return tx.Put([]byte("verified-ad-claims-v1"),
			try.To1(wire.Marshal(claims)))
	}))
}

func TestReconstructHistoryCannotResurrectAuthorityV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			receiver := 0
			if role == wallet.Requester {
				receiver = 1
			}
			f, n, traffic := incomingTestV2(t, receiver, "old fixture traffic")
			runtime := f.messageRuntime(n)
			assert.That(try.To1(AdmitIncomingEnvelopeV2(n.own.vault,
				f.root.public, n.local, n.signer, runtime, traffic)))
			oldUse := useRecordV2(t, f)
			original := captureHistory(t, f.requesterFixture, role)
			record := try.To1(decodeHistoryRecord(original.AcceptedRecord))
			request := try.To1(decodeEstablishmentV2(record.Request,
				f.root.public, f.local.public))
			payload := acceptedPayloadV2(request.Payload, record.Request)
			digest := key.HashTagged(AcceptedPurposeV2,
				try.To1(wire.Marshal(payload)))
			forbiddenSignatures := 0
			signer := &probeSigner{Handle: n.signer}
			signer.sign = func(data []byte) ([]byte, error) {
				if bytes.Equal(data, digest[:]) {
					forbiddenSignatures++
					return nil, ErrEstablishment
				}
				return signer.Handle.Sign(data) // Existing discarded probes only.
			}
			archive := newVault(t)
			w := historyWallet(t, archive.vault, f.root.public, n.local, role)
			try.To(w.PreserveEstablishedPWHistoryV2(original))
			destination := newVault(t)
			reconstructionPrerequisites(t, destination.vault,
				f.requesterFixture, role)
			before := outgoingTestState(t, destination.vault)
			archive.unchanged(t, func() {
				retained, found := try.To2(w.ReadEstablishedPWHistoryV2())
				assert.That(found)
				try.To(reconstructHistory(destination.vault, f.root.public,
					n.local, retained))
			})
			assert.Equal(signer.signCalls.Load(), int64(0))
			companion := invitationKey
			if role == wallet.Requester {
				companion = attemptKey
			}
			before["root"][acceptedKey] = original.AcceptedRecord
			before["root"][companion] = original.Companion
			assert.DeepEqual(outgoingTestState(t, destination.vault), before)

			// These checks prove that missing device/ad/Known prerequisites do
			// not mask the holding and session gates in the following calls.
			state := try.To1(device.InspectLocal(destination.vault,
				f.root.public, n.local, localSigner{signer}))
			assert.That(state.Authorized && state.Usable)
			try.To(destination.vault.View(func(tx storage.ReadTx) error {
				return contactGuardsV2(tx, request.Payload,
					role == wallet.Requester)
			}))
			for range 2 {
				destination.unchanged(t, func() {
					assertInactiveHistory(t, destination.vault, f.root.public,
						n.local, original)
					usable := BobUsableContactV2
					if role == wallet.Requester {
						usable = RequesterUsableContactV2
					}
					assert.Equal(try.To1(usable(destination.vault, f.root.public,
						n.local, signer, runtime)), "")
					if role == wallet.Requester {
						// Existing exact replay legitimately returns false, nil.
						assert.ThatNot(try.To1(ReceiveAcceptanceV2(destination.vault,
							f.root.public, n.local, signer, record.Response)))
					} else {
						_, err := BobReplyV2(destination.vault, f.root.public,
							n.local, signer, establishmentEndpoint, record.Request)
						assert.Equal(err, ErrEstablishment)
						calls := signer.signCalls.Load()
						assert.Equal(bobAcceptV2(destination.vault, f.root.public,
							n.local, signer, establishmentEndpoint, record.Request,
							f.useClock), ErrEstablishment)
						// A genuinely signed new attempt cannot redeem Consumed.
						other := request.Payload
						other.AttemptID = bytes.Repeat([]byte{9}, 32)
						otherRaw := signEstablishmentV2(t, other, f.peer.handle,
							EstablishPurposeV2)
						assert.Equal(bobAcceptV2(destination.vault, f.root.public,
							n.local, signer, establishmentEndpoint, otherRaw,
							f.useClock), ErrEstablishment)
						assert.Equal(signer.signCalls.Load(), calls)
						assert.ThatNot(try.To1(RevokeInvitation(destination.vault,
							f.root.public, n.local, request.Payload.InvitationID)))
						_, err = issueInvitation(destination.vault, f.root.public,
							n.local, f.peer.public, f.now)
						assert.Equal(err, ErrInvitationIssued)
					}
					calls := signer.signCalls.Load()
					if role == wallet.Requester {
						_, err := saveFirstUseV2(destination.vault, f.root.public,
							n.local, signer, runtime, f.useClock)
						assert.Equal(err, ErrFirstUse)
						ready, err := receiveFirstUseV2(destination.vault,
							f.root.public, n.local, signer, runtime,
							oldUse.Response, f.useClock)
						assert.Equal(err, ErrFirstUse)
						assert.ThatNot(ready)
					} else {
						_, err := bobFirstUseV2(destination.vault, f.root.public,
							n.local, signer, runtime, oldUse.Request, f.useClock)
						assert.Equal(err, ErrFirstUse)
					}
					_, err := CreateOutgoingV2(destination.vault, f.root.public,
						n.local, signer, runtime, "new fixture traffic")
					assert.Equal(err, errOutgoing)
					_, err = PrepareOutgoingEnvelopeV2(destination.vault,
						f.root.public, n.local, signer, runtime)
					assert.Equal(err, errMessageEnvelope)
					saved, err := AdmitIncomingEnvelopeV2(destination.vault,
						f.root.public, n.local, signer, runtime, traffic)
					assert.Equal(err, errIncoming)
					assert.ThatNot(saved)
					_, err = IssueMessageReceiptV2(destination.vault, f.root.public,
						n.local, signer, runtime, traffic)
					assert.Equal(err, errMessageReceipt)
					assert.Equal(signer.signCalls.Load(), calls)
					assert.Equal(forbiddenSignatures, 0)
					assert.DeepEqual(outgoingTestState(t, destination.vault), before)
				})
				destination.reopen(t)
			}
		})
	}
}
