package pw

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

func historyWallet(t *testing.T, v *storage.Vault, root, local key.Public,
	role wallet.Role,
) *wallet.Wallet {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(wallet.New(root, local, role, try.To1(vaultstore.New(v)),
		HistoryVerifierV2{}))
}

func historySource(f *requesterFixture, role wallet.Role,
) (*vaultFixture, key.Public) {
	if role == wallet.Requester {
		return &f.alice, f.peer.public
	}
	return &f.f, f.local.public
}

func captureHistory(t *testing.T, f *requesterFixture, role wallet.Role,
) wallet.EstablishedPWHistoryV2 {
	t.Helper()
	defer assert.PushTester(t)()
	source, local := historySource(f, role)
	return try.To1(CaptureEstablishedPWHistoryV2(source.vault,
		f.root.public, local, role))
}

func assertArchiveOnly(t *testing.T, v *storage.Vault,
	history wallet.EstablishedPWHistoryV2,
) {
	t.Helper()
	defer assert.PushTester(t)()
	assert.Equal(history.RecoveryStatus(), wallet.RecoveryUnconfirmed)
	try.To(v.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		rootRecords := 0
		try.To(tx.Each(func(_, _ []byte) error {
			rootRecords++
			return nil
		}))
		assert.Equal(rootRecords, 0) // No attempt, holding, policy or use rows.
		for _, name := range []string{knownNS, receivedNS, authNS} {
			assert.ThatNot(try.To1(tx.HasChild([]byte(name))))
		}
		ns := try.To1(tx.Child([]byte("wallet-established-pw-history-v2")))
		count := 0
		try.To(ns.Each(func(k, raw []byte) (err error) {
			defer err2.Handle(&err, nil)
			count++
			assert.Equal(string(k), "history")
			expected := try.To1(wire.Marshal([]any{uint8(1), history.Role,
				history.AcceptedRecord, history.Companion}))
			assert.DeepEqual(raw, expected)
			return nil
		}))
		assert.Equal(count, 1)
		return nil
	}))
}

func TestWalletHistorySurvivesOriginalNodes(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newRequester(t, true)
			// Bob committed, Alice is still pending.
			response := f.responseV2(t)
			f.alice.unchanged(t, func() {
				got, err := CaptureEstablishedPWHistoryV2(f.alice.vault,
					f.root.public, f.peer.public, wallet.Requester)
				assert.Error(err)
				assert.DeepEqual(got, wallet.EstablishedPWHistoryV2{})
			})
			if role == wallet.Requester {
				assert.That(try.To1(f.receiveV2(response)))
			}
			source, local := historySource(f, role)
			rootPin, localPin := bytes.Clone(f.root.public), bytes.Clone(local)
			destination := newVault(t) // Fresh random key; independent DB file.
			assert.That(destination.path != f.f.path &&
				destination.path != f.alice.path)
			assert.ThatNot(bytes.Equal(destination.lease.secret,
				source.lease.secret))
			w := historyWallet(t, destination.vault, rootPin, localPin, role)
			missing, found := try.To2(w.ReadEstablishedPWHistoryV2())
			assert.ThatNot(found)
			assert.DeepEqual(missing, wallet.EstablishedPWHistoryV2{})
			// Construction owns its pins, independently of candidate contents.
			rootPin[0] ^= 1
			localPin[0] ^= 1
			calls := f.signer.signCalls.Load()
			var original wallet.EstablishedPWHistoryV2
			f.f.unchanged(t, func() {
				f.alice.unchanged(t, func() {
					original = captureHistory(t, f, role)
					assert.Equal(original.Role, role)
					var record acceptedRecord
					try.To(wire.UnmarshalCanonical(&record,
						original.AcceptedRecord))
					assert.DeepEqual(record.Response, response)
					p := try.To1(decodeEstablishmentV2(record.Request,
						f.root.public, f.local.public)).Payload
					assert.Equal(p.RequesterContact, aliceServiceOrigin)
					assert.Equal(p.TargetContact, "http://127.0.0.1:12345")
					assert.DeepEqual(p.Requester, f.peer.public)
					assert.DeepEqual(p.Target, f.local.public)
					if role == wallet.Requester {
						rows := requesterRecords(t, source.vault)
						assert.DeepEqual(original.AcceptedRecord, rows[1])
						assert.DeepEqual(original.Companion, rows[0])
					} else {
						_, accepted, _ := f.records(t)
						assert.DeepEqual(original.AcceptedRecord, accepted)
						try.To(source.vault.View(func(tx storage.ReadTx) (err error) {
							defer err2.Handle(&err, nil)
							invitation, found := try.To2(tx.Get([]byte(invitationKey)))
							assert.That(found)
							assert.That(bytes.Equal(original.Companion, invitation))
							return nil
						}))
						row := try.To1(decodeInvitation(original.Companion,
							f.root.public, f.local.public))
						assert.Equal(row.State, InvitationConsumed)
					}
					input := original.Clone()
					try.To(w.PreserveEstablishedPWHistoryV2(input))
					input.AcceptedRecord[0] ^= 1
					input.Companion[0] ^= 1
					assert.DeepEqual(captureHistory(t, f, role), original)
				})
			})
			assert.Equal(f.signer.signCalls.Load(), calls)
			assertArchiveOnly(t, destination.vault, original)

			try.To(f.f.db.Close())
			try.To(f.alice.db.Close())
			try.To(os.Remove(f.f.path))
			try.To(os.Remove(f.alice.path))
			_, err := os.Stat(source.path)
			assert.ErrorIs(err, os.ErrNotExist)
			remaining := destination.lease.remaining.Load()
			destination.reopen(t) // Same Wallet provider/keys and spent budget.
			assert.Equal(destination.lease.remaining.Load(), remaining)
			w = historyWallet(t, destination.vault, f.root.public, local, role)
			destination.unchanged(t, func() {
				got, exists := try.To2(w.ReadEstablishedPWHistoryV2())
				assert.That(exists)
				assert.DeepEqual(got, original)
				assert.Equal(got.RecoveryStatus(), wallet.RecoveryUnconfirmed)
				got.AcceptedRecord[0] ^= 1
				got.Companion[0] ^= 1
				again, _ := try.To2(w.ReadEstablishedPWHistoryV2())
				assert.DeepEqual(again, original)
			})
			assertArchiveOnly(t, destination.vault, original)
		})
	}
}

func TestCaptureHistoryRejectsUnestablishedAndLegacy(t *testing.T) {
	for _, mode := range []string{"missing", "pending", "legacy"} {
		for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
			t.Run(fmt.Sprint(mode, role), func(t *testing.T) {
				defer assert.PushTester(t)()
				f := newRequester(t, false)
				if mode == "pending" {
					try.To1(f.saveV2(aliceServiceOrigin))
				} else if mode == "legacy" {
					try.To1(f.receive(f.response(t)))
				}
				source, local := historySource(f, role)
				source.unchanged(t, func() {
					got, err := CaptureEstablishedPWHistoryV2(source.vault,
						f.root.public, local, role)
					assert.Error(err)
					assert.DeepEqual(got, wallet.EstablishedPWHistoryV2{})
				})
				if mode == "legacy" {
					var legacy wallet.EstablishedPWHistoryV2
					try.To(source.vault.View(func(tx storage.ReadTx) (err error) {
						defer err2.Handle(&err, nil)
						legacy.Role = role
						legacy.AcceptedRecord, _ = try.To2(tx.Get([]byte(acceptedKey)))
						name := invitationKey
						if role == wallet.Requester {
							name = attemptKey
						}
						legacy.Companion, _ = try.To2(tx.Get([]byte(name)))
						return nil
					}))
					destination := newVault(t)
					w := historyWallet(t, destination.vault,
						f.root.public, local, role)
					destination.unchanged(t, func() {
						assert.ErrorIs(w.PreserveEstablishedPWHistoryV2(legacy),
							wallet.ErrInvalidHistory)
					})
				}
			})
		}
	}
}

func TestCaptureHistoryRejectsCorruptLocalCommit(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		for _, mode := range []string{"history absent", "history malformed",
			"history noncanonical", "history version", "request signature",
			"response signature", "request canonical", "request contact",
			"request target", "request ad", "role", "attempt", "invitation"} {
			t.Run(fmt.Sprint(role, mode), func(t *testing.T) {
				defer assert.PushTester(t)()
				f := newRequester(t, false)
				try.To1(f.receiveV2(f.responseV2(t)))
				source, local := historySource(f, role)
				try.To(source.vault.Update(func(tx storage.WriteTx) error {
					return corruptContactHistoryV2(tx, local,
						role == wallet.Requester, mode)
				}))
				f.f.unchanged(t, func() {
					f.alice.unchanged(t, func() {
						got, err := CaptureEstablishedPWHistoryV2(source.vault,
							f.root.public, local, role)
						assert.Error(err)
						assert.DeepEqual(got, wallet.EstablishedPWHistoryV2{})
					})
				})
			})
		}
	}
}

func TestWalletHistoryRejectsWrongPinsAndRole(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, false)
	try.To1(f.receiveV2(f.responseV2(t)))
	wrong := newSigner(t).public
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		source, local := historySource(f, role)
		history := captureHistory(t, f, role)
		for _, pins := range [][2]key.Public{
			{wrong, local}, {f.root.public, wrong},
			{f.root.public, {0xff}}, {{0xff}, local},
		} {
			source.unchanged(t, func() {
				_, err := CaptureEstablishedPWHistoryV2(source.vault,
					pins[0], pins[1], role)
				assert.Error(err)
			})
			destination := newVault(t)
			w := historyWallet(t, destination.vault, pins[0], pins[1], role)
			destination.unchanged(t, func() {
				assert.ErrorIs(w.PreserveEstablishedPWHistoryV2(history),
					wallet.ErrInvalidHistory)
			})
			valid := historyWallet(t, destination.vault,
				f.root.public, local, role)
			try.To(valid.PreserveEstablishedPWHistoryV2(history))
			got, found, err := w.ReadEstablishedPWHistoryV2()
			assert.ErrorIs(err, wallet.ErrCorruptHistory)
			assert.ThatNot(found)
			assert.DeepEqual(got, wallet.EstablishedPWHistoryV2{})
		}
		otherRole := wallet.Requester
		if role == wallet.Requester {
			otherRole = wallet.Target
		}
		_, err := CaptureEstablishedPWHistoryV2(source.vault,
			f.root.public, local, otherRole)
		assert.Error(err)
		destination := newVault(t)
		w := historyWallet(t, destination.vault,
			f.root.public, local, otherRole)
		assert.ErrorIs(w.PreserveEstablishedPWHistoryV2(history),
			wallet.ErrInvalidHistory)
		history.Role = otherRole
		assert.ErrorIs(w.PreserveEstablishedPWHistoryV2(history),
			wallet.ErrInvalidHistory)
	}
	_, err := CaptureEstablishedPWHistoryV2(nil, f.root.public,
		f.local.public, wallet.Target)
	assert.Error(err)
}

// Every mutation starts with genuine committed evidence. Re-signing selected
// mutations distinguishes cryptographic binding failures from bad signatures.
func changedArchive(t *testing.T, f *requesterFixture,
	original wallet.EstablishedPWHistoryV2, mode string,
) wallet.EstablishedPWHistoryV2 {
	t.Helper()
	defer assert.PushTester(t)()
	h := original.Clone()
	var record acceptedRecord
	try.To(wire.UnmarshalCanonical(&record, h.AcceptedRecord))
	var request SignedEstablishmentV2
	try.To(wire.UnmarshalCanonical(&request, record.Request))
	var response SignedAcceptedV2
	try.To(wire.UnmarshalCanonical(&response, record.Response))
	switch mode {
	case "empty":
		h.AcceptedRecord = nil
		return h
	case "oversized":
		h.AcceptedRecord = make([]byte, wallet.MaxAcceptedRecordBytes+1)
		return h
	case "malformed":
		h.AcceptedRecord = []byte{0xff}
		return h
	case "noncanonical":
		h.AcceptedRecord = append([]byte{0x98, 3}, h.AcceptedRecord[1:]...)
		return h
	case "role":
		h.Role = 0
		return h
	case "companion missing":
		h.Companion = nil
		return h
	case "companion malformed":
		h.Companion = []byte{0xff}
		return h
	case "companion mismatch", "companion active", "companion canonical":
		if h.Role == wallet.Requester {
			h.Companion = signEstablishmentV2(t, request.Payload,
				f.peer.handle, EstablishPurposeV2)
			if mode == "companion canonical" {
				h.Companion = append([]byte{0x98, 2}, h.Companion[1:]...)
			}
		} else {
			var row Invitation
			try.To(wire.UnmarshalCanonical(&row, h.Companion))
			if mode == "companion active" {
				row.State = InvitationActive
			} else if mode == "companion mismatch" {
				row.ID[0] ^= 1
			}
			h.Companion = try.To1(wire.Marshal(row))
			if mode == "companion canonical" {
				h.Companion = append([]byte{0x98, 8}, h.Companion[1:]...)
			}
		}
		return h
	case "legacy":
		record.Version = 1
	case "request signature":
		record.Request[len(record.Request)-1] ^= 1
	case "response signature":
		record.Response[len(record.Response)-1] ^= 1
	case "request purpose":
		record.Request = signEstablishmentV2(t, request.Payload,
			f.peer.handle, EstablishPurpose)
	case "request canonical":
		record.Request = append([]byte{0x98, 2}, record.Request[1:]...)
	case "response canonical":
		record.Response = append([]byte{0x98, 2}, record.Response[1:]...)
	case "response purpose":
		record.Response = signAcceptedV2(t, response.Payload,
			f.local.handle, AcceptedPurpose)
	case "response signer":
		record.Response = signAcceptedV2(t, response.Payload,
			f.peer.handle, AcceptedPurposeV2)
	case "request digest":
		// Valid new signature on the same request payload; old digest must fail.
		record.Request = signEstablishmentV2(t, request.Payload,
			f.peer.handle, EstablishPurposeV2)
	case "signed result mismatch":
		response.Payload.Binding.RequesterContact = "http://127.0.0.1:4041"
		record.Response = signAcceptedV2(t, response.Payload,
			f.local.handle, AcceptedPurposeV2)
	case "signed contact swap":
		p := &response.Payload.Binding
		p.RequesterContact, p.TargetContact = p.TargetContact, p.RequesterContact
		record.Response = signAcceptedV2(t, response.Payload,
			f.local.handle, AcceptedPurposeV2)
	case "different valid":
		record.Response = signAcceptedV2(t, response.Payload,
			f.local.handle, AcceptedPurposeV2)
	}
	if h.Role == wallet.Requester {
		h.Companion = bytes.Clone(record.Request)
	}
	h.AcceptedRecord = try.To1(wire.Marshal(record))
	return h
}

func TestWalletHistoryDirectAdmission(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, true)
	try.To1(f.receiveV2(f.responseV2(t)))
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		_, local := historySource(f, role)
		original := captureHistory(t, f, role)
		destination := newVault(t)
		w := historyWallet(t, destination.vault, f.root.public, local, role)
		for _, mode := range []string{"empty", "oversized", "malformed",
			"noncanonical", "role", "legacy", "companion missing",
			"companion malformed", "companion mismatch", "companion active",
			"companion canonical", "request signature", "response signature",
			"request purpose", "request canonical", "response canonical",
			"response purpose", "response signer", "request digest",
			"signed result mismatch", "signed contact swap"} {
			t.Run(fmt.Sprint(role, mode), func(t *testing.T) {
				defer assert.PushTester(t)()
				candidate := changedArchive(t, f, original, mode)
				destination.unchanged(t, func() {
					assert.ErrorIs(w.PreserveEstablishedPWHistoryV2(candidate),
						wallet.ErrInvalidHistory)
					got, found := try.To2(w.ReadEstablishedPWHistoryV2())
					assert.ThatNot(found)
					assert.DeepEqual(got, wallet.EstablishedPWHistoryV2{})
				})
			})
		}
		try.To(w.PreserveEstablishedPWHistoryV2(original))
	}
}

func TestWalletHistoryDuplicateAndAuthenticatedConflict(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, true)
	try.To1(f.receiveV2(f.responseV2(t)))
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		_, local := historySource(f, role)
		original := captureHistory(t, f, role)
		other := changedArchive(t, f, original, "different valid")
		assert.ThatNot(bytes.Equal(original.AcceptedRecord,
			other.AcceptedRecord))
		try.To((HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(
			f.root.public, local, other))
		destination := newVault(t)
		w := historyWallet(t, destination.vault, f.root.public, local, role)
		before := destination.lease.remaining.Load()
		try.To(w.PreserveEstablishedPWHistoryV2(original))
		assert.Equal(destination.lease.remaining.Load(), before-1)
		destination.lease.remaining.Store(0) // Never reset a consumed budget.
		destination.unchanged(t, func() {
			try.To(w.PreserveEstablishedPWHistoryV2(original))
			assert.ErrorIs(w.PreserveEstablishedPWHistoryV2(other),
				wallet.ErrHistoryConflict)
		})
		destination.reopen(t)
		w = historyWallet(t, destination.vault, f.root.public, local, role)
		got, found := try.To2(w.ReadEstablishedPWHistoryV2())
		assert.That(found)
		assert.DeepEqual(got, original)
		assert.Equal(destination.lease.remaining.Load(), int64(0))
	}
}

func TestWalletHistoryConcurrentPublication(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, false)
	try.To1(f.receiveV2(f.responseV2(t)))
	original := captureHistory(t, f, wallet.Requester)
	other := changedArchive(t, f, original, "different valid")
	destination := newVault(t)
	w := historyWallet(t, destination.vault, f.root.public,
		f.peer.public, wallet.Requester)
	before := destination.lease.remaining.Load()
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for _, candidate := range []wallet.EstablishedPWHistoryV2{original, other} {
		workers.Go(func() {
			results <- w.PreserveEstablishedPWHistoryV2(candidate)
		})
	}
	workers.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			assert.ErrorIs(err, wallet.ErrHistoryConflict)
			conflicts++
		}
	}
	assert.Equal(successes, 1)
	assert.Equal(conflicts, 1)
	assert.Equal(destination.lease.remaining.Load(), before-1)
	got, found := try.To2(w.ReadEstablishedPWHistoryV2())
	assert.That(found)
	assert.That(bytes.Equal(got.AcceptedRecord, original.AcceptedRecord) ||
		bytes.Equal(got.AcceptedRecord, other.AcceptedRecord))
}

func TestWalletHistorySealFailurePublishesNothing(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, false)
	try.To1(f.receiveV2(f.responseV2(t)))
	original := captureHistory(t, f, wallet.Requester)
	destination := newVault(t)
	w := historyWallet(t, destination.vault, f.root.public,
		f.peer.public, wallet.Requester)
	destination.lease.remaining.Store(0)
	destination.unchanged(t, func() {
		assert.ErrorIs(w.PreserveEstablishedPWHistoryV2(original),
			storage.ErrKeyUsageExhausted)
	})
	destination.reopen(t)
	w = historyWallet(t, destination.vault, f.root.public,
		f.peer.public, wallet.Requester)
	got, found := try.To2(w.ReadEstablishedPWHistoryV2())
	assert.ThatNot(found)
	assert.DeepEqual(got, wallet.EstablishedPWHistoryV2{})
	try.To(destination.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		assert.ThatNot(try.To1(tx.HasChild(
			[]byte("wallet-established-pw-history-v2"))))
		return nil
	}))
	try.To(destination.db.Close())
	assert.ErrorIs(w.PreserveEstablishedPWHistoryV2(original),
		storage.ErrClosed)
	_, found, err := w.ReadEstablishedPWHistoryV2()
	assert.ErrorIs(err, storage.ErrClosed)
	assert.ThatNot(found)
}

func TestWalletHistoryReadRevalidatesStoredEvidence(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, true)
	try.To1(f.receiveV2(f.responseV2(t)))
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		_, local := historySource(f, role)
		original := captureHistory(t, f, role)
		for _, mode := range []string{"malformed", "noncanonical",
			"request signature", "response signature", "signed result mismatch",
			"companion mismatch", "companion active", "role", "record version",
			"record malformed", "record canonical", "record oversized"} {
			t.Run(fmt.Sprint(role, mode), func(t *testing.T) {
				defer assert.PushTester(t)()
				destination := newVault(t)
				w := historyWallet(t, destination.vault,
					f.root.public, local, role)
				try.To(w.PreserveEstablishedPWHistoryV2(original))
				bad := changedArchive(t, f, original, mode)
				version := uint8(1)
				if mode == "record version" {
					version = 2
				}
				raw := try.To1(wire.Marshal([]any{version, bad.Role,
					bad.AcceptedRecord, bad.Companion}))
				switch mode {
				case "record malformed":
					raw = []byte{0xff}
				case "record canonical":
					raw = append([]byte{0x98, 4}, raw[1:]...)
				case "record oversized":
					raw = make([]byte, 8192)
				}
				// Test-only tamper bypasses domain admission, retaining valid
				// encryption so retrieval must check the evidence itself.
				putRecord(t, destination.vault,
					"wallet-established-pw-history-v2", []byte("history"), raw)
				destination.reopen(t)
				w = historyWallet(t, destination.vault,
					f.root.public, local, role)
				destination.unchanged(t, func() {
					got, found, err := w.ReadEstablishedPWHistoryV2()
					assert.ErrorIs(err, wallet.ErrCorruptHistory)
					assert.ThatNot(found)
					assert.DeepEqual(got, wallet.EstablishedPWHistoryV2{})
				})
			})
		}
	}
}

func TestWalletHistoryNeedsNoCurrentAuthority(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, false)
	try.To1(f.receiveV2(f.responseV2(t)))
	for _, guard := range []string{"known self", "known peer", "device", "deny"} {
		try.To(f.invalidateAliceV2(guard))
		try.To(f.invalidateBobV2(guard))
	}
	f.now = f.now.Add(24 * time.Hour)
	f.signer.signErr = errors.New("signer unavailable")
	calls := f.signer.signCalls.Load()
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		source, local := historySource(f, role)
		try.To1(DeleteHeldLocal(source.vault, f.root.public, local))
		destination := newVault(t)
		w := historyWallet(t, destination.vault, f.root.public, local, role)
		f.f.unchanged(t, func() {
			f.alice.unchanged(t, func() {
				history := captureHistory(t, f, role)
				try.To(w.PreserveEstablishedPWHistoryV2(history))
				got, found := try.To2(w.ReadEstablishedPWHistoryV2())
				assert.That(found)
				assert.DeepEqual(got, history)
				assertArchiveOnly(t, destination.vault, got)
			})
		})
	}
	assert.Equal(f.signer.signCalls.Load(), calls)
}
