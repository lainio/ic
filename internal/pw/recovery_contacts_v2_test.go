package pw

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base32"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/nodeidentity"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"github.com/lainio/ic/wallet/vaultstore"
)

// Disposable structural addresses, with no Tor key generation or service.
func recoveryServiceID(t *testing.T) string {
	t.Helper()
	defer assert.PushTester(t)()
	public := make([]byte, 32)
	try.To1(rand.Read(public))
	sum := sha3.Sum256(append(append([]byte(".onion checksum"), public...), 3))
	raw := append(append(public, sum[:2]...), 3)
	return strings.ToLower(base32.StdEncoding.EncodeToString(raw)) + ".onion"
}

// Signing is deliberately test-only. Production issuance needs a separately
// authorized local operation; the verifier never calls this helper.
func signRecoveryContact(t *testing.T, p RecoveryContactV2,
	signer key.Handle, purpose string,
) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	digest := key.HashTagged(purpose, try.To1(wire.Marshal(p)))
	return try.To1(wire.Marshal(SignedRecoveryContactV2{Payload: p,
		Signature: try.To1(signer.Sign(digest[:]))}))
}

func recoveryContactPair(t *testing.T, f *requesterFixture,
	h wallet.EstablishedPWHistoryV2,
) wallet.RecoveryContactsV2 {
	t.Helper()
	defer assert.PushTester(t)()
	r := try.To1(decodeHistoryRecord(h.AcceptedRecord))
	var request SignedEstablishmentV2
	try.To(wire.UnmarshalCanonical(&request, r.Request))
	p := request.Payload
	digest := key.HashTagged(outgoingHistoryPurposeV2, h.AcceptedRecord)
	declaration := RecoveryContactV2{Version: 1, Root: p.Root,
		Requester: p.Requester, Target: p.Target, AcceptedDigest: digest[:],
		Owner: p.Requester, OwnerRole: wallet.Requester,
		ServiceID: recoveryServiceID(t)}
	alice := signRecoveryContact(t, declaration, f.peer.handle,
		recoveryContactPurposeV2)
	declaration.Owner, declaration.OwnerRole = p.Target, wallet.Target
	declaration.ServiceID = recoveryServiceID(t)
	bob := signRecoveryContact(t, declaration, f.local.handle,
		recoveryContactPurposeV2)
	if h.Role == wallet.Target {
		return wallet.RecoveryContactsV2{OwnDeclaration: bob, PeerDeclaration: alice}
	}
	return wallet.RecoveryContactsV2{OwnDeclaration: alice, PeerDeclaration: bob}
}

func contactArchive(t *testing.T, w *wallet.Wallet, v *storage.Vault,
) *wallet.RecoveryContactArchive {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(w.RecoveryContactsV2(try.To1(vaultstore.New(v)),
		RecoveryContactsVerifierV2{}))
}

// Extend the existing operational-state probe with the three archival scopes.
func recoveryContactWalletState(t *testing.T, v *storage.Vault,
) map[string]map[string][]byte {
	t.Helper()
	defer assert.PushTester(t)()
	state := outgoingTestState(t, v)
	try.To(v.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		for _, name := range []string{"wallet-established-pw-history-v2",
			"wallet-identity-material-v1", "wallet-recovery-contacts-v1"} {
			if !try.To1(tx.HasChild([]byte(name))) {
				continue
			}
			state[name] = make(map[string][]byte)
			ns := try.To1(tx.Child([]byte(name)))
			try.To(ns.Each(func(k, raw []byte) error {
				state[name][string(k)] = bytes.Clone(raw)
				return nil
			}))
		}
		return nil
	}))
	return state
}

type contactLossEvidence struct {
	root, local key.Public
	history     wallet.EstablishedPWHistoryV2
	contacts    wallet.RecoveryContactsV2
	identity    wallet.IdentityMaterial
}

func preserveBeforeContactLoss(t *testing.T, archives [2]vaultFixture,
) [2]contactLossEvidence {
	t.Helper()
	defer assert.PushTester(t)()
	f := newRequester(t, true)
	try.To1(f.receiveV2(f.responseV2(t)))
	// This archival prerequisite needs no historical first use.
	assert.DeepEqual(useRecords(t, f.alice.vault), [2][]byte{})
	assert.DeepEqual(useRecords(t, f.f.vault), [2][]byte{})
	aliceHistory := captureHistory(t, f, wallet.Requester)
	pair := recoveryContactPair(t, f, aliceHistory)
	var evidence [2]contactLossEvidence
	for i, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		source, local := historySource(f, role)
		assert.ThatNot(bytes.Equal(source.lease.secret, archives[i].lease.secret))
		e := contactLossEvidence{root: bytes.Clone(f.root.public),
			local: bytes.Clone(local), history: captureHistory(t, f, role),
			contacts: pair.Clone()}
		if role == wallet.Target {
			e.contacts.OwnDeclaration, e.contacts.PeerDeclaration =
				e.contacts.PeerDeclaration, e.contacts.OwnDeclaration
		}
		w := historyWallet(t, archives[i].vault, e.root, e.local, role)
		a := contactArchive(t, w, archives[i].vault)
		identity := f.peer
		if role == wallet.Target {
			identity = f.local
		}
		unlock := try.To1(os.ReadFile(identity.unlock))
		e.identity.WrappedRecord = try.To1(nodeidentity.ReadRecoveryMaterial(
			filepath.Join(identity.dir, "identity.json"), unlock, local))
		identityArchive := try.To1(w.IdentityMaterial(
			try.To1(vaultstore.New(archives[i].vault)),
			identityRecoveryVerifier{unlock}))
		archives[1-i].unchanged(t, func() {
			f.f.unchanged(t, func() {
				f.alice.unchanged(t, func() {
					try.To(w.PreserveEstablishedPWHistoryV2(e.history))
					try.To(identityArchive.PreserveIdentityMaterial(e.identity))
					before := recoveryContactWalletState(t, archives[i].vault)
					input := e.contacts.Clone()
					try.To(a.PreserveRecoveryContactsV2(input))
					clear(input.OwnDeclaration)
					clear(input.PeerDeclaration)
					after := recoveryContactWalletState(t, archives[i].vault)
					delete(after, "wallet-recovery-contacts-v1")
					assert.DeepEqual(after, before)
				})
			})
		})
		clear(unlock)
		// Valid signed replacement is a conflict, even at generation 0.
		other := recoveryContactPair(t, f, e.history)
		archives[i].unchanged(t, func() {
			try.To(a.PreserveRecoveryContactsV2(e.contacts))
			assert.Equal(a.PreserveRecoveryContactsV2(other),
				wallet.ErrRecoveryContactsConflict)
		})
		evidence[i] = e
	}
	assert.DeepEqual(evidence[0].history.AcceptedRecord,
		evidence[1].history.AcceptedRecord)
	assert.ThatNot(bytes.Equal(archives[0].lease.secret, archives[1].lease.secret))
	for _, source := range []*vaultFixture{&f.alice, &f.f} {
		try.To(source.db.Close())
		try.To(os.Remove(source.path))
		_, err := os.Stat(source.path)
		assert.ErrorIs(err, os.ErrNotExist)
		clear(source.lease.secret)
	}
	f.peer.handle, f.local.handle, f.signer.Handle = nil, nil, nil
	return evidence // No Node, signer, wrapping key or peer Wallet is returned.
}

func TestRecoveryContactsSurviveBothNodesV2(t *testing.T) {
	defer assert.PushTester(t)()
	archives := [2]vaultFixture{newVault(t), newVault(t)}
	evidence := preserveBeforeContactLoss(t, archives)
	for i := range archives {
		archive, e := &archives[i], evidence[i]
		provider, remaining := archive.lease, archive.lease.remaining.Load()
		archive.reopen(t)
		assert.Equal(archive.lease, provider)
		assert.Equal(archive.lease.remaining.Load(), remaining)
		w := historyWallet(t, archive.vault, e.root, e.local, e.history.Role)
		a := contactArchive(t, w, archive.vault)
		archive.lease.remaining.Store(0)
		archive.unchanged(t, func() {
			try.To(a.PreserveRecoveryContactsV2(e.contacts))
			got, found := try.To2(a.ReadRecoveryContactsV2())
			assert.That(found)
			assert.DeepEqual(got, e.contacts)
			assert.Equal(got.RecoveryStatus(), wallet.RecoveryUnconfirmed)
			var own, peer SignedRecoveryContactV2
			try.To(wire.UnmarshalCanonical(&own, got.OwnDeclaration))
			try.To(wire.UnmarshalCanonical(&peer, got.PeerDeclaration))
			assert.DeepEqual(own.Payload.Owner, e.local)
			assert.Equal(own.Payload.OwnerRole, e.history.Role)
			assert.ThatNot(bytes.Equal(peer.Payload.Owner, e.local))
			assert.Equal(own.Payload.Generation, uint64(0))
			assert.Equal(peer.Payload.Generation, uint64(0))
			clear(got.OwnDeclaration)
			clear(got.PeerDeclaration)
			again, _ := try.To2(a.ReadRecoveryContactsV2())
			assert.DeepEqual(again, e.contacts)
			history, found := try.To2(w.ReadEstablishedPWHistoryV2())
			assert.That(found)
			assert.DeepEqual(history, e.history)
			r := try.To1(decodeHistoryRecord(history.AcceptedRecord))
			var request SignedEstablishmentV2
			try.To(wire.UnmarshalCanonical(&request, r.Request))
			assert.Equal(request.Payload.RequesterContact, aliceServiceOrigin)
			assert.Equal(request.Payload.TargetContact, "http://127.0.0.1:12345")
			identity, found := try.To2(try.To1(vaultstore.New(archive.vault)).
				ReadIdentityMaterial())
			assert.That(found)
			assert.DeepEqual(identity, e.identity)
			assertArchiveOnly(t, archive.vault, history)
			// No known operational namespace or root service/session rows.
			state := recoveryContactWalletState(t, archive.vault)
			assert.Equal(len(state), 4) // root and the three archival namespaces.
			assert.Equal(len(state["root"]), 0)
			assert.Equal(len(state["wallet-recovery-contacts-v1"]), 1)
		})
	}
}

func TestRecoveryContactsRejectV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, false)
	try.To1(f.receiveV2(f.responseV2(t)))
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		_, local := historySource(f, role)
		h := captureHistory(t, f, role)
		good := recoveryContactPair(t, f, h)
		archive := newVault(t)
		w := historyWallet(t, archive.vault, f.root.public, local, role)
		a := contactArchive(t, w, archive.vault)
		archive.unchanged(t, func() {
			assert.Equal(a.PreserveRecoveryContactsV2(good),
				wallet.ErrInvalidRecoveryContacts) // No locally retained history.
		})
		try.To(w.PreserveEstablishedPWHistoryV2(h))
		for _, own := range []bool{true, false} {
			for _, mode := range []string{"missing", "malformed", "oversized",
				"truncated", "noncanonical", "trailing", "tag", "version",
				"root", "requester", "target", "owner", "role", "generation",
				"digest", "address", "checksum", "signature", "no signature",
				"oversized signature", "wrong signer", "purpose"} {
				t.Run(mode+"/"+string(rune('0'+role))+"/"+
					map[bool]string{true: "own", false: "peer"}[own],
					func(t *testing.T) {
						defer assert.PushTester(t)()
						bad := good.Clone()
						raw := &bad.PeerDeclaration
						if own {
							raw = &bad.OwnDeclaration
						}
						*raw = changedRecoveryContact(t, f, *raw, mode)
						archive.unchanged(t, func() {
							assert.Equal(a.PreserveRecoveryContactsV2(bad),
								wallet.ErrInvalidRecoveryContacts)
						})
					})
			}
		}
		verifier := RecoveryContactsVerifierV2{}
		assert.Equal(verifier.VerifyRecoveryContactsV2(f.local.public, local,
			role, h, good), wallet.ErrInvalidRecoveryContacts)
		assert.Equal(verifier.VerifyRecoveryContactsV2(f.root.public, f.root.public,
			role, h, good), wallet.ErrInvalidRecoveryContacts)
		assert.Equal(verifier.VerifyRecoveryContactsV2(f.root.public, local,
			0, h, good), wallet.ErrInvalidRecoveryContacts)
		swapped := wallet.RecoveryContactsV2{OwnDeclaration: good.PeerDeclaration,
			PeerDeclaration: good.OwnDeclaration}
		assert.Equal(a.PreserveRecoveryContactsV2(swapped),
			wallet.ErrInvalidRecoveryContacts)
		// Real history authentication must reject a damaged companion as well.
		badHistory := h.Clone()
		badHistory.Companion[0] ^= 1
		assert.Equal(verifier.VerifyRecoveryContactsV2(f.root.public, local,
			role, badHistory, good), wallet.ErrInvalidRecoveryContacts)
		missing, found := try.To2(a.ReadRecoveryContactsV2())
		assert.ThatNot(found)
		assert.DeepEqual(missing, wallet.RecoveryContactsV2{})
	}
}

func changedRecoveryContact(t *testing.T, f *requesterFixture, raw []byte,
	mode string,
) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	var s SignedRecoveryContactV2
	try.To(wire.UnmarshalCanonical(&s, raw))
	p := &s.Payload
	signer := f.peer.handle
	if p.OwnerRole == wallet.Target {
		signer = f.local.handle
	}
	purpose := recoveryContactPurposeV2
	switch mode {
	case "missing":
		return nil
	case "malformed":
		return []byte{0xff}
	case "oversized":
		return make([]byte, wallet.MaxRecoveryContactBytes+1)
	case "truncated":
		return raw[:len(raw)-1]
	case "noncanonical":
		return append([]byte{0x98, 2}, raw[1:]...)
	case "trailing":
		return append(raw, 0)
	case "tag":
		return append([]byte{0xc0}, raw...)
	case "signature":
		s.Signature[len(s.Signature)-1] ^= 1
		return try.To1(wire.Marshal(s))
	case "no signature":
		s.Signature = nil
		return try.To1(wire.Marshal(s))
	case "oversized signature":
		s.Signature = make([]byte, 73)
		return try.To1(wire.Marshal(s))
	case "version":
		p.Version = 2
	case "root":
		p.Root = p.Target
	case "requester":
		p.Requester = p.Root
	case "target":
		p.Target = p.Root
	case "owner":
		p.Owner = p.Root
	case "role":
		p.OwnerRole = 0
	case "generation":
		p.Generation = 1
	case "digest":
		p.AcceptedDigest[0] ^= 1
	case "address":
		p.ServiceID = "http://" + p.ServiceID
	case "checksum":
		p.ServiceID = changedOnionByte(t, p.ServiceID, 32)
	case "wrong signer":
		signer = f.root.handle
	case "purpose":
		purpose = AcceptedPurposeV2
	}
	return signRecoveryContact(t, *p, signer, purpose)
}

func changedOnionByte(t *testing.T, value string, index int) string {
	t.Helper()
	defer assert.PushTester(t)()
	raw := try.To1(base32.StdEncoding.DecodeString(strings.ToUpper(value[:56])))
	raw[index] ^= 1
	return strings.ToLower(base32.StdEncoding.EncodeToString(raw)) + ".onion"
}

func TestRecoveryContactAddressV2(t *testing.T) {
	defer assert.PushTester(t)()
	good := recoveryServiceID(t)
	try.To(validateRecoveryServiceID(good))
	for _, bad := range []string{"", good[:61], good + "x", good + ".",
		"http://" + good, "https://" + good, good + ":80", good + "/",
		"alias." + good, strings.ToUpper(good), good[:55] + "0.onion",
		good[:55] + "=.onion", good[:55] + "é.onion",
		changedOnionByte(t, good, 0), changedOnionByte(t, good, 32),
		changedOnionByte(t, good, 33), changedOnionByte(t, good, 34),
	} {
		assert.Equal(validateRecoveryServiceID(bad), wallet.ErrInvalidRecoveryContacts)
	}
}

func TestRecoveryContactsDifferentAcceptedHistoryV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, true)
	try.To1(f.receiveV2(f.responseV2(t)))
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		_, local := historySource(f, role)
		h := captureHistory(t, f, role)
		archive := newVault(t)
		w := historyWallet(t, archive.vault, f.root.public, local, role)
		try.To(w.PreserveEstablishedPWHistoryV2(h))
		a := contactArchive(t, w, archive.vault)
		for _, contactChange := range []bool{false, true} {
			other := changedArchive(t, f, h, "different valid")
			if contactChange {
				r := try.To1(decodeHistoryRecord(other.AcceptedRecord))
				var request SignedEstablishmentV2
				try.To(wire.UnmarshalCanonical(&request, r.Request))
				request.Payload.RequesterContact = "http://127.0.0.1:4444"
				r.Request = signEstablishmentV2(t, request.Payload,
					f.peer.handle, EstablishPurposeV2)
				r.Response = signAcceptedV2(t, acceptedPayloadV2(request.Payload,
					r.Request), f.local.handle, AcceptedPurposeV2)
				other.AcceptedRecord = try.To1(wire.Marshal(r))
				if role == wallet.Requester {
					other.Companion = bytes.Clone(r.Request)
				}
			}
			assert.ThatNot(bytes.Equal(other.AcceptedRecord, h.AcceptedRecord))
			try.To((HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(
				f.root.public, local, other))
			pair := recoveryContactPair(t, f, other)
			try.To((RecoveryContactsVerifierV2{}).VerifyRecoveryContactsV2(
				f.root.public, local, role, other, pair))
			archive.unchanged(t, func() {
				assert.Equal(a.PreserveRecoveryContactsV2(pair),
					wallet.ErrInvalidRecoveryContacts)
				assert.Equal(w.PreserveEstablishedPWHistoryV2(other),
					wallet.ErrHistoryConflict)
			})
		}
	}
}

func TestRecoveryContactsSealFailureAndCorruptionV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRequester(t, false)
	try.To1(f.receiveV2(f.responseV2(t)))
	h := captureHistory(t, f, wallet.Requester)
	pair := recoveryContactPair(t, f, h)
	archive := newVault(t)
	w := historyWallet(t, archive.vault, f.root.public, f.peer.public, h.Role)
	try.To(w.PreserveEstablishedPWHistoryV2(h))
	a := contactArchive(t, w, archive.vault)
	archive.lease.remaining.Store(0)
	archive.unchanged(t, func() {
		assert.ErrorIs(a.PreserveRecoveryContactsV2(pair), storage.ErrKeyUsageExhausted)
	})
	archive.reopen(t)
	assert.Equal(archive.lease.remaining.Load(), int64(0))
	w = historyWallet(t, archive.vault, f.root.public, f.peer.public, h.Role)
	a = contactArchive(t, w, archive.vault)
	missing, found := try.To2(a.ReadRecoveryContactsV2())
	assert.ThatNot(found)
	assert.DeepEqual(missing, wallet.RecoveryContactsV2{})
	try.To(archive.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		assert.ThatNot(try.To1(tx.HasChild([]byte("wallet-recovery-contacts-v1"))))
		return nil
	}))
	// New disposable destination for semantic corruption; no lease reset.
	corrupt := newVault(t)
	w = historyWallet(t, corrupt.vault, f.root.public, f.peer.public, h.Role)
	try.To(w.PreserveEstablishedPWHistoryV2(h))
	a = contactArchive(t, w, corrupt.vault)
	try.To(a.PreserveRecoveryContactsV2(pair))
	bad := pair.Clone()
	bad.PeerDeclaration[len(bad.PeerDeclaration)-1] ^= 1
	putRecord(t, corrupt.vault, "wallet-recovery-contacts-v1", []byte("contacts"),
		try.To1(wire.Marshal([]any{uint8(1), bad.OwnDeclaration,
			bad.PeerDeclaration})))
	corrupt.reopen(t)
	w = historyWallet(t, corrupt.vault, f.root.public, f.peer.public, h.Role)
	a = contactArchive(t, w, corrupt.vault)
	corrupt.unchanged(t, func() {
		got, found, err := a.ReadRecoveryContactsV2()
		assert.Equal(err, wallet.ErrCorruptRecoveryContacts)
		assert.ThatNot(found)
		assert.DeepEqual(got, wallet.RecoveryContactsV2{})
		retained, found := try.To2(w.ReadEstablishedPWHistoryV2())
		assert.That(found)
		assert.DeepEqual(retained, h)
	})
}
