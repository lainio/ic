package pw

import (
	"bytes"
	"crypto/sha3"
	"encoding/base32"
	"strings"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/wallet"
)

const recoveryContactPurposeV2 = "pw-recovery-contact/v1"

// RecoveryContactV2 is a new version-1 canonical array for established v2 PWs.
// Requester/Target retain their original roles. AcceptedDigest uses the existing
// complete accepted-record identity, including both signatures and contacts.
// Generation 0 is an initial standby declaration, not an epoch or journal.
type RecoveryContactV2 struct {
	_              struct{} `cbor:",toarray"`
	Version        uint8
	Root           key.Public
	Requester      key.Public
	Target         key.Public
	AcceptedDigest []byte
	Owner          key.Public
	OwnerRole      wallet.Role
	Generation     uint64
	ServiceID      string
}

type SignedRecoveryContactV2 struct {
	_         struct{} `cbor:",toarray"`
	Payload   RecoveryContactV2
	Signature key.Signature
}

// RecoveryContactsVerifierV2 verifies public evidence only. No signing, Node
// lookup, first-use prerequisite, service control or reachability is involved.
type RecoveryContactsVerifierV2 struct{}

var _ wallet.RecoveryContactsVerifier = RecoveryContactsVerifierV2{}

func (RecoveryContactsVerifierV2) VerifyRecoveryContactsV2(root, local []byte,
	role wallet.Role, h wallet.EstablishedPWHistoryV2,
	c wallet.RecoveryContactsV2,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error {
		return wallet.ErrInvalidRecoveryContacts
	})

	assert.That(role == wallet.Requester || role == wallet.Target)
	assert.Equal(h.Role, role)
	assert.SNotEmpty(h.AcceptedRecord)
	assert.SShorter(h.AcceptedRecord, wallet.MaxAcceptedRecordBytes+1)
	assert.SNotEmpty(h.Companion)
	assert.SShorter(h.Companion, wallet.MaxCompanionBytes+1)
	try.To((HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(root, local, h))
	record := try.To1(decodeHistoryRecord(h.AcceptedRecord))
	var request SignedEstablishmentV2
	try.To(wire.UnmarshalCanonical(&request, record.Request))
	// HistoryVerifierV2 authenticated the exact canonical accepted record.
	// Reuse the message identity convention, without message admission guards.
	digest := key.HashTagged(outgoingHistoryPurposeV2, h.AcceptedRecord)
	try.To(verifyRecoveryContactV2(c.OwnDeclaration, request.Payload,
		digest[:], role))
	peerRole := wallet.Requester
	if role == wallet.Requester {
		peerRole = wallet.Target
	}
	try.To(verifyRecoveryContactV2(c.PeerDeclaration, request.Payload,
		digest[:], peerRole))
	return nil
}

func verifyRecoveryContactV2(raw []byte, binding EstablishmentV2,
	acceptedDigest []byte, role wallet.Role,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error {
		return wallet.ErrInvalidRecoveryContacts
	})

	assert.SNotEmpty(raw)
	assert.SShorter(raw, wallet.MaxRecoveryContactBytes+1)
	var signed SignedRecoveryContactV2
	try.To(wire.UnmarshalCanonical(&signed, raw))
	p := signed.Payload
	assert.Equal(p.Version, 1)
	assert.That(bytes.Equal(p.Root, binding.Root))
	assert.That(bytes.Equal(p.Requester, binding.Requester))
	assert.That(bytes.Equal(p.Target, binding.Target))
	assert.That(bytes.Equal(p.AcceptedDigest, acceptedDigest))
	owner := binding.Requester
	if role == wallet.Target {
		owner = binding.Target
	}
	assert.Equal(p.OwnerRole, role)
	assert.That(bytes.Equal(p.Owner, owner))
	assert.Equal(p.Generation, 0)
	try.To(validateRecoveryServiceID(p.ServiceID))
	assert.SNotEmpty(signed.Signature)
	assert.SShorter(signed.Signature, 73)
	digest := key.HashTagged(recoveryContactPurposeV2,
		try.To1(wire.Marshal(p)))
	assert.That(signed.Signature.Verify(owner, digest[:]))
	return nil
}

// Structural Tor v3 hostname validation only. The implicit virtual HTTP port
// is 80. This does not validate the Ed25519 point or prove key possession.
// It is deliberately separate from establishment's loopback/HTTP guards.
func validateRecoveryServiceID(value string) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error {
		return wallet.ErrInvalidRecoveryContacts
	})

	assert.Equal(len(value), 62)
	assert.That(strings.HasSuffix(value, ".onion"))
	encoding := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").
		WithPadding(base32.NoPadding)
	decoded := try.To1(encoding.DecodeString(value[:56]))
	assert.SLen(decoded, 35)
	assert.Equal(decoded[34], byte(3))
	checksumInput := append([]byte(".onion checksum"), decoded[:32]...)
	checksum := sha3.Sum256(append(checksumInput, decoded[34]))
	assert.That(bytes.Equal(decoded[32:34], checksum[:2]))
	return nil
}
