package pw

import (
	"bytes"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

// CaptureEstablishedPWHistoryV2 reads one local committed v2 establishment in
// one View. The caller independently binds the source Vault to Root/local and
// selects its role. Pending and legacy histories cannot be exported. Capture
// neither signs nor writes nor asserts current permission, and performs no
// Wallet operation. Its owned result remains an unconfirmed recovery candidate.
func CaptureEstablishedPWHistoryV2(vault *storage.Vault,
	root, local key.Public, role wallet.Role,
) (_ wallet.EstablishedPWHistoryV2, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	assert.That(vault != nil && validPublic(root) && validPublic(local) &&
		(role == wallet.Requester || role == wallet.Target), ErrEstablishment)
	root, local = bytes.Clone(root), bytes.Clone(local)
	var result wallet.EstablishedPWHistoryV2
	try.To(vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		history := try.To1(readLocalHistoryV2(tx, root, local,
			role == wallet.Requester))
		assert.That(history.version == 2 && history.accepted, ErrEstablishment)
		accepted, found := try.To2(tx.Get([]byte(acceptedKey)))
		assert.That(found, ErrEstablishment)
		companionKey := invitationKey
		if role == wallet.Requester {
			companionKey = attemptKey
		}
		companion, found := try.To2(tx.Get([]byte(companionKey)))
		assert.That(found, ErrEstablishment)
		result = wallet.EstablishedPWHistoryV2{
			Role: role, AcceptedRecord: bytes.Clone(accepted),
			Companion: bytes.Clone(companion),
		}
		return nil
	}))
	return result, nil
}

// HistoryVerifierV2 is the real, pure Wallet-side PW verifier. Trusted
// composition supplies it to wallet.New independently of any Node transport.
// It needs neither Node state nor private keys; old evidence need not be fresh
// bootstrap data. It authenticates declarations, not remote commit provenance,
// wallet ownership, service availability or permission.
type HistoryVerifierV2 struct{}

var _ wallet.HistoryVerifier = HistoryVerifierV2{}

func (HistoryVerifierV2) VerifyEstablishedPWHistoryV2(root, local []byte,
	history wallet.EstablishedPWHistoryV2,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	assert.That(validPublic(root) && validPublic(local), ErrEstablishment)
	assert.That(history.Role == wallet.Requester ||
		history.Role == wallet.Target, ErrEstablishment)
	record := try.To1(decodeHistoryRecord(history.AcceptedRecord))
	assert.Equal(record.Version, 2, ErrEstablishment)
	var attempt []byte
	var row Invitation
	alice := history.Role == wallet.Requester
	if alice {
		attempt = history.Companion
	} else {
		row = try.To1(decodeInvitation(history.Companion, root, local))
	}
	try.To1(verifyHistoryEvidenceV2(record, root, local, alice,
		attempt, row, !alice))
	return nil
}
