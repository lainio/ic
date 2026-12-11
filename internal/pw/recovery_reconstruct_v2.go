package pw

import (
	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

// installInactiveHistoryV2 reconstructs only exact accepted history in one
// caller-owned Update. The caller owns history, selects its explicit Role and
// independently pins root/local. Return its error from Update to roll back all
// writes. No Wallet access, signing, nested transaction or network I/O occurs.
//
// Only tests call this prerequisite today. A future production caller must
// establish designated-wallet authorization, a confirmed complete recovery
// point and a separately provisioned fresh destination. These slot checks do
// not prove whole-Vault freshness. This is neither V4 Restore nor confirmation;
// the Wallet candidate remains RecoveryUnconfirmed. Even exact repeats fail.
func installInactiveHistoryV2(tx storage.WriteTx, root, local key.Public,
	history wallet.EstablishedPWHistoryV2,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)

	assert.That(tx != nil, ErrEstablishment)
	try.To((HistoryVerifierV2{}).VerifyEstablishedPWHistoryV2(root, local,
		history))

	// V1 and V2 share these singleton keys. Probe actual presence, including
	// empty, malformed and partial rows; never interpret corruption as absence.
	// Get also refuses a namespace occupying a record name and propagates
	// storage authentication errors. No overwrite, repair or merge is allowed.
	for _, name := range []string{attemptKey, invitationKey, acceptedKey,
		heldKey, firstUseKey, useSeenKey, outgoingKey, messageEnvelopeKey,
		messageSentKey, inboxKey, messageACKKey} {
		_, found := try.To2(tx.Get([]byte(name)))
		assert.ThatNot(found, ErrEstablishment)
	}

	companionKey := invitationKey
	if history.Role == wallet.Requester {
		companionKey = attemptKey
	}
	// The shared verifier requires the target invitation to be Consumed.
	// Preserve original bytes, including both contacts and response signature.
	try.To(tx.Put([]byte(acceptedKey), history.AcceptedRecord))
	return tx.Put([]byte(companionKey), history.Companion)
}
