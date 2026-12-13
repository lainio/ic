// Package recoveryuse owns the single development recovery-use storage slot.
// It knows no protocol signatures or authorization route. PW authenticates
// evidence; policy can only cancel a structurally valid, locally bound record.
package recoveryuse

import (
	"bytes"
	"crypto/ecdh"
	"errors"

	"github.com/duo-labs/webauthn/protocol/webauthncose"
	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
)

const Key = "local-recovery-use-v1"
const MaxMessageBytes = 2048
const MaxRecordBytes = 2*MaxMessageBytes + 1024

type State string

const (
	Idle     State = "Idle"
	Await    State = "Await"
	Ready    State = "Ready"
	Seen     State = "Seen"
	Canceled State = "Canceled"
)

var ErrRecord = errors.New("invalid local recovery-use record")

// Binding is independent local configuration, never a request-selected peer.
// Initiator distinguishes use direction from the original establishment role.
type Binding struct {
	_                 struct{} `cbor:",toarray"`
	Root, Local, Peer key.Public
	AcceptedDigest    []byte
	Initiator         key.Public
}

// Only Idle at attempt 1 is stored. Absence represents initial Idle at 0.
// PreviousNonce is retry evidence, not an active observation. Canceled retains
// only binding and bounded attempt; it cannot be reset by Allow.
type Record struct {
	_                 struct{} `cbor:",toarray"`
	Version           uint8
	Binding           Binding
	State             State
	Attempt           uint8
	PreviousNonce     []byte
	Request, Response []byte
}

func validate(r Record, root, local key.Public) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.Equal(r.Version, 1, ErrRecord)
	b := r.Binding
	for _, p := range []key.Public{b.Root, b.Local, b.Peer} {
		assert.That(validPublic(p), ErrRecord)
	}
	assert.That(bytes.Equal(b.Root, root), ErrRecord)
	assert.That(bytes.Equal(b.Local, local), ErrRecord)
	assert.ThatNot(bytes.Equal(b.Local, b.Peer), ErrRecord)
	assert.SLen(b.AcceptedDigest, 32, ErrRecord)
	initiating := bytes.Equal(b.Initiator, local)
	assert.That(initiating || bytes.Equal(b.Initiator, b.Peer), ErrRecord)
	assert.That(r.Attempt <= 1, ErrRecord)
	assert.SShorter(r.Request, MaxMessageBytes+1, ErrRecord)
	assert.SShorter(r.Response, MaxMessageBytes+1, ErrRecord)
	assert.That(len(r.PreviousNonce) == 0 || len(r.PreviousNonce) == 32,
		ErrRecord)
	if r.Attempt == 0 {
		assert.SLen(r.PreviousNonce, 0, ErrRecord)
	}
	switch r.State {
	case Canceled:
		assert.SLen(r.Request, 0, ErrRecord)
		assert.SLen(r.Response, 0, ErrRecord)
		assert.SLen(r.PreviousNonce, 0, ErrRecord)
	case Idle:
		assert.That(initiating, ErrRecord)
		assert.Equal(r.Attempt, 1, ErrRecord)
		assert.SLen(r.PreviousNonce, 32, ErrRecord)
		assert.SLen(r.Request, 0, ErrRecord)
		assert.SLen(r.Response, 0, ErrRecord)
	case Await, Ready, Seen:
		assert.Equal(initiating, r.State != Seen, ErrRecord)
		assert.SNotEmpty(r.Request, ErrRecord)
		if r.State == Await {
			assert.SLen(r.Response, 0, ErrRecord)
		} else {
			assert.SNotEmpty(r.Response, ErrRecord)
		}
		if initiating && r.Attempt == 1 {
			assert.SLen(r.PreviousNonce, 32, ErrRecord)
		}
	default:
		try.To(ErrRecord)
	}
	return nil
}

// Read returns owned decoded fields. Wrong-kind, malformed and noncanonical
// slots are errors, never absence. Diagnostics never contain record bytes.
func Read(tx storage.ReadTx, root, local key.Public) (
	_ *Record, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	raw, found := try.To2(tx.Get([]byte(Key)))
	defer clear(raw)
	if !found {
		return nil, nil
	}
	assert.SNotEmpty(raw, ErrRecord)
	assert.SShorter(raw, MaxRecordBytes+1, ErrRecord)
	var r Record
	assert.That(wire.DecMode.Unmarshal(raw, &r) == nil, ErrRecord)
	assert.That(bytes.Equal(raw, try.To1(wire.Marshal(r))), ErrRecord)
	try.To(validate(r, root, local))
	return &r, nil
}

func Put(tx storage.WriteTx, r Record) (err error) {
	defer err2.Handle(&err, nil)
	try.To(validate(r, r.Binding.Root, r.Binding.Local))
	return tx.Put([]byte(Key), try.To1(wire.Marshal(r)))
}

// CancelInTx shares the caller's security transaction and owner boundary.
// Absence, another peer, and exact terminal repeats spend no seal or write.
// It needs no signer, Wallet, Tor, protocol verification or callback.
func CancelInTx(tx storage.WriteTx, root, local, peer key.Public) (
	_ bool, err error,
) {
	defer err2.Handle(&err, nil)
	r := try.To1(Read(tx, root, local))
	if r == nil || !bytes.Equal(r.Binding.Peer, peer) || r.State == Canceled {
		return false, nil
	}
	r.State = Canceled
	r.Request, r.Response, r.PreviousNonce = nil, nil, nil
	try.To(Put(tx, *r))
	return true, nil
}

// The same canonical ES256/P-256 storage shape as the local deny-set.
func validPublic(public key.Public) bool {
	if len(public) == 0 || len(public) > 128 {
		return false
	}
	var decoded webauthncose.EC2PublicKeyData
	if wire.DecMode.Unmarshal(public, &decoded) != nil {
		return false
	}
	canonical, err := wire.EncMode.Marshal(decoded)
	if err != nil || !bytes.Equal(public, canonical) ||
		decoded.KeyType != int64(webauthncose.EllipticKey) ||
		decoded.Algorithm != int64(webauthncose.AlgES256) ||
		decoded.Curve != int64(webauthncose.P256) ||
		len(decoded.XCoord) == 0 || len(decoded.XCoord) > 32 ||
		len(decoded.YCoord) == 0 || len(decoded.YCoord) > 32 {
		return false
	}
	var point [65]byte
	point[0] = 4
	copy(point[33-len(decoded.XCoord):33], decoded.XCoord)
	copy(point[65-len(decoded.YCoord):], decoded.YCoord)
	_, err = ecdh.P256().NewPublicKey(point[:])
	return err == nil
}
