// Package wallet retains independently protected recovery data. Historical
// evidence grants no operational authority and is not a complete recovery point.
package wallet

import (
	"bytes"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/try"
)

// Role identifies the local participant, independently selected by the owner.
type Role uint8

const (
	Requester Role = 1
	Target    Role = 2

	// Bounds cover the existing v2 accepted record and saved signed attempt.
	MaxAcceptedRecordBytes = 2*2048 + 16
	MaxCompanionBytes      = 2048
)

var (
	ErrConfiguration   = errors.New("wallet: invalid configuration")
	ErrInvalidHistory  = errors.New("wallet: invalid established history")
	ErrHistoryConflict = errors.New("wallet: established history conflicts")
	ErrCorruptHistory  = errors.New("wallet: corrupt retained history")
)

// EstablishedPWHistoryV2 contains exact canonical evidence, without operational
// state. Companion is the requester's saved attempt or the target's Consumed
// invitation row. The latter is archival evidence, never redeemable authority.
// The transcript does not prove a remote Node committed; local capture is the
// trusted boundary for the fact of the original local commit.
type EstablishedPWHistoryV2 struct {
	Role           Role
	AcceptedRecord []byte
	Companion      []byte
}

// Clone returns an owned value, including both byte slices.
func (h EstablishedPWHistoryV2) Clone() EstablishedPWHistoryV2 {
	h.AcceptedRecord = bytes.Clone(h.AcceptedRecord)
	h.Companion = bytes.Clone(h.Companion)
	return h
}

// RecoveryStatus has only the archival status supported by this slice.
type RecoveryStatus string

const RecoveryUnconfirmed RecoveryStatus = "unconfirmed"

// RecoveryStatus does not assert completeness, permission or restorability.
func (EstablishedPWHistoryV2) RecoveryStatus() RecoveryStatus {
	return RecoveryUnconfirmed
}

// HistoryVerifier is a trusted Wallet-side composition dependency, never an
// argument supplied by a transport to Preserve. It must authenticate canonical
// v2 signatures, full binding, explicit role and companion against the pins,
// without consulting a Node store or testing current bootstrap eligibility.
type HistoryVerifier interface {
	VerifyEstablishedPWHistoryV2(root, local []byte,
		history EstablishedPWHistoryV2) error
}

// HistoryStore stores one history. Retain must atomically compare and publish:
// empty accepts, exact duplicate succeeds without writing, any other candidate
// returns ErrHistoryConflict. Failed commits publish nothing. Read returns
// owned values; absence is zero, false, nil, never a decoding/storage error.
// Implementations are trusted persistence dependencies, not admission APIs.
type HistoryStore interface {
	RetainEstablishedPWHistoryV2(EstablishedPWHistoryV2) error
	ReadEstablishedPWHistoryV2() (EstablishedPWHistoryV2, bool, error)
}

// Wallet owns independent identity pins and one archival slot. It has no Node,
// transport, signer or concrete storage dependency.
type Wallet struct {
	root, local []byte
	role        Role
	store       HistoryStore
	verifier    HistoryVerifier
}

// New binds independently supplied pins and role to trusted storage and the
// real PW verifier. Pins must not be obtained only from the candidate itself.
// The verifier authenticates their public-key representation with each history.
func New(root, local []byte, role Role, store HistoryStore,
	verifier HistoryVerifier,
) (*Wallet, error) {
	if len(root) == 0 || len(root) > 128 || len(local) == 0 ||
		len(local) > 128 || (role != Requester && role != Target) ||
		store == nil || verifier == nil {
		return nil, ErrConfiguration
	}
	return &Wallet{root: bytes.Clone(root), local: bytes.Clone(local),
		role: role, store: store, verifier: verifier}, nil
}

// PreserveEstablishedPWHistoryV2 validates before publication. Success
// acknowledges only durable history retention, with recovery unconfirmed.
func (w *Wallet) PreserveEstablishedPWHistoryV2(
	history EstablishedPWHistoryV2,
) (err error) {
	defer err2.Handle(&err, nil)
	try.To(w.checkBounds(history))
	history = history.Clone()
	try.To(w.verify(history))
	return w.store.RetainEstablishedPWHistoryV2(history)
}

// ReadEstablishedPWHistoryV2 reauthenticates exact retained evidence against
// the independent pins. Corruption returns no usable history and is distinct
// from absence. Reads never establish current holding or permission.
func (w *Wallet) ReadEstablishedPWHistoryV2() (
	_ EstablishedPWHistoryV2, _ bool, err error,
) {
	defer err2.Handle(&err, nil)
	history, found := try.To2(w.store.ReadEstablishedPWHistoryV2())
	if !found {
		return EstablishedPWHistoryV2{}, false, nil
	}
	if err := w.checkBounds(history); err != nil {
		return EstablishedPWHistoryV2{}, false,
			errors.Join(ErrCorruptHistory, err)
	}
	history = history.Clone()
	if err := w.verify(history); err != nil {
		return EstablishedPWHistoryV2{}, false,
			errors.Join(ErrCorruptHistory, err)
	}
	return history, true, nil
}

func (w *Wallet) checkBounds(h EstablishedPWHistoryV2) error {
	if h.Role != w.role || len(h.AcceptedRecord) == 0 ||
		len(h.AcceptedRecord) > MaxAcceptedRecordBytes ||
		len(h.Companion) == 0 || len(h.Companion) > MaxCompanionBytes {
		return ErrInvalidHistory
	}
	return nil
}

func (w *Wallet) verify(h EstablishedPWHistoryV2) error {
	err := w.verifier.VerifyEstablishedPWHistoryV2(w.root, w.local, h)
	if err != nil {
		return errors.Join(ErrInvalidHistory, err)
	}
	return nil
}
