package vaultstore

import (
	"bytes"
	"context"
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

const (
	baselineNamespace      = "wallet-confirmed-baseline-v1"
	baselineKey            = "point-0"
	maxBaselineMarkerBytes = 128
)

var errBaselineUnchanged = errors.New("wallet baseline unchanged")

type baselineRecord struct {
	_       struct{} `cbor:",toarray"`
	Version uint8
	Profile string
	Point   uint8
	Binding []byte
}

var _ wallet.BaselineRecoveryStore = (*Store)(nil)

func (s *Store) ReadBaselineRecoveryState(ctx context.Context) (
	_ wallet.BaselineRecoveryState, err error,
) {
	var result wallet.BaselineRecoveryState
	defer err2.Handle(&err, nil, func(err error) error {
		result.Candidate.Clear()
		return err
	})
	try.To(ctx.Err())
	try.To(s.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		result = try.To1(readBaselineState(tx))
		try.To(ctx.Err())
		return nil
	}))
	return result, nil
}

// PublishBaselineRecoveryPoint is trusted compare/publication, not admission.
// No verifier or external callback runs within this final local transaction.
func (s *Store) PublishBaselineRecoveryPoint(ctx context.Context,
	c wallet.BaselineRecoveryCandidate, m wallet.BaselineRecoveryMarker,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	try.To(ctx.Err())
	try.To(m.Validate())
	assert.That(c.Complete(), wallet.ErrIncompleteBaseline)
	c = c.Clone()
	defer c.Clear()
	raw := try.Out1(wire.Marshal(baselineRecord{Version: m.Version,
		Profile: m.Profile, Point: m.Point, Binding: m.Binding[:]})).
		Handle(func(error) error { return wallet.ErrCorruptBaseline }).Val1
	defer clear(raw)
	try.Out(s.vault.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		try.To(ctx.Err())
		current := try.To1(readBaselineState(tx))
		defer current.Candidate.Clear()
		assert.That(current.Candidate.Complete(), wallet.ErrBaselineConflict)
		assert.That(current.Candidate.Equal(c), wallet.ErrBaselineConflict)
		if current.Marker != nil {
			assert.That(*current.Marker == m, wallet.ErrBaselineConflict)
			try.To(ctx.Err())
			return errBaselineUnchanged
		}
		try.To(ctx.Err())
		ns := try.To1(tx.EnsureChild([]byte(baselineNamespace)))
		try.To(ns.Put([]byte(baselineKey), raw))
		// Returning success admits the local commit; cancellation before this
		// boundary rolls back, even if encryption has already been spent.
		try.To(ctx.Err())
		return nil
	})).HandleIf(errBaselineUnchanged, err2.Reset).Handle()
	return nil
}

func readBaselineState(tx storage.ReadTx) (
	_ wallet.BaselineRecoveryState, err error,
) {
	var s wallet.BaselineRecoveryState
	// This shared reader also serves the permission aggregate. Clear partial
	// private material on failure, including unexpected decoder panics.
	defer err2.Handle(&err,
		err2.Err(func(error) { s.Candidate.Clear() }),
		func(p any) {
			s.Candidate.Clear()
			panic(p)
		})
	// Canonical envelope decoders remain the sole storage-format validators.
	raw, found := try.To2(readBaselineRecord(tx, historyNamespace, historyKey))
	if found {
		s.Candidate.History = try.To1(decodeRecord(raw))
	}
	raw, found = try.To2(readBaselineRecord(tx, identityNamespace, identityKey))
	defer clear(raw)
	if found {
		s.Candidate.Identity = try.To1(decodeIdentityRecord(raw))
	}
	raw, found = try.To2(readBaselineRecord(tx,
		recoveryContactsNamespace, recoveryContactsKey))
	if found {
		s.Candidate.Contacts = try.To1(decodeRecoveryContactsRecord(raw))
	}
	raw, found = try.To2(readBaselineRecord(tx, activationNamespace, activationKey))
	defer clear(raw)
	if found {
		s.Candidate.Activation = try.To1(decodeActivationRecord(raw))
	}
	raw, found = try.To2(readBaselineRecord(tx, baselineNamespace, baselineKey))
	defer clear(raw)
	if found {
		m := try.To1(decodeBaselineMarker(raw))
		s.Marker = &m
	}
	return s, nil
}

func readBaselineRecord(tx storage.ReadTx, namespace, key string) (
	_ []byte, _ bool, err error,
) {
	defer err2.Handle(&err, nil)
	if !try.To1(tx.HasChild([]byte(namespace))) {
		return nil, false, nil
	}
	ns := try.To1(tx.Child([]byte(namespace)))
	raw, found := try.To2(ns.Get([]byte(key)))
	return raw, found, nil
}

func decodeBaselineMarker(raw []byte) (
	_ wallet.BaselineRecoveryMarker, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return wallet.ErrCorruptBaseline })
	assert.SNotEmpty(raw, wallet.ErrCorruptBaseline)
	assert.SShorter(raw, maxBaselineMarkerBytes+1, wallet.ErrCorruptBaseline)
	var r baselineRecord
	defer func() { clear(r.Binding) }()
	// Avoid the tracing boundary in UnmarshalCanonical for private bindings.
	try.Out(wire.DecMode.Unmarshal(raw, &r)).
		Handle(func(error) error { return wallet.ErrCorruptBaseline })
	canonical := try.Out1(wire.Marshal(r)).
		Handle(func(error) error { return wallet.ErrCorruptBaseline }).Val1
	defer clear(canonical)
	assert.That(bytes.Equal(canonical, raw), wallet.ErrCorruptBaseline)
	assert.SLen(r.Binding, 32, wallet.ErrCorruptBaseline)
	m := wallet.BaselineRecoveryMarker{Version: r.Version, Profile: r.Profile,
		Point: r.Point, Binding: [32]byte(r.Binding)}
	try.To(m.Validate())
	return m, nil
}
