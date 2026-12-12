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
	permissionNamespace      = "wallet-permission-baseline-v1"
	permissionKey            = "point-0"
	maxPermissionRecordBytes = wallet.MaxPermissionAssertionBytes + 160
)

var errPermissionUnchanged = errors.New("wallet permission unchanged")

type permissionRecord struct {
	_         struct{} `cbor:",toarray"`
	Version   uint8
	Base      baselineRecord
	Assertion []byte
}

var _ wallet.PermissionBaselineStore = (*Store)(nil)

func (s *Store) ReadPermissionBaselineState(ctx context.Context) (
	_ wallet.PermissionBaselineState, err error,
) {
	var result wallet.PermissionBaselineState
	defer err2.Handle(&err,
		err2.Err(func(error) { result.Clear() }),
		func(p any) {
			result.Clear()
			panic(p)
		})
	try.To(ctx.Err())
	try.To(s.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		result = try.To1(readPermissionState(tx))
		try.To(ctx.Err())
		return nil
	}))
	return result, nil
}

func readPermissionState(tx storage.ReadTx) (
	_ wallet.PermissionBaselineState, err error,
) {
	var s wallet.PermissionBaselineState
	defer err2.Handle(&err,
		err2.Err(func(error) { s.Clear() }),
		func(p any) {
			s.Clear()
			panic(p)
		})
	s.Base = try.To1(readBaselineState(tx))
	raw, found := try.To2(
		readBaselineRecord(tx, permissionNamespace, permissionKey),
	)
	defer clear(raw)
	if found {
		r := try.To1(decodePermissionRecord(raw))
		s.Record = &r
	}
	return s, nil
}

// PublishPermissionBaseline is a trusted storage port, never public admission.
// Validate first outside storage. Here only compare the exact destination and
// publish once. In particular, never rewrite or promote the existing marker.
func (s *Store) PublishPermissionBaseline(ctx context.Context,
	c wallet.BaselineRecoveryCandidate, r wallet.PermissionBaselineRecord,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	try.To(ctx.Err())
	try.To(r.Validate())
	assert.That(c.Complete(), wallet.ErrIncompleteBaseline)
	c = c.Clone()
	defer c.Clear()
	r.Assertion = bytes.Clone(r.Assertion)
	defer clear(r.Assertion)
	raw := try.Out1(wire.Marshal(permissionRecord{Version: r.Version,
		Base: baselineRecord{Version: r.Base.Version, Profile: r.Base.Profile,
			Point: r.Base.Point, Binding: r.Base.Binding[:]},
		Assertion: r.Assertion})).Handle(func(error) error {
		return wallet.ErrPermissionBaseline
	}).Val1
	defer clear(raw)
	try.Out(s.vault.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		try.To(ctx.Err())
		current := try.To1(readPermissionState(tx))
		defer current.Clear()
		assert.NotNil(current.Base.Marker, wallet.ErrIncompleteBaseline)
		assert.That(
			current.Base.Candidate.Complete(),
			wallet.ErrBaselineConflict,
		)
		assert.That(current.Base.Candidate.Equal(c), wallet.ErrBaselineConflict)
		assert.That(*current.Base.Marker == r.Base, wallet.ErrBaselineConflict)
		if current.Record != nil {
			assert.That(current.Record.Equal(r), wallet.ErrPermissionBaseline)
			try.To(ctx.Err())
			return errPermissionUnchanged
		}
		try.To(ctx.Err())
		ns := try.To1(tx.EnsureChild([]byte(permissionNamespace)))
		try.To(ns.Put([]byte(permissionKey), raw))
		// Callback success is commit admission. Cancellation observed before
		// this boundary rolls back without refunding any spent encryption.
		try.To(ctx.Err())
		return nil
	})).HandleIf(errPermissionUnchanged, err2.Reset).Handle()
	return nil
}

func decodePermissionRecord(raw []byte) (
	_ wallet.PermissionBaselineRecord, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error {
		return wallet.ErrPermissionBaseline
	})
	assert.SNotEmpty(raw)
	assert.SShorter(raw, maxPermissionRecordBytes+1)
	var r permissionRecord
	defer func() {
		clear(r.Base.Binding)
		clear(r.Assertion)
	}()
	try.Out(wire.DecMode.Unmarshal(raw, &r)).Handle(func(error) error {
		return wallet.ErrPermissionBaseline
	})
	canonical := try.Out1(wire.Marshal(r)).Handle(func(error) error {
		return wallet.ErrPermissionBaseline
	}).Val1
	defer clear(canonical)
	assert.That(bytes.Equal(canonical, raw))
	assert.SLen(r.Base.Binding, 32)
	result := wallet.PermissionBaselineRecord{Version: r.Version,
		Base: wallet.BaselineRecoveryMarker{Version: r.Base.Version,
			Profile: r.Base.Profile, Point: r.Base.Point,
			Binding: [32]byte(r.Base.Binding)}, Assertion: r.Assertion}
	try.To(result.Validate())
	result.Assertion = bytes.Clone(result.Assertion)
	return result, nil
}
