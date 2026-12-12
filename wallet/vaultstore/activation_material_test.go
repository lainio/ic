package vaultstore

import (
	"bytes"
	"crypto/rand"
	"path/filepath"
	"sync"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

func activationStore(
	t *testing.T,
) (*storage.Database, *Store, *identityLease, string) {
	t.Helper()
	defer assert.PushTester(t)()
	p := &identityLease{secret: make([]byte, 32)}
	try.To1(rand.Read(p.secret))
	t.Cleanup(func() { clear(p.secret) })
	p.remaining.Store(64)
	path := filepath.Join(t.TempDir(), "wallet.db")
	db := try.To1(storage.OpenBolt(path))
	t.Cleanup(func() { assert.NoError(db.Close()) })
	try.To(db.CreateVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p))
	v := try.To1(
		db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p),
	)
	return db, try.To1(New(v)), p, path
}

func TestActivationMaterialStore(t *testing.T) {
	defer assert.PushTester(t)()
	db, s, p, path := activationStore(t)
	missing, found := try.To2(s.ReadActivationMaterial())
	assert.ThatNot(found)
	assert.SLen(missing.Token, 0)
	first := wallet.ActivationMaterial{Token: []byte("ED25519-V3:Zmlyc3Q=")}
	second := wallet.ActivationMaterial{Token: []byte("ED25519-V3:c2Vjb25k")}
	defer clear(first.Token)
	defer clear(second.Token)
	before := p.remaining.Load()
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for _, m := range []wallet.ActivationMaterial{first, second} {
		workers.Go(func() { results <- s.RetainActivationMaterial(m) })
	}
	workers.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			assert.Equal(err, wallet.ErrActivationMaterialConflict)
			conflicts++
		}
	}
	assert.Equal(successes, 1)
	assert.Equal(conflicts, 1)
	assert.Equal(p.remaining.Load(), before-1)
	got, found := try.To2(s.ReadActivationMaterial())
	assert.That(found)
	assert.That(
		bytes.Equal(got.Token, first.Token) ||
			bytes.Equal(got.Token, second.Token),
	)
	expected := got.Clone()
	defer clear(expected.Token)
	p.remaining.Store(0)
	try.To(s.RetainActivationMaterial(got))
	assert.Equal(s.RetainActivationMaterial(wallet.ActivationMaterial{
		Token: []byte(
			"ED25519-V3:dGhpcmQ=",
		)}), wallet.ErrActivationMaterialConflict)
	clear(got.Token)
	clear(first.Token)
	clear(second.Token)
	try.To(db.Close())
	db = try.To1(storage.OpenBolt(path))
	t.Cleanup(func() { assert.NoError(db.Close()) })
	v := try.To1(
		db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p),
	)
	s = try.To1(New(v))
	got, found = try.To2(s.ReadActivationMaterial())
	assert.That(found)
	assert.That(bytes.Equal(got.Token, expected.Token))
	clear(got.Token)
	assert.Equal(p.remaining.Load(), int64(0))
	try.To(db.Close())
	got, found, err := s.ReadActivationMaterial()
	assert.ErrorIs(err, storage.ErrClosed)
	assert.ThatNot(found)
	assert.SLen(got.Token, 0)
}

func TestActivationMaterialCorruptionAndSealFailure(t *testing.T) {
	defer assert.PushTester(t)()
	const secret = "ED25519-V3:U1lOVEhFVElDX1NFQ1JFVA=="
	valid := try.To1(
		wire.Marshal(activationRecord{Version: 1, Token: []byte(secret)}),
	)
	defer clear(valid)
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	for _, raw := range [][]byte{
		nil, {0xff}, make([]byte, maxActivationRecordBytes+1),
		try.To1(wire.Marshal([]any{2, []byte(secret)})),
		try.To1(wire.Marshal([]any{1, []byte{}})),
		try.To1(wire.Marshal([]any{1, secret})),
		try.To1(wire.Marshal(map[string]string{secret: secret})),
		append([]byte{0x98, 2}, valid[1:]...), append(bytes.Clone(valid), 0),
	} {
		m, err := decodeActivationRecord(raw)
		assert.Equal(err, wallet.ErrCorruptActivationMaterial)
		assert.SLen(m.Token, 0)
	}
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(secret)))
	db, s, p, path := activationStore(t)
	p.remaining.Store(0)
	assert.ErrorIs(s.RetainActivationMaterial(wallet.ActivationMaterial{
		Token: []byte(secret)}), storage.ErrKeyUsageExhausted)
	try.To(db.Close())
	db = try.To1(storage.OpenBolt(path))
	t.Cleanup(func() { assert.NoError(db.Close()) })
	v := try.To1(
		db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p),
	)
	s = try.To1(New(v))
	try.To(v.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		assert.ThatNot(try.To1(tx.HasChild([]byte(activationNamespace))))
		return nil
	}))
	m, found := try.To2(s.ReadActivationMaterial())
	assert.ThatNot(found)
	assert.SLen(m.Token, 0)
	assert.Equal(p.remaining.Load(), int64(0))
}

func TestActivationMaterialCorruptOccupiedSlot(t *testing.T) {
	defer assert.PushTester(t)()
	_, s, p, _ := activationStore(t)
	try.To(s.vault.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		ns := try.To1(tx.EnsureChild([]byte(activationNamespace)))
		try.To(ns.Put([]byte(activationKey), []byte{0xff}))
		return nil
	}))
	before := p.remaining.Load()
	m, found, err := s.ReadActivationMaterial()
	assert.Equal(err, wallet.ErrCorruptActivationMaterial)
	assert.ThatNot(found)
	assert.SLen(m.Token, 0)
	assert.Equal(s.RetainActivationMaterial(wallet.ActivationMaterial{
		Token: []byte(
			"ED25519-V3:Zmlyc3Q=",
		)}), wallet.ErrCorruptActivationMaterial)
	assert.Equal(p.remaining.Load(), before)
}
