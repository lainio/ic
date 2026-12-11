package vaultstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

// Persistence-port tests use opaque bytes. Domain and PW integration tests
// separately exercise mandatory real nodeidentity admission and readback.
type identityLease struct {
	secret    []byte
	remaining atomic.Int64
}

func (p *identityLease) Acquire(ctx context.Context, vault storage.VaultID,
	id storage.KeyID,
) (storage.Lease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if vault != (storage.VaultID{1}) || id != (storage.KeyID{7}) {
		return nil, storage.ErrProvider
	}
	return p, nil
}

func (p *identityLease) Secret() []byte { return p.secret }
func (*identityLease) Check() error     { return nil }
func (*identityLease) Release() error   { return nil }
func (p *identityLease) ConsumeEncryption() error {
	for {
		n := p.remaining.Load()
		if n == 0 {
			return storage.ErrKeyUsageExhausted
		}
		if p.remaining.CompareAndSwap(n, n-1) {
			return nil
		}
	}
}

func TestIdentityMaterialStore(t *testing.T) {
	defer assert.PushTester(t)()
	p := &identityLease{secret: make([]byte, 32)}
	try.To1(rand.Read(p.secret))
	defer clear(p.secret)
	p.remaining.Store(64)
	path := filepath.Join(t.TempDir(), "wallet.db")
	db := try.To1(storage.OpenBolt(path))
	t.Cleanup(func() { assert.NoError(db.Close()) })
	try.To(db.CreateVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p))
	v := try.To1(db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p))
	s := try.To1(New(v))
	missing, found := try.To2(s.ReadIdentityMaterial())
	assert.ThatNot(found)
	assert.SNil(missing.WrappedRecord)
	first := wallet.IdentityMaterial{WrappedRecord: []byte("first")}
	second := wallet.IdentityMaterial{WrappedRecord: []byte("second")}
	before := p.remaining.Load()
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for _, candidate := range []wallet.IdentityMaterial{first, second} {
		workers.Go(func() { results <- s.RetainIdentityMaterial(candidate) })
	}
	workers.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			assert.ErrorIs(err, wallet.ErrIdentityMaterialConflict)
			conflicts++
		}
	}
	assert.Equal(successes, 1)
	assert.Equal(conflicts, 1)
	assert.Equal(p.remaining.Load(), before-1)
	got, found := try.To2(s.ReadIdentityMaterial())
	assert.That(found)
	expected := bytes.Clone(got.WrappedRecord)
	p.remaining.Store(0) // Duplicate must work without any available encryption.
	try.To(s.RetainIdentityMaterial(got))
	clear(got.WrappedRecord)
	clear(first.WrappedRecord)
	clear(second.WrappedRecord)
	try.To(db.Close())
	db = try.To1(storage.OpenBolt(path))
	v = try.To1(db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p))
	s = try.To1(New(v))
	got, found = try.To2(s.ReadIdentityMaterial())
	assert.That(found)
	assert.That(bytes.Equal(got.WrappedRecord, expected))
	assert.Equal(p.remaining.Load(), int64(0))
	try.To(db.Close())
	got, found, err := s.ReadIdentityMaterial()
	assert.ErrorIs(err, storage.ErrClosed)
	assert.ThatNot(found)
	assert.SNil(got.WrappedRecord)
	assert.ErrorIs(s.RetainIdentityMaterial(wallet.IdentityMaterial{
		WrappedRecord: expected}), storage.ErrClosed)
}

func TestIdentityMaterialCorruptEnvelope(t *testing.T) {
	defer assert.PushTester(t)()
	valid := try.To1(wire.Marshal(identityRecord{Version: 1,
		WrappedRecord: []byte("opaque record")}))
	for _, raw := range [][]byte{
		nil, {0xff}, make([]byte, maxIdentityRecordBytes+1),
		try.To1(wire.Marshal([]any{uint8(2), []byte("opaque record")})),
		try.To1(wire.Marshal([]any{uint8(1), []byte{}})),
		try.To1(wire.Marshal([]any{uint8(1),
			make([]byte, wallet.MaxIdentityMaterialBytes+1)})),
		append([]byte{0x98, 2}, valid[1:]...),
		append(bytes.Clone(valid), 0),
	} {
		got, err := decodeIdentityRecord(raw)
		assert.Equal(err, wallet.ErrCorruptIdentityMaterial)
		assert.SNil(got.WrappedRecord)
	}
	got := try.To1(decodeIdentityRecord(valid))
	clear(valid)
	assert.That(bytes.Equal(got.WrappedRecord, []byte("opaque record")))
}

func TestIdentityMaterialCorruptReadAndRetain(t *testing.T) {
	defer assert.PushTester(t)()
	p := &identityLease{secret: make([]byte, 32)}
	try.To1(rand.Read(p.secret))
	defer clear(p.secret)
	p.remaining.Store(8)
	db := try.To1(storage.OpenBolt(filepath.Join(t.TempDir(), "wallet.db")))
	t.Cleanup(func() { assert.NoError(db.Close()) })
	try.To(db.CreateVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p))
	v := try.To1(db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p))
	s := try.To1(New(v))
	try.To(v.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		ns := try.To1(tx.EnsureChild([]byte(identityNamespace)))
		return ns.Put([]byte(identityKey), []byte{0xff})
	}))
	before := p.remaining.Load()
	got, found, err := s.ReadIdentityMaterial()
	assert.Equal(err, wallet.ErrCorruptIdentityMaterial)
	assert.ThatNot(found)
	assert.SNil(got.WrappedRecord)
	assert.Equal(s.RetainIdentityMaterial(wallet.IdentityMaterial{
		WrappedRecord: []byte("candidate")}), wallet.ErrCorruptIdentityMaterial)
	assert.Equal(p.remaining.Load(), before)
}
