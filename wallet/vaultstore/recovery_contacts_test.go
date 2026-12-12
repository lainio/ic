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

// Persistence-port tests use opaque bytes. Real signature admission, Node loss
// and destination seal failure are exercised in internal/pw.
func TestRecoveryContactsStore(t *testing.T) {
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
	missing, found := try.To2(s.ReadRecoveryContactsV2())
	assert.ThatNot(found)
	assert.DeepEqual(missing, wallet.RecoveryContactsV2{})
	first := wallet.RecoveryContactsV2{OwnDeclaration: []byte("own first"),
		PeerDeclaration: []byte("peer first")}
	second := wallet.RecoveryContactsV2{OwnDeclaration: []byte("own second"),
		PeerDeclaration: []byte("peer second")}
	before := p.remaining.Load()
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for _, candidate := range []wallet.RecoveryContactsV2{first, second} {
		workers.Go(func() { results <- s.RetainRecoveryContactsV2(candidate) })
	}
	workers.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			assert.Equal(err, wallet.ErrRecoveryContactsConflict)
			conflicts++
		}
	}
	assert.Equal(successes, 1)
	assert.Equal(conflicts, 1)
	assert.Equal(p.remaining.Load(), before-1)
	got, found := try.To2(s.ReadRecoveryContactsV2())
	assert.That(found)
	assert.That((bytes.Equal(got.OwnDeclaration, first.OwnDeclaration) &&
		bytes.Equal(got.PeerDeclaration, first.PeerDeclaration)) ||
		(bytes.Equal(got.OwnDeclaration, second.OwnDeclaration) &&
			bytes.Equal(got.PeerDeclaration, second.PeerDeclaration)))
	expected := got.Clone()
	p.remaining.Store(0)
	try.To(s.RetainRecoveryContactsV2(got))
	for _, own := range []bool{false, true} {
		other := expected.Clone()
		if own {
			other.OwnDeclaration[0] ^= 1
		} else {
			other.PeerDeclaration[0] ^= 1
		}
		assert.Equal(s.RetainRecoveryContactsV2(other),
			wallet.ErrRecoveryContactsConflict)
	}
	clear(got.OwnDeclaration)
	clear(got.PeerDeclaration)
	clear(first.OwnDeclaration)
	clear(first.PeerDeclaration)
	clear(second.OwnDeclaration)
	clear(second.PeerDeclaration)
	try.To(db.Close())
	db = try.To1(storage.OpenBolt(path))
	v = try.To1(db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p))
	s = try.To1(New(v))
	got, found = try.To2(s.ReadRecoveryContactsV2())
	assert.That(found)
	assert.DeepEqual(got, expected)
	assert.Equal(p.remaining.Load(), int64(0))
	try.To(db.Close())
	got, found, err := s.ReadRecoveryContactsV2()
	assert.ErrorIs(err, storage.ErrClosed)
	assert.ThatNot(found)
	assert.DeepEqual(got, wallet.RecoveryContactsV2{})
	assert.ErrorIs(s.RetainRecoveryContactsV2(expected), storage.ErrClosed)
}

func TestRecoveryContactsCorruptEnvelope(t *testing.T) {
	defer assert.PushTester(t)()
	valid := try.To1(wire.Marshal(recoveryContactsRecord{Version: 1,
		Own: []byte("own"), Peer: []byte("peer")}))
	for _, raw := range [][]byte{
		nil, {0xff}, make([]byte, maxRecoveryContactsRecordBytes+1),
		try.To1(wire.Marshal([]any{uint8(2), []byte("own"), []byte("peer")})),
		try.To1(wire.Marshal([]any{uint8(1), []byte{}, []byte("peer")})),
		try.To1(wire.Marshal([]any{uint8(1), []byte("own"), []byte{}})),
		try.To1(wire.Marshal([]any{uint8(1),
			make([]byte, wallet.MaxRecoveryContactBytes+1), []byte("peer")})),
		try.To1(wire.Marshal([]any{uint8(1), []byte("own"),
			make([]byte, wallet.MaxRecoveryContactBytes+1)})),
		append([]byte{0x98, 3}, valid[1:]...),
		append(bytes.Clone(valid), 0),
	} {
		got, err := decodeRecoveryContactsRecord(raw)
		assert.Equal(err, wallet.ErrCorruptRecoveryContacts)
		assert.DeepEqual(got, wallet.RecoveryContactsV2{})
	}
	got := try.To1(decodeRecoveryContactsRecord(valid))
	clear(valid)
	assert.Equal(string(got.OwnDeclaration), "own")
	assert.Equal(string(got.PeerDeclaration), "peer")
}

func TestRecoveryContactsCorruptStore(t *testing.T) {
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
	candidate := wallet.RecoveryContactsV2{OwnDeclaration: []byte("own"),
		PeerDeclaration: []byte("peer")}
	for _, bad := range []wallet.RecoveryContactsV2{
		{}, {OwnDeclaration: candidate.OwnDeclaration},
		{PeerDeclaration: candidate.PeerDeclaration},
		{OwnDeclaration: make([]byte, wallet.MaxRecoveryContactBytes+1),
			PeerDeclaration: candidate.PeerDeclaration},
		{OwnDeclaration: candidate.OwnDeclaration,
			PeerDeclaration: make([]byte, wallet.MaxRecoveryContactBytes+1)},
	} {
		assert.Equal(s.RetainRecoveryContactsV2(bad), wallet.ErrInvalidRecoveryContacts)
	}
	try.To(v.Update(func(tx storage.WriteTx) (err error) {
		defer err2.Handle(&err, nil)
		ns := try.To1(tx.EnsureChild([]byte(recoveryContactsNamespace)))
		try.To(ns.Put([]byte(recoveryContactsKey), []byte{0xff}))
		return nil
	}))
	before := p.remaining.Load()
	got, found, err := s.ReadRecoveryContactsV2()
	assert.Equal(err, wallet.ErrCorruptRecoveryContacts)
	assert.ThatNot(found)
	assert.DeepEqual(got, wallet.RecoveryContactsV2{})
	assert.Equal(s.RetainRecoveryContactsV2(candidate),
		wallet.ErrCorruptRecoveryContacts)
	assert.Equal(p.remaining.Load(), before)
}
