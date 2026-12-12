package vaultstore

import (
	"bytes"
	"context"
	"os"
	"sync"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

// Port tests use bounded opaque fixtures; they make no authentication claim.
func baselineStored(t *testing.T, s *Store) wallet.BaselineRecoveryCandidate {
	t.Helper()
	defer assert.PushTester(t)()
	c := wallet.BaselineRecoveryCandidate{
		History: wallet.EstablishedPWHistoryV2{Role: wallet.Requester,
			AcceptedRecord: []byte("history"), Companion: []byte("companion")},
		Identity: wallet.IdentityMaterial{WrappedRecord: []byte("wrapped")},
		Contacts: wallet.RecoveryContactsV2{OwnDeclaration: []byte("own"),
			PeerDeclaration: []byte("peer")},
		Activation: wallet.ActivationMaterial{Token: []byte("ED25519-V3:dGVzdA==")},
	}
	try.To(s.RetainEstablishedPWHistoryV2(c.History))
	try.To(s.RetainIdentityMaterial(c.Identity))
	try.To(s.RetainRecoveryContactsV2(c.Contacts))
	try.To(s.RetainActivationMaterial(c.Activation))
	t.Cleanup(c.Clear)
	return c
}

func TestBaselinePointStorePublication(t *testing.T) {
	defer assert.PushTester(t)()
	db, s, p, path := activationStore(t)
	c := baselineStored(t, s)
	m := wallet.BaselineRecoveryMarker{Version: 1,
		Profile: wallet.BaselineRecoveryProfile, Binding: [32]byte{1}}
	before := p.remaining.Load()
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			results <- s.PublishBaselineRecoveryPoint(t.Context(), c, m)
		})
	}
	wg.Wait()
	close(results)
	for err := range results {
		assert.NoError(err)
	}
	assert.Equal(p.remaining.Load(), before-1)
	beforeFile := try.To1(os.ReadFile(path))
	p.remaining.Store(0)
	try.To(s.PublishBaselineRecoveryPoint(t.Context(), c, m))
	state := try.To1(s.ReadBaselineRecoveryState(t.Context()))
	defer state.Candidate.Clear()
	assert.That(state.Candidate.Equal(c))
	assert.That(*state.Marker == m)
	assert.That(bytes.Equal(beforeFile, try.To1(os.ReadFile(path))))
	assert.Equal(p.remaining.Load(), int64(0))
	try.To(db.Close())
	db = try.To1(storage.OpenBolt(path))
	t.Cleanup(func() { assert.NoError(db.Close()) })
	v := try.To1(db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p))
	s = try.To1(New(v))
	again := try.To1(s.ReadBaselineRecoveryState(t.Context()))
	defer again.Candidate.Clear()
	assert.That(again.Candidate.Equal(c))
	assert.That(*again.Marker == m)
	assert.Equal(p.remaining.Load(), int64(0))
}

func TestBaselinePointStoreCompareAndRollback(t *testing.T) {
	defer assert.PushTester(t)()
	for _, sealFailure := range []bool{false, true} {
		db, s, p, path := activationStore(t)
		c := baselineStored(t, s)
		m := wallet.BaselineRecoveryMarker{Version: 1,
			Profile: wallet.BaselineRecoveryProfile}
		before := try.To1(os.ReadFile(path))
		if sealFailure {
			p.remaining.Store(0)
			assert.ErrorIs(s.PublishBaselineRecoveryPoint(t.Context(), c, m),
				storage.ErrKeyUsageExhausted)
		} else {
			// Simulate validation of another complete Vault's candidate.
			other := c.Clone()
			other.Identity.WrappedRecord = []byte("other wrapped record")
			assert.ErrorIs(s.PublishBaselineRecoveryPoint(t.Context(), other, m),
				wallet.ErrBaselineConflict)
			other.Clear()
		}
		assert.That(bytes.Equal(before, try.To1(os.ReadFile(path))))
		remaining := p.remaining.Load()
		try.To(db.Close())
		db = try.To1(storage.OpenBolt(path))
		t.Cleanup(func() { assert.NoError(db.Close()) })
		v := try.To1(db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p))
		s = try.To1(New(v))
		state := try.To1(s.ReadBaselineRecoveryState(t.Context()))
		assert.Nil(state.Marker)
		assert.That(state.Candidate.Equal(c))
		state.Candidate.Clear()
		assert.Equal(p.remaining.Load(), remaining)
		try.To(v.View(func(tx storage.ReadTx) (err error) {
			defer err2.Handle(&err, nil)
			assert.ThatNot(try.To1(tx.HasChild([]byte(baselineNamespace))))
			return nil
		}))
	}
}

func TestBaselinePointStoreCorruption(t *testing.T) {
	defer assert.PushTester(t)()
	for _, slot := range [][2]string{
		{historyNamespace, historyKey}, {identityNamespace, identityKey},
		{recoveryContactsNamespace, recoveryContactsKey},
		{activationNamespace, activationKey}, {baselineNamespace, baselineKey},
	} {
		_, s, p, path := activationStore(t)
		c := baselineStored(t, s)
		m := wallet.BaselineRecoveryMarker{Version: 1,
			Profile: wallet.BaselineRecoveryProfile}
		try.To(s.PublishBaselineRecoveryPoint(t.Context(), c, m))
		try.To(s.vault.Update(func(tx storage.WriteTx) (err error) {
			defer err2.Handle(&err, nil)
			ns := try.To1(tx.ChildForUpdate([]byte(slot[0])))
			try.To(ns.Put([]byte(slot[1]), []byte{0xff}))
			return nil
		}))
		before, remaining := try.To1(os.ReadFile(path)), p.remaining.Load()
		state, err := s.ReadBaselineRecoveryState(t.Context())
		assert.Error(err)
		assert.Nil(state.Marker)
		assert.That(state.Candidate.Equal(wallet.BaselineRecoveryCandidate{}))
		assert.Error(s.PublishBaselineRecoveryPoint(t.Context(), c, m))
		assert.That(bytes.Equal(before, try.To1(os.ReadFile(path))))
		assert.Equal(p.remaining.Load(), remaining)
	}
}

func TestBaselinePointMarkerEncoding(t *testing.T) {
	defer assert.PushTester(t)()
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	const privateMarker = "synthetic-private-marker"
	r := baselineRecord{Version: 1, Profile: wallet.BaselineRecoveryProfile,
		Binding: make([]byte, 32)}
	raw := try.To1(wire.Marshal(r))
	try.To1(decodeBaselineMarker(raw))
	for _, bad := range [][]byte{
		nil, {0xff}, make([]byte, maxBaselineMarkerBytes+1),
		append(bytes.Clone(raw), 0), append([]byte{0x98, 4}, raw[1:]...),
		try.To1(wire.Marshal([]any{2, r.Profile, 0, r.Binding})),
		try.To1(wire.Marshal([]any{1, "other profile", 0, r.Binding})),
		try.To1(wire.Marshal([]any{1, r.Profile, 1, r.Binding})),
		try.To1(wire.Marshal([]any{1, r.Profile, 0, []byte{1}})),
		try.To1(wire.Marshal([]any{1, privateMarker, 0, r.Binding})),
		try.To1(wire.Marshal([]any{1, r.Profile, 0, privateMarker})),
		try.To1(wire.Marshal(map[string]string{privateMarker: privateMarker})),
	} {
		_, err := decodeBaselineMarker(bad)
		assert.Equal(err, wallet.ErrCorruptBaseline)
	}
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(privateMarker)))
	_, s, p, _ := activationStore(t)
	c := baselineStored(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	remaining := p.remaining.Load()
	assert.ErrorIs(s.PublishBaselineRecoveryPoint(ctx, c,
		wallet.BaselineRecoveryMarker{Version: 1,
			Profile: wallet.BaselineRecoveryProfile}), context.Canceled)
	_, err := s.ReadBaselineRecoveryState(ctx)
	assert.ErrorIs(err, context.Canceled)
	assert.Equal(p.remaining.Load(), remaining)
}
