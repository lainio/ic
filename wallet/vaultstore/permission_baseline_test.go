package vaultstore

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
	"golang.org/x/sys/unix"
)

// Storage tests use bounded opaque assertions, not authentication doubles.
func permissionStoredBase(t *testing.T, s *Store) (
	wallet.BaselineRecoveryCandidate, wallet.PermissionBaselineRecord,
) {
	t.Helper()
	defer assert.PushTester(t)()
	c := baselineStored(t, s)
	m := wallet.BaselineRecoveryMarker{Version: 1,
		Profile: wallet.BaselineRecoveryProfile, Binding: [32]byte{1}}
	try.To(s.PublishBaselineRecoveryPoint(t.Context(), c, m))
	return c, wallet.PermissionBaselineRecord{Version: 1, Base: m,
		Assertion: []byte("opaque local declaration")}
}

func TestPermissionBaselineStorePublication(t *testing.T) {
	defer assert.PushTester(t)()
	db, s, p, path := activationStore(t)
	c, r := permissionStoredBase(t, s)
	remaining := p.remaining.Load()
	var workers sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		workers.Go(func() {
			defer err2.Catch(func(err error) { results <- err },
				func(p any) { panic(p) })
			results <- s.PublishPermissionBaseline(t.Context(), c, r)
		})
	}
	workers.Wait()
	close(results)
	for err := range results {
		assert.NoError(err)
	}
	assert.Equal(p.remaining.Load(), remaining-1)
	before := try.To1(os.ReadFile(path))
	p.remaining.Store(0)
	try.To(s.PublishPermissionBaseline(t.Context(), c, r))
	other := r
	other.Assertion = []byte("another assertion")
	assert.Error(s.PublishPermissionBaseline(t.Context(), c, other))
	state := try.To1(s.ReadPermissionBaselineState(t.Context()))
	assert.That(state.Base.Candidate.Equal(c))
	assert.That(*state.Base.Marker == r.Base)
	assert.That(state.Record.Equal(r))
	state.Clear()
	assert.That(bytes.Equal(before, try.To1(os.ReadFile(path))))
	assert.Equal(p.remaining.Load(), int64(0))
	try.To(db.Close())
	db = try.To1(storage.OpenBolt(path))
	t.Cleanup(func() { assert.NoError(db.Close()) })
	v := try.To1(
		db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p),
	)
	s = try.To1(New(v))
	state = try.To1(s.ReadPermissionBaselineState(t.Context()))
	defer state.Clear()
	assert.That(state.Base.Candidate.Equal(c))
	assert.That(*state.Base.Marker == r.Base)
	assert.That(state.Record.Equal(r))
	assert.Equal(p.remaining.Load(), int64(0))
}

type permissionCancelLease struct {
	*identityLease
	cancel context.CancelFunc
}

func (p *permissionCancelLease) Acquire(ctx context.Context,
	v storage.VaultID, id storage.KeyID,
) (_ storage.Lease, err error) {
	defer err2.Handle(&err, nil)
	try.To1(p.identityLease.Acquire(ctx, v, id))
	return p, nil
}

func (p *permissionCancelLease) ConsumeEncryption() (err error) {
	defer err2.Handle(&err, nil)
	try.To(p.identityLease.ConsumeEncryption())
	p.cancel()
	return nil
}

// Same disposable-descriptor fault as internal/policy's commit test. This is
// an actual bbolt WriteAt failure, not a mock successful publication callback.
func permissionReadOnlyDescriptor(t *testing.T, path string) func() {
	t.Helper()
	defer assert.PushTester(t)()
	fd := -1
	for _, entry := range try.To1(os.ReadDir("/proc/self/fd")) {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err == nil && target == path {
			assert.Equal(fd, -1)
			fd = try.To1(strconv.Atoi(entry.Name()))
		}
	}
	assert.That(fd >= 0)
	saved := try.To1(unix.Dup(fd))
	readOnly := try.To1(os.Open(path))
	restored := false
	restore := func() {
		defer assert.PushTester(t)()
		if !restored {
			assert.NoError(unix.Dup3(saved, fd, unix.O_CLOEXEC))
			assert.NoError(unix.Close(saved))
			assert.NoError(readOnly.Close())
			restored = true
		}
	}
	t.Cleanup(restore)
	try.To(unix.Dup3(int(readOnly.Fd()), fd, unix.O_CLOEXEC))
	return restore
}

func TestPermissionBaselineStoreRollback(t *testing.T) {
	for _, mode := range []string{"seal", "commit", "cancel-after-seal",
		"cancel-before", "different-candidate", "different-marker"} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			db, s, p, path := activationStore(t)
			c, r := permissionStoredBase(t, s)
			before := try.To1(os.ReadFile(path))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			candidate := c.Clone()
			defer candidate.Clear()
			wantSpent := int64(0)
			restore := func() {}
			switch mode {
			case "seal":
				p.remaining.Store(0)
			case "commit":
				restore = permissionReadOnlyDescriptor(t, path)
				wantSpent = 1
			case "cancel-after-seal":
				lease := &permissionCancelLease{p, cancel}
				v := try.To1(db.OpenVault(t.Context(), storage.VaultID{1},
					storage.KeyID{7}, lease))
				s = try.To1(New(v))
				wantSpent = 1
			case "cancel-before":
				cancel()
			case "different-candidate":
				candidate.History.Companion = []byte("other")
			case "different-marker":
				r.Base.Binding[0] ^= 1
			}
			remaining := p.remaining.Load()
			err := s.PublishPermissionBaseline(ctx, candidate, r)
			restore()
			assert.Error(err)
			if mode == "commit" {
				assert.ErrorIs(err, unix.EBADF)
			}
			if mode == "cancel-after-seal" || mode == "cancel-before" {
				assert.ErrorIs(err, context.Canceled)
			}
			assert.Equal(p.remaining.Load(), remaining-wantSpent)
			assert.That(bytes.Equal(before, try.To1(os.ReadFile(path))))
			try.To(db.Close())
			db = try.To1(storage.OpenBolt(path))
			t.Cleanup(func() { assert.NoError(db.Close()) })
			v := try.To1(
				db.OpenVault(
					t.Context(),
					storage.VaultID{1},
					storage.KeyID{7},
					p,
				),
			)
			s = try.To1(New(v))
			state := try.To1(s.ReadPermissionBaselineState(t.Context()))
			defer state.Clear()
			assert.Nil(state.Record)
			assert.That(state.Base.Candidate.Equal(c))
			assert.That(*state.Base.Marker == wallet.BaselineRecoveryMarker{
				Version: 1, Profile: wallet.BaselineRecoveryProfile,
				Binding: [32]byte{1},
			})
			try.To(v.View(func(tx storage.ReadTx) (err error) {
				defer err2.Handle(&err, nil)
				assert.ThatNot(
					try.To1(tx.HasChild([]byte(permissionNamespace))),
				)
				return nil
			}))
			assert.Equal(p.remaining.Load(), remaining-wantSpent)
		})
	}
}

func TestPermissionBaselineStoreCorruption(t *testing.T) {
	defer assert.PushTester(t)()
	for _, slot := range [][2]string{
		{historyNamespace, historyKey}, {identityNamespace, identityKey},
		{recoveryContactsNamespace, recoveryContactsKey},
		{activationNamespace, activationKey}, {baselineNamespace, baselineKey},
		{permissionNamespace, permissionKey},
	} {
		db, s, p, path := activationStore(t)
		c, r := permissionStoredBase(t, s)
		try.To(s.PublishPermissionBaseline(t.Context(), c, r))
		try.To(s.vault.Update(func(tx storage.WriteTx) (err error) {
			defer err2.Handle(&err, nil)
			ns := try.To1(tx.ChildForUpdate([]byte(slot[0])))
			try.To(ns.Put([]byte(slot[1]), []byte{0xff}))
			return nil
		}))
		remaining := p.remaining.Load()
		try.To(db.Close())
		db = try.To1(storage.OpenBolt(path))
		t.Cleanup(func() { assert.NoError(db.Close()) })
		v := try.To1(
			db.OpenVault(t.Context(), storage.VaultID{1}, storage.KeyID{7}, p),
		)
		s = try.To1(New(v))
		before := try.To1(os.ReadFile(path))
		state, err := s.ReadPermissionBaselineState(t.Context())
		assert.Error(err)
		assert.Nil(state.Record)
		assert.That(
			state.Base.Candidate.Equal(wallet.BaselineRecoveryCandidate{}),
		)
		assert.Error(s.PublishPermissionBaseline(t.Context(), c, r))
		assert.Equal(p.remaining.Load(), remaining)
		assert.That(bytes.Equal(before, try.To1(os.ReadFile(path))))
	}
}

func TestPermissionBaselineRecordEncoding(t *testing.T) {
	defer assert.PushTester(t)()
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	const private = "synthetic-private-permission"
	r := permissionRecord{Version: 1,
		Base: baselineRecord{
			Version: 1,
			Profile: wallet.BaselineRecoveryProfile,
			Binding: make([]byte, 32),
		}, Assertion: []byte(private)}
	raw := try.To1(wire.Marshal(r))
	try.To1(decodePermissionRecord(raw))
	bad := [][]byte{nil, {0xff}, make([]byte, maxPermissionRecordBytes+1),
		append(bytes.Clone(raw), 0), append([]byte{0x98, 3}, raw[1:]...),
		try.To1(wire.Marshal(map[string]string{private: private}))}
	for _, mutate := range []func(*permissionRecord){
		func(r *permissionRecord) { r.Version++ },
		func(r *permissionRecord) { r.Base.Version++ },
		func(r *permissionRecord) { r.Base.Profile = private },
		func(r *permissionRecord) { r.Base.Point++ },
		func(r *permissionRecord) { r.Base.Binding = []byte(private) },
		func(r *permissionRecord) { r.Assertion = nil },
	} {
		other := r
		mutate(&other)
		bad = append(bad, try.To1(wire.Marshal(other)))
	}
	for _, raw := range bad {
		_, err := decodePermissionRecord(raw)
		assert.Equal(err, wallet.ErrPermissionBaseline)
	}
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(private)))
}
