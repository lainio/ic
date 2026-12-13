package recoveryuse

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
)

// Only this slot's Get/Put are implemented. Atomic rollback is exercised with
// actual encrypted Bolt and actual Deny/Delete in the PW integration tests.
type slot struct {
	storage.WriteTx
	raw     []byte
	found   bool
	puts    int
	failure error
}

func (s *slot) Get([]byte) ([]byte, bool, error) {
	return bytes.Clone(s.raw), s.found, s.failure
}

func (s *slot) Put(_, raw []byte) error {
	s.puts++
	s.raw, s.found = bytes.Clone(raw), true
	return nil
}

func public(t *testing.T) key.Public {
	t.Helper()
	defer assert.PushTester(t)()
	private := try.To1(ecdh.P256().GenerateKey(rand.Reader))
	point := private.PublicKey().Bytes()
	return try.To1(wire.Marshal(map[int]any{
		1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:],
	}))
}

func TestRecordCancellationAndOwnership(t *testing.T) {
	defer assert.PushTester(t)()
	root, local, peer := public(t), public(t), public(t)
	s := &slot{}
	assert.ThatNot(try.To1(CancelInTx(s, root, local, peer)))
	assert.Equal(s.puts, 0)
	r := Record{Version: 1, Binding: Binding{Root: root, Local: local,
		Peer: peer, AcceptedDigest: make([]byte, 32), Initiator: local},
		State: Ready, Request: []byte{1}, Response: []byte{2}}
	try.To(Put(s, r))
	before := bytes.Clone(s.raw)
	got := try.To1(Read(s, root, local))
	got.Request[0] = 9
	assert.That(bytes.Equal(before, s.raw))
	assert.ThatNot(try.To1(CancelInTx(s, root, local, root)))
	assert.Equal(s.puts, 1)
	assert.That(try.To1(CancelInTx(s, root, local, peer)))
	got = try.To1(Read(s, root, local))
	assert.Equal(got.State, Canceled)
	assert.SLen(got.Request, 0)
	assert.SLen(got.Response, 0)
	assert.SLen(got.PreviousNonce, 0)
	assert.ThatNot(try.To1(CancelInTx(s, root, local, peer)))
	assert.Equal(s.puts, 2)
	s.failure = errors.New("test storage failure")
	_, err := CancelInTx(s, root, local, peer)
	assert.Equal(err, s.failure)
}

func TestRecordCanonicalBoundsAndBinding(t *testing.T) {
	defer assert.PushTester(t)()
	root, local, peer := public(t), public(t), public(t)
	r := Record{Version: 1, Binding: Binding{Root: root, Local: local,
		Peer: peer, AcceptedDigest: make([]byte, 32), Initiator: local},
		State: Await, Request: []byte{1}}
	valid := try.To1(wire.Marshal(r))
	for _, mutate := range []func(*Record){
		func(r *Record) { r.Version++ },
		func(r *Record) { r.Binding.Root = peer },
		func(r *Record) { r.Binding.Local = peer },
		func(r *Record) { r.Binding.Peer = []byte{1} },
		func(r *Record) { r.Binding.Peer = local },
		func(r *Record) { r.Binding.Initiator = root },
		func(r *Record) { r.Binding.AcceptedDigest = nil },
		func(r *Record) { r.Attempt = 2 },
		func(r *Record) { r.PreviousNonce = make([]byte, 32) },
		func(r *Record) { r.Attempt = 1 },
		func(r *Record) { r.State = "unknown" },
		func(r *Record) { r.State = Idle },
		func(r *Record) { r.State = Canceled },
		func(r *Record) { r.State = Ready },
		func(r *Record) { r.State = Seen },
		func(r *Record) { r.Request = nil },
		func(r *Record) { r.Response = []byte{1} },
		func(r *Record) { r.Request = make([]byte, MaxMessageBytes+1) },
	} {
		var bad Record
		try.To(wire.UnmarshalCanonical(&bad, valid))
		mutate(&bad)
		s := &slot{raw: try.To1(wire.Marshal(bad)), found: true}
		_, err := Read(s, root, local)
		assert.Error(err)
		_, err = CancelInTx(s, root, local, peer)
		assert.Error(err)
		assert.Equal(s.puts, 0)
	}
	for _, raw := range [][]byte{nil, {0xff}, make([]byte, MaxRecordBytes+1),
		append(bytes.Clone(valid), 0), append([]byte{0x98, 0x07}, valid[1:]...)} {
		s := &slot{raw: raw, found: true}
		_, err := Read(s, root, local)
		assert.Error(err)
		assert.Equal(s.puts, 0)
	}
}
