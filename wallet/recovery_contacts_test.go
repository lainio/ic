package wallet

import (
	"bytes"
	"errors"
	"testing"

	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

// These ports probe domain composition/ownership/error boundaries. Real PW
// signatures and direct Wallet admission are exercised in internal/pw tests.
type contactHistoryPort struct {
	history EstablishedPWHistoryV2
	found   bool
	err     error
}

func (s *contactHistoryPort) RetainEstablishedPWHistoryV2(
	h EstablishedPWHistoryV2,
) error {
	s.history, s.found = h, true
	return s.err
}

func (s *contactHistoryPort) ReadEstablishedPWHistoryV2() (
	EstablishedPWHistoryV2, bool, error,
) {
	return s.history, s.found, s.err
}

type contactHistoryVerifier struct{ err error }

func (v *contactHistoryVerifier) VerifyEstablishedPWHistoryV2(_, _ []byte,
	_ EstablishedPWHistoryV2,
) error {
	return v.err
}

type contactPort struct {
	contacts RecoveryContactsV2
	found    bool
	puts     int
	err      error
}

func (s *contactPort) RetainRecoveryContactsV2(c RecoveryContactsV2) error {
	if s.err != nil {
		return s.err // Test-injected failed commit publishes nothing.
	}
	s.contacts, s.found = c, true
	s.puts++
	return nil
}

func (s *contactPort) ReadRecoveryContactsV2() (RecoveryContactsV2, bool, error) {
	return s.contacts, s.found, s.err
}

type contactVerifier struct {
	root, local []byte
	role        Role
	history     EstablishedPWHistoryV2
	err         error
	panicValue  any
}

func (v *contactVerifier) VerifyRecoveryContactsV2(root, local []byte,
	role Role, h EstablishedPWHistoryV2, _ RecoveryContactsV2,
) error {
	if v.panicValue != nil {
		panic(v.panicValue)
	}
	v.root, v.local, v.role = bytes.Clone(root), bytes.Clone(local), role
	v.history = h.Clone()
	return v.err
}

func TestRecoveryContactsDomainBoundaries(t *testing.T) {
	defer assert.PushTester(t)()
	history := EstablishedPWHistoryV2{Role: Target,
		AcceptedRecord: []byte("accepted"), Companion: []byte("consumed")}
	h := &contactHistoryPort{history: history}
	hv := &contactHistoryVerifier{}
	s, v := &contactPort{}, &contactVerifier{}
	root, local := []byte("independent root"), []byte("local target")
	w := try.To1(New(root, local, Target, h, hv))
	a := try.To1(w.RecoveryContactsV2(s, v))
	clear(root)
	clear(local)
	candidate := RecoveryContactsV2{OwnDeclaration: []byte("own"),
		PeerDeclaration: []byte("peer")}
	assert.Equal(a.PreserveRecoveryContactsV2(candidate), ErrInvalidRecoveryContacts)
	assert.Equal(s.puts, 0)
	s.contacts, s.found = candidate, true // Occupied but history is absent.
	got, found, err := a.ReadRecoveryContactsV2()
	assert.Equal(err, ErrCorruptRecoveryContacts)
	assert.ThatNot(found)
	assert.DeepEqual(got, RecoveryContactsV2{})
	h.found, s.found = true, false
	for _, bad := range []RecoveryContactsV2{
		{}, {OwnDeclaration: candidate.OwnDeclaration},
		{PeerDeclaration: candidate.PeerDeclaration},
		{OwnDeclaration: make([]byte, MaxRecoveryContactBytes+1),
			PeerDeclaration: candidate.PeerDeclaration},
		{OwnDeclaration: candidate.OwnDeclaration,
			PeerDeclaration: make([]byte, MaxRecoveryContactBytes+1)},
	} {
		assert.Equal(a.PreserveRecoveryContactsV2(bad), ErrInvalidRecoveryContacts)
	}
	v.err = errors.New("test verifier failure")
	assert.Equal(a.PreserveRecoveryContactsV2(candidate), ErrInvalidRecoveryContacts)
	assert.Equal(s.puts, 0)
	v.err = nil
	try.To(a.PreserveRecoveryContactsV2(candidate))
	expected := candidate.Clone()
	clear(candidate.OwnDeclaration)
	clear(candidate.PeerDeclaration)
	assert.Equal(string(v.root), "independent root")
	assert.Equal(string(v.local), "local target")
	assert.Equal(v.role, Target)
	assert.DeepEqual(v.history, history)
	got, found = try.To2(a.ReadRecoveryContactsV2())
	assert.That(found)
	assert.DeepEqual(got, expected)
	assert.Equal(got.RecoveryStatus(), RecoveryUnconfirmed)
	clear(got.OwnDeclaration)
	clear(got.PeerDeclaration)
	assert.DeepEqual(s.contacts, expected)
	v.err = errors.New("stored evidence corrupt")
	got, found, err = a.ReadRecoveryContactsV2()
	assert.Equal(err, ErrCorruptRecoveryContacts)
	assert.ThatNot(found)
	assert.DeepEqual(got, RecoveryContactsV2{})
	v.err = nil
	for _, port := range []*error{&h.err, &s.err} {
		failure := errors.New("test storage failure")
		*port = failure
		assert.Equal(a.PreserveRecoveryContactsV2(expected), failure)
		got, found, err = a.ReadRecoveryContactsV2()
		assert.Equal(err, failure)
		assert.ThatNot(found)
		assert.DeepEqual(got, RecoveryContactsV2{})
		*port = nil
	}
	hv.err = errors.New("history no longer authenticates")
	assert.ErrorIs(a.PreserveRecoveryContactsV2(expected), ErrCorruptHistory)
	got, found, err = a.ReadRecoveryContactsV2()
	assert.ErrorIs(err, ErrCorruptHistory)
	assert.ThatNot(found)
	assert.DeepEqual(got, RecoveryContactsV2{})
	hv.err = nil
	assert.Equal(s.puts, 1)
	v.panicValue = "unexpected verifier panic"
	func() {
		defer func() { assert.Equal(recover(), v.panicValue) }()
		_ = a.PreserveRecoveryContactsV2(expected)
	}()
	for _, cfg := range []struct {
		w *Wallet
		s RecoveryContactsStore
		v RecoveryContactsVerifier
	}{{nil, s, v}, {w, nil, v}, {w, s, nil}, {&Wallet{}, s, v}} {
		archive, err := cfg.w.RecoveryContactsV2(cfg.s, cfg.v)
		assert.Equal(err, ErrConfiguration)
		assert.Nil(archive)
	}
}
