package wallet

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

const activationTestToken = "ED25519-V3:U1lOVEhFVElDX1NFQ1JFVA=="

type activationPort struct {
	m     ActivationMaterial
	found bool
	puts  int
	err   error
}

func (s *activationPort) RetainActivationMaterial(m ActivationMaterial) error {
	if s.err != nil {
		return s.err
	} // Inject a failed commit without publication.
	s.m, s.found = m.Clone(), true
	s.puts++
	return nil
}

func (s *activationPort) ReadActivationMaterial() (ActivationMaterial, bool, error) {
	return s.m.Clone(), s.found, s.err
}

type activationVerifier struct {
	own        []byte
	calls      int
	err        error
	panicValue any
}

func (v *activationVerifier) VerifyActivationMaterial(_ context.Context,
	own, _ []byte,
) error {
	if v.panicValue != nil {
		panic(v.panicValue)
	}
	v.own = bytes.Clone(own)
	v.calls++
	return v.err
}

func TestActivationMaterialDomain(t *testing.T) {
	defer assert.PushTester(t)()
	h := &contactHistoryPort{history: EstablishedPWHistoryV2{Role: Target,
		AcceptedRecord: []byte("accepted"), Companion: []byte("consumed")}}
	hv := &contactHistoryVerifier{}
	c := &contactPort{contacts: RecoveryContactsV2{
		OwnDeclaration: []byte("own"), PeerDeclaration: []byte("peer")}}
	w := try.To1(New([]byte("root"), []byte("local"), Target, h, hv))
	contacts := try.To1(w.RecoveryContactsV2(c, &contactVerifier{}))
	s, v := &activationPort{}, &activationVerifier{}
	a := try.To1(contacts.ActivationMaterial(s, v))
	input := ActivationMaterial{Token: []byte(activationTestToken)}
	defer clear(input.Token)
	assert.Error(a.PreserveActivationMaterial(t.Context(), input))
	h.found = true
	assert.Error(a.PreserveActivationMaterial(t.Context(), input))
	assert.Equal(v.calls, 0)
	c.found = true
	v.err = errors.New(activationTestToken)
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	assert.Equal(
		a.PreserveActivationMaterial(t.Context(), input),
		ErrInvalidActivationMaterial,
	)
	assert.ThatNot(bytes.Contains(trace.Bytes(), input.Token))
	assert.Equal(s.puts, 0)
	v.err = nil
	try.To(a.PreserveActivationMaterial(t.Context(), input))
	assert.Equal(string(v.own), "own")
	clear(input.Token)
	got, found := try.To2(a.ReadActivationMaterial(t.Context()))
	assert.That(found)
	assert.That(bytes.Equal(got.Token, []byte(activationTestToken)))
	assert.Equal(got.RecoveryStatus(), RecoveryUnconfirmed)
	clear(got.Token)
	assert.That(bytes.Equal(s.m.Token, []byte(activationTestToken)))
	v.err = errors.New(activationTestToken)
	got, found, err := a.ReadActivationMaterial(t.Context())
	assert.Equal(err, ErrCorruptActivationMaterial)
	assert.ThatNot(found)
	assert.SLen(got.Token, 0)
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(activationTestToken)))
	v.err = nil
	c.found = false
	got, found, err = a.ReadActivationMaterial(t.Context())
	assert.Equal(err, ErrCorruptActivationMaterial)
	assert.ThatNot(found)
	assert.SLen(got.Token, 0)
	c.found = true
	hv.err = errors.New("damaged history")
	assert.ErrorIs(
		a.PreserveActivationMaterial(t.Context(), s.m),
		ErrCorruptHistory,
	)
	hv.err = nil
	s.err = errors.New("commit failed")
	assert.Equal(a.PreserveActivationMaterial(t.Context(), s.m), s.err)
	got, found, err = a.ReadActivationMaterial(t.Context())
	assert.Equal(err, s.err)
	assert.ThatNot(found)
	assert.SLen(got.Token, 0)
	s.err = nil
	v.panicValue = "unexpected verifier panic"
	func() {
		defer func() { assert.Equal(recover(), v.panicValue) }()
		_ = a.PreserveActivationMaterial(t.Context(), s.m)
	}()
	assert.Equal(s.puts, 1)
}

func TestActivationMaterialConfigurationAndBounds(t *testing.T) {
	defer assert.PushTester(t)()
	var missing *RecoveryContactArchive
	for _, a := range []*RecoveryContactArchive{missing, {}} {
		archive, err := a.ActivationMaterial(
			&activationPort{},
			&activationVerifier{},
		)
		assert.Equal(err, ErrConfiguration)
		assert.Nil(archive)
	}
	for _, token := range [][]byte{
		nil, []byte("ED25519-V3:"), []byte("RSA1024:AAAA"),
		[]byte(activationTestToken + "\r\nCOMMAND"),
		[]byte("ED25519-V3:!!!!"), bytes.Repeat([]byte{'a'}, 257),
		[]byte("ED25519-V3:AAAA\x00"), []byte("ED25519-V3:AB=="),
	} {
		assert.Equal(
			(ActivationMaterial{Token: token}).Validate(),
			ErrInvalidActivationMaterial,
		)
	}
}
