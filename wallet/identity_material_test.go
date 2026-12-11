package wallet

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/nodeidentity"
)

// Test composition retains only a wrapping key, never a signer. Every admission
// and readback invokes the real nodeidentity checks against Wallet's local pin.
type materialVerifier struct{ wrappingKey []byte }

func (v materialVerifier) VerifyIdentityMaterial(local, raw []byte) error {
	_, err := nodeidentity.OpenRecoveryMaterial(raw, v.wrappingKey, local)
	return err
}

type materialStore struct {
	material IdentityMaterial
	found    bool
	puts     int
}

func (s *materialStore) RetainIdentityMaterial(m IdentityMaterial) error {
	s.material, s.found = m, true
	s.puts++
	return nil
}

func (s *materialStore) ReadIdentityMaterial() (IdentityMaterial, bool, error) {
	return s.material, s.found, nil
}

func TestIdentityMaterialAdmissionAndReadback(t *testing.T) {
	defer assert.PushTester(t)()
	unlock := make([]byte, 32)
	try.To1(rand.Read(unlock))
	defer clear(unlock)
	path := filepath.Join(t.TempDir(), "identity.json")
	public := try.To1(try.To1(nodeidentity.Create(path, unlock)).CBORPublicKey())
	raw := try.To1(nodeidentity.ReadRecoveryMaterial(path, unlock, public))
	defer clear(raw)
	otherPath := filepath.Join(t.TempDir(), "other.json")
	otherPublic := try.To1(try.To1(nodeidentity.Create(otherPath, unlock)).CBORPublicKey())
	other := try.To1(nodeidentity.ReadRecoveryMaterial(otherPath, unlock, otherPublic))
	defer clear(other)
	var record struct {
		Version       int    `json:"version"`
		PublicKey     []byte `json:"public_key"`
		WrappedHandle []byte `json:"wrapped_handle"`
	}
	try.To(json.Unmarshal(raw, &record))
	record.WrappedHandle[20] ^= 1
	tampered := try.To1(json.Marshal(record))
	record.WrappedHandle[20] ^= 1
	record.Version = 2
	unsupported := try.To1(json.Marshal(record))
	wrong := bytes.Clone(unlock)
	wrong[0] ^= 1
	defer clear(wrong)

	for _, tc := range []struct {
		name              string
		data, secret, pin []byte
	}{
		{"missing", nil, unlock, public},
		{"oversized", make([]byte, MaxIdentityMaterialBytes+1), unlock, public},
		{"malformed", []byte("private-input"), unlock, public},
		{"tampered", tampered, unlock, public},
		{"unsupported", unsupported, unlock, public},
		{"wrong key", raw, wrong, public},
		{"missing key", raw, nil, public},
		{"short key", raw, unlock[:31], public},
		{"long key", raw, make([]byte, 33), public},
		{"wrong pin", raw, unlock, otherPublic},
		{"different identity same key", other, unlock, public},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer assert.PushTester(t)()
			store := &materialStore{}
			w := &Wallet{local: bytes.Clone(tc.pin)}
			a := try.To1(w.IdentityMaterial(store, materialVerifier{tc.secret}))
			m := IdentityMaterial{tc.data}
			assert.Equal(a.PreserveIdentityMaterial(m), ErrInvalidIdentityMaterial)
			assert.Equal(store.puts, 0)
			store.material, store.found = m, true // Corrupt persistence boundary.
			got, found, err := a.ReadIdentityMaterial()
			assert.Equal(err, ErrCorruptIdentityMaterial)
			assert.ThatNot(found)
			assert.SNil(got.WrappedRecord)
		})
	}

	store := &materialStore{}
	w := &Wallet{local: bytes.Clone(public)}
	a := try.To1(w.IdentityMaterial(store, materialVerifier{unlock}))
	w.local[0] ^= 1 // Archive owns the original independent pin.
	missing, found := try.To2(a.ReadIdentityMaterial())
	assert.ThatNot(found)
	assert.SNil(missing.WrappedRecord)
	input := IdentityMaterial{bytes.Clone(raw)}
	try.To(a.PreserveIdentityMaterial(input))
	clear(input.WrappedRecord)
	got, found := try.To2(a.ReadIdentityMaterial())
	assert.That(found)
	assert.That(bytes.Equal(got.WrappedRecord, raw))
	assert.Equal(got.RecoveryStatus(), RecoveryUnconfirmed)
	clear(got.WrappedRecord)
	assert.That(bytes.Equal(store.material.WrappedRecord, raw))
	for _, pin := range [][]byte{nil, make([]byte, 129)} {
		_, err := (&Wallet{local: pin}).IdentityMaterial(store,
			materialVerifier{unlock})
		assert.Equal(err, ErrConfiguration)
	}
}
