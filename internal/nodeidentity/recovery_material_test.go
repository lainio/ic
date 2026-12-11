package nodeidentity

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/key"
)

func TestRecoveryMaterialBytes(t *testing.T) {
	defer assert.PushTester(t)()
	unlock := make([]byte, 32)
	try.To1(rand.Read(unlock))
	defer clear(unlock)
	path := filepath.Join(t.TempDir(), "identity.json")
	public := try.To1(try.To1(Create(path, unlock)).CBORPublicKey())
	raw := try.To1(ReadRecoveryMaterial(path, unlock, public))
	assert.That(bytes.Equal(raw, try.To1(os.ReadFile(path))))
	try.To(os.Remove(path))
	missing, err := ReadRecoveryMaterial(path, unlock, public)
	assert.ErrorIs(err, os.ErrNotExist)
	assert.SNil(missing)
	handle := try.To1(OpenRecoveryMaterial(raw, unlock, public))
	clear(raw) // The recovered handle owns its key material.
	challenge := make([]byte, 32)
	try.To1(rand.Read(challenge))
	signature := key.Signature(try.To1(handle.Sign(challenge)))
	assert.That(signature.Verify(public, challenge))
}

func TestRecoveryMaterialRejects(t *testing.T) {
	defer assert.PushTester(t)()
	unlock := make([]byte, 32)
	try.To1(rand.Read(unlock))
	defer clear(unlock)
	path := filepath.Join(t.TempDir(), "identity.json")
	public := try.To1(try.To1(Create(path, unlock)).CBORPublicKey())
	raw := try.To1(ReadRecoveryMaterial(path, unlock, public))
	defer clear(raw)
	otherPath := filepath.Join(t.TempDir(), "other.json")
	otherPublic := try.To1(try.To1(Create(otherPath, unlock)).CBORPublicKey())
	other := try.To1(ReadRecoveryMaterial(otherPath, unlock, otherPublic))
	defer clear(other)
	wrong := bytes.Clone(unlock)
	wrong[0] ^= 1
	defer clear(wrong)
	var stored record
	try.To(json.Unmarshal(raw, &stored))
	stored.WrappedHandle[20] ^= 1
	tampered := try.To1(json.Marshal(stored))
	stored.WrappedHandle[20] ^= 1
	stored.Version = 2
	unsupported := try.To1(json.Marshal(stored))

	for _, tc := range []struct {
		name              string
		data, secret, pin []byte
	}{
		{"missing", nil, unlock, public},
		{"oversized", make([]byte, MaxRecoveryMaterialBytes+1), unlock, public},
		{"malformed", []byte(`{"private-input":"secret"}`), unlock, public},
		{"tampered", tampered, unlock, public},
		{"unsupported", unsupported, unlock, public},
		{"wrong key", raw, wrong, public},
		{"missing key", raw, nil, public},
		{"short key", raw, unlock[:31], public},
		{"long key", raw, make([]byte, 33), public},
		{"missing pin", raw, unlock, nil},
		{"wrong pin", raw, unlock, otherPublic},
		{"different identity same key", other, unlock, public},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer assert.PushTester(t)()
			handle, err := OpenRecoveryMaterial(tc.data, tc.secret, tc.pin)
			assert.INil(handle)
			assert.Equal(err, ErrRecoveryMaterial)
		})
	}
	try.To(os.Chmod(path, 0644))
	material, err := ReadRecoveryMaterial(path, unlock, public)
	assert.Error(err)
	assert.SNil(material)
	try.To(os.Chmod(path, 0600))
	material, err = ReadRecoveryMaterial(path, unlock, otherPublic)
	assert.Equal(err, ErrRecoveryMaterial)
	assert.SNil(material)
}
