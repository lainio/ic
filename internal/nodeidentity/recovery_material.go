package nodeidentity

import (
	"errors"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/key"
)

const MaxRecoveryMaterialBytes = maxRecordBytes

var ErrRecoveryMaterial = errors.New("invalid identity recovery material")

// ReadRecoveryMaterial returns owned, exact version-1 wrapped record bytes
// after strict private-file reading and authentication against an independent
// local public-key pin. The wrapping key belongs to trusted local composition;
// neither it nor the temporary signer is included in the result.
func ReadRecoveryMaterial(path string, wrappingKey, expected []byte) (
	_ []byte, err error,
) {
	defer err2.Handle(&err, nil)
	data := try.To1(readRecord(path))
	try.Out1(OpenRecoveryMaterial(data, wrappingKey, expected)).
		Handle(func(err error) error {
			clear(data)
			return err
		})
	return data, nil
}

// OpenRecoveryMaterial reconstructs the existing software signer, without
// generating a key, writing a file or granting authority. Both the independently
// retained identity-specific wrapping key and local public-key pin are required.
// Inputs are borrowed only during this call. No handle escapes on failure.
// Clearing temporary buffers cannot erase all backend/Go-heap secret copies.
func OpenRecoveryMaterial(data, wrappingKey, expected []byte) (
	_ key.Handle, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return ErrRecoveryMaterial })

	assert.SNotEmpty(expected)
	assert.SShorter(expected, 128+1)
	assert.SNotEmpty(data)
	assert.SShorter(data, MaxRecoveryMaterialBytes+1)

	backend := try.To1(newBackend(wrappingKey))
	return restoreRecord(data, backend, expected)
}
