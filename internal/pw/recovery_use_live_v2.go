package pw

import (
	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/pw/internal/recoveryhttp"
)

// recoveryHTTPClient pins the destination from independently authenticated
// local binding. SendUse, Post, ReceiveUse and TimeoutUse remain explicit.
func recoveryHTTPClient(u *recoveryUseV2, socket string) (
	_ *recoveryhttp.Client, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.NotNil(u, errRecoveryUse)
	client := try.To1(recoveryhttp.NewClient(u.binding.Hostname, socket))
	return client, nil
}
