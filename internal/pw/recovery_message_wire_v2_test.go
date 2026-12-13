package pw

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

func signedMessage(
	t *testing.T,
	p recoveryMessagePayloadV2,
	signer key.Handle,
	purpose string,
) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(wire.Marshal(signedRecoveryMessageV2{Payload: p,
		Signature: try.To1(signRecoveryUse(signer, purpose, p))}))
}

func signedMessageReceipt(
	t *testing.T,
	p recoveryReceiptPayloadV2,
	signer key.Handle,
	purpose string,
) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(wire.Marshal(signedRecoveryReceiptV2{Payload: p,
		Signature: try.To1(signRecoveryUse(signer, purpose, p))}))
}

func TestRecoveryMessageWireV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := readyMessagePair(t, wallet.Requester)
	sender, recipient := messageComponent(
		t,
		f.initiator,
	), messageComponent(
		t,
		f.responder,
	)
	b, _ := try.To2(sender.snapshot())
	raw := try.To1(sender.Prepare(t.Context(), recoveryTestText))
	p := try.To1(verifyRecoveryMessage(raw, b))
	for _, mode := range []string{
		"root", "origin", "sender", "recipient", "direction", "session",
		"version", "purpose", "signer", "signature", "payload", "utf8",
		"empty", "long", "trailing", "noncanonical", "oversize",
	} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			var changed recoveryMessagePayloadV2
			try.To(wire.UnmarshalCanonical(&changed, try.To1(wire.Marshal(p))))
			signer, purpose := f.initiator.u.signer, recoveryMessagePurposeV2
			switch mode {
			case "root":
				changed.Binding.Root = changed.Binding.Sender
			case "origin":
				changed.Binding.AcceptedDigest[0] ^= 1
			case "sender":
				changed.Binding.Sender = changed.Binding.Recipient
			case "recipient":
				changed.Binding.Recipient = changed.Binding.Sender
			case "direction":
				changed.Binding.Sender, changed.Binding.Recipient =
					changed.Binding.Recipient, changed.Binding.Sender
			case "session":
				changed.Binding.Session[0] ^= 1
			case "version":
				changed.Binding.Version = 2
			case "purpose":
				purpose = recoveryReceiptPurposeV2
			case "signer":
				signer = f.responder.u.signer
			case "empty":
				changed.Text = ""
			case "long":
				changed.Text = strings.Repeat("a", 257)
			case "utf8":
				changed.Text = string([]byte{0xff})
			}
			bad := signedMessage(t, changed, signer, purpose)
			switch mode {
			case "signature":
				bad[len(bad)-1] ^= 1
			case "payload":
				var s signedRecoveryMessageV2
				try.To(wire.UnmarshalCanonical(&s, bad))
				s.Payload.Text = "altered"
				bad = try.To1(wire.Marshal(s))
			case "trailing":
				bad = append(bad, 0)
			case "noncanonical":
				bad = append([]byte{0x98, 0x02}, bad[1:]...)
			case "oversize":
				bad = make([]byte, recoveryuse.MaxMessageBytes+1)
			}
			f.responder.d.messageUnchanged(t, func() {
				receipt, err := recipient.Accept(t.Context(), bad)
				assert.Error(err)
				assert.SNil(receipt)
			})
		})
	}
	for _, text := range []string{
		"", "a",
	} {
		_, err := sender.Prepare(t.Context(), text)
		assert.Error(err)
	}
	receipt := try.To1(recipient.Accept(t.Context(), raw))
	// A second valid signature is a different immutable message, even when text matches.
	variant := signedMessage(
		t,
		p,
		f.initiator.u.signer,
		recoveryMessagePurposeV2,
	)
	assert.ThatNot(bytes.Equal(variant, raw))
	try.To1(verifyRecoveryMessage(variant, b))
	f.responder.d.messageUnchanged(t, func() {
		_, err := recipient.Accept(t.Context(), variant)
		assert.Error(err)
		different := p
		different.Text = "different"
		_, err = recipient.Accept(
			t.Context(),
			signedMessage(
				t,
				different,
				f.initiator.u.signer,
				recoveryMessagePurposeV2,
			),
		)
		assert.Error(err)
	})
	f.initiator.d.messageUnchanged(t, func() {
		_, err := sender.Prepare(t.Context(), "different")
		assert.Error(err)
		for _, mode := range []string{
			"digest", "session", "direction", "root", "origin", "purpose",
			"signer", "signature", "trailing", "oversize", "variant",
		} {
			expected := recoveryReceiptFor(b, raw)
			var changed recoveryReceiptPayloadV2
			try.To(
				wire.UnmarshalCanonical(
					&changed,
					try.To1(wire.Marshal(expected)),
				),
			)
			signer, purpose := f.responder.u.signer, recoveryReceiptPurposeV2
			switch mode {
			case "digest":
				changed.EnvelopeDigest[0] ^= 1
			case "session":
				changed.Binding.Session[0] ^= 1
			case "direction":
				changed.Binding.Sender, changed.Binding.Recipient =
					changed.Binding.Recipient, changed.Binding.Sender
			case "root":
				changed.Binding.Root = changed.Binding.Sender
			case "origin":
				changed.Binding.AcceptedDigest[0] ^= 1
			case "purpose":
				purpose = recoveryMessagePurposeV2
			case "signer":
				signer = f.initiator.u.signer
			case "variant":
				changed = recoveryReceiptFor(b, variant)
			}
			bad := signedMessageReceipt(t, changed, signer, purpose)
			switch mode {
			case "signature":
				bad[len(bad)-1] ^= 1
			case "trailing":
				bad = append(bad, 0)
			case "oversize":
				bad = make([]byte, recoveryuse.MaxMessageBytes+1)
			}
			assert.Error(sender.ObserveReceipt(t.Context(), bad))
		}
	})
	try.To(sender.ObserveReceipt(t.Context(), receipt))
}

func TestRecoveryMessageCorruptAndSecurityIndependentV2(t *testing.T) {
	for _, mode := range []string{
		"signature", "receipt", "version", "trailing", "oversize",
		"wrong-kind", "session", "permission", "deny-set",
	} {
		t.Run(mode, func(t *testing.T) {
			defer assert.PushTester(t)()
			f := readyMessagePair(t, wallet.Requester)
			e := f.responder
			m := messageComponent(t, e)
			raw := try.To1(
				messageComponent(
					t,
					f.initiator,
				).Prepare(t.Context(), recoveryTestText),
			)
			try.To1(m.Accept(t.Context(), raw))
			record := try.To1(m.Read(t.Context()))
			switch mode {
			case "signature":
				record.Envelope[len(record.Envelope)-1] ^= 1
			case "receipt":
				record.Receipt[len(record.Receipt)-1] ^= 1
			case "version":
				record.Version = 2
			}
			switch mode {
			case "permission":
				putRecord(
					t,
					e.d.vault,
					inactiveRecoveryNamespace,
					[]byte(inactivePermissionKey),
					[]byte{0xff},
				)
			case "deny-set":
				permissionPutRoot(
					t,
					e.d.vault,
					"local-denied-peers-v1",
					[]byte{0xff},
				)
			case "session":
				session := try.To1(e.u.Read())
				session.Response[len(session.Response)-1] ^= 1
				permissionPutRoot(
					t,
					e.d.vault,
					recoveryuse.Key,
					try.To1(wire.Marshal(session)),
				)
			case "wrong-kind":
				try.To(e.d.vault.Update(func(tx storage.WriteTx) (err error) {
					defer err2.Handle(&err, nil)
					try.To(tx.Delete([]byte(recoveryMessageKey)))
					try.To1(tx.EnsureChild([]byte(recoveryMessageKey)))
					return nil
				}))
			default:
				encoded := try.To1(wire.Marshal(record))
				if mode == "trailing" {
					encoded = append(encoded, 0)
				}
				if mode == "oversize" {
					encoded = make([]byte, recoveryMessageRecordLimit+1)
				}
				permissionPutRoot(t, e.d.vault, recoveryMessageKey, encoded)
			}
			e.d.messageUnchanged(t, func() {
				_, err := m.Read(t.Context())
				assert.Error(err)
				_, err = m.Accept(t.Context(), raw)
				assert.Error(err)
			})
			if mode != "permission" && mode != "deny-set" {
				// Security does not decode messages, use a signer, Wallet or Tor.
				e.u.signer = nil
				try.To(f.standby.Close())
				try.To(e.survivor.wallet.db.Close())
				try.To1(e.security("deny"))
				try.To1(e.security("delete"))
			}
		})
	}
}

func TestRecoveryMessageFreshDestinationAndBoundsV2(t *testing.T) {
	defer assert.PushTester(t)()
	d := newRestoreDestination(t)
	permissionPutRoot(t, d.vault, recoveryMessageKey, []byte{1})
	err := d.vault.View(func(tx storage.ReadTx) (err error) {
		defer assert.PushAsserter(assert.Plain)()
		defer err2.Handle(&err, nil)
		try.To(requireInactiveDestination(tx))
		return nil
	})
	assert.Error(err)
	for _, text := range []string{"a", strings.Repeat("é", 128)} {
		f := readyMessagePair(t, wallet.Target)
		sender, recipient := messageComponent(
			t,
			f.initiator,
		), messageComponent(
			t,
			f.responder,
		)
		raw := try.To1(sender.Prepare(t.Context(), text))
		assert.SShorter(raw, recoveryuse.MaxMessageBytes+1)
		receipt := try.To1(recipient.Accept(t.Context(), raw))
		assert.SShorter(receipt, recoveryuse.MaxMessageBytes+1)
		try.To(sender.ObserveReceipt(t.Context(), receipt))
	}
}

func TestRecoveryMessageExactTranscriptAndDiagnosticsV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := readyMessagePair(t, wallet.Requester)
	i, r := f.initiator, f.responder
	sender, recipient := messageComponent(t, i), messageComponent(t, r)
	b, _ := try.To2(sender.snapshot())
	hypothetical := signedMessage(
		t,
		recoveryMessagePayloadV2{Binding: b, Text: recoveryTestText},
		i.u.signer,
		recoveryMessagePurposeV2,
	)
	receipt := signedMessageReceipt(
		t,
		recoveryReceiptFor(b, hypothetical),
		r.u.signer,
		recoveryReceiptPurposeV2,
	)
	i.d.messageUnchanged(
		t,
		func() { assert.Error(sender.ObserveReceipt(t.Context(), receipt)) },
	)
	raw := try.To1(sender.Prepare(t.Context(), recoveryTestText))
	for _, m := range []*recoveryMessageV2{sender, recipient} {
		if m == sender {
			_, err := m.Accept(t.Context(), raw)
			assert.Error(err)
		} else {
			_, err := m.Prepare(t.Context(), recoveryTestText)
			assert.Error(err)
			assert.Error(m.ObserveReceipt(t.Context(), receipt))
		}
	}
	marker := "synthetic-private-decoder-marker"
	var trace bytes.Buffer
	old := err2.ErrorTracer()
	err2.SetErrorTracer(&trace)
	defer err2.SetErrorTracer(old)
	r.d.messageUnchanged(t, func() {
		bad := try.To1(wire.Marshal([]any{marker, marker}))
		_, err := recipient.Accept(t.Context(), bad)
		assert.Error(err)
	})
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(marker)))
	assert.ThatNot(bytes.Contains(trace.Bytes(), []byte(recoveryTestText)))
	// A valid new response signature over the SAME logical request creates a
	// distinct exact transcript. It cannot authorize the previously saved slot.
	session := try.To1(i.u.Read())
	request := try.To1(verifyRecoveryUseRequest(session.Request, i.u.binding))
	variant := signedUseResponse(
		t,
		recoveryUseResponse(request, session.Request),
		r.u.signer,
		recoveryUseResponsePurposeV2,
	)
	assert.ThatNot(bytes.Equal(variant, session.Response))
	session.Response = variant
	permissionPutRoot(
		t,
		i.d.vault,
		recoveryuse.Key,
		try.To1(wire.Marshal(session)),
	)
	try.To1(i.u.Read()) // Transcript itself is still fully authentic.
	i.d.messageUnchanged(t, func() {
		_, err := sender.Read(t.Context())
		assert.Error(err)
		_, err = sender.Prepare(t.Context(), recoveryTestText)
		assert.Error(err)
		assert.Error(sender.ObserveReceipt(t.Context(), receipt))
	})
	i.u.Close()
	_, err := sender.Read(t.Context())
	assert.Error(err)
}
