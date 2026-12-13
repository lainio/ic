package pw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/policy"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/key"
	"github.com/lainio/ic/storage"
	"github.com/lainio/ic/wallet"
)

const recoveryTestText = "Disposable recovery text ✓"

func messageComponent(t *testing.T, e *useEndpoint) *recoveryMessageV2 {
	t.Helper()
	defer assert.PushTester(t)()
	return try.To1(newRecoveryMessageV2(e.u))
}

func readyMessagePair(t *testing.T, role wallet.Role) *usePair {
	t.Helper()
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, role, false)
	f.initiator.authorize(t)
	f.responder.authorize(t)
	request := try.To1(f.initiator.u.SendUse(t.Context()))
	response := try.To1(f.responder.u.RespondUse(t.Context(), request))
	try.To(f.initiator.u.ReceiveUse(t.Context(), response))
	return f
}

func TestRecoveryMessageBothRolesV2(t *testing.T) {
	for _, role := range []wallet.Role{wallet.Requester, wallet.Target} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newRecoveryUsePair(t, role, false)
			i, r := f.initiator, f.responder
			sender, recipient := messageComponent(t, i), messageComponent(t, r)
			i.authorize(t)
			r.authorize(t)
			i.d.messageUnchanged(t, func() {
				raw, err := sender.Prepare(t.Context(), recoveryTestText)
				assert.Error(err)
				assert.SNil(raw)
				assert.Error(sender.ObserveReceipt(t.Context(), []byte{1}))
			})
			request := try.To1(i.u.SendUse(t.Context()))
			p := try.To1(verifyRecoveryUseRequest(request, i.u.binding))
			// Correct recovered keys and local holdings cannot substitute for Seen.
			hypothetical := signedUseResponse(
				t,
				recoveryUseResponse(p, request),
				r.u.signer,
				recoveryUseResponsePurposeV2,
			)
			digest := key.HashTagged(recoverySessionDigestV2,
				try.To1(wire.Marshal([]any{uint8(1), request, hypothetical})))
			b := recoveryMessageBindingV2{Version: 1, Root: i.u.binding.Root,
				AcceptedDigest: i.u.binding.AcceptedDigest, Sender: i.u.binding.Initiator,
				Recipient: i.u.binding.Responder, Session: digest[:]}
			early := signedMessage(
				t,
				recoveryMessagePayloadV2{Binding: b, Text: recoveryTestText},
				i.u.signer,
				recoveryMessagePurposeV2,
			)
			r.d.messageUnchanged(t, func() {
				raw, err := recipient.Accept(t.Context(), early)
				assert.Error(err)
				assert.SNil(raw)
			})
			response := try.To1(r.u.RespondUse(t.Context(), request))
			_, err := sender.Prepare(t.Context(), recoveryTestText)
			assert.Error(
				err,
			) // Await is insufficient even when the recipient is Seen.
			try.To(i.u.ReceiveUse(t.Context(), response))
			for _, e := range []*useEndpoint{i, r} {
				try.To(e.survivor.wallet.db.Close())
			}
			frameI, frameR := messageEvidenceFrame(
				t,
				i,
			), messageEvidenceFrame(
				t,
				r,
			)
			evidenceI := try.To1(wire.Marshal(try.To1(i.u.Read())))
			evidenceR := try.To1(wire.Marshal(try.To1(r.u.Read())))
			si, sr := i.d.lease.remaining.Load(), r.d.lease.remaining.Load()
			var envelope []byte
			r.d.messageUnchanged(
				t,
				func() { envelope = try.To1(sender.Prepare(t.Context(), recoveryTestText)) },
			)
			assert.Equal(i.d.lease.remaining.Load(), si-1)
			// Returned bytes do not alias saved state.
			saved := bytes.Clone(envelope)
			clear(envelope)
			i.d.messageUnchanged(t, func() {
				envelope = try.To1(
					sender.Prepare(t.Context(), recoveryTestText),
				)
				assert.That(bytes.Equal(envelope, saved))
			})
			var receipt []byte
			i.d.messageUnchanged(
				t,
				func() { receipt = try.To1(recipient.Accept(t.Context(), envelope)) },
			)
			assert.Equal(r.d.lease.remaining.Load(), sr-1)
			savedReceipt := bytes.Clone(receipt)
			clear(envelope)
			clear(receipt)
			r.d.messageUnchanged(t, func() {
				receipt = try.To1(recipient.Accept(t.Context(), saved))
				assert.That(bytes.Equal(receipt, savedReceipt))
			})
			assert.SLen(try.To1(sender.Read(t.Context())).Receipt, 0)
			r.d.messageUnchanged(
				t,
				func() { try.To(sender.ObserveReceipt(t.Context(), receipt)) },
			)
			assert.Equal(i.d.lease.remaining.Load(), si-2)
			i.d.messageUnchanged(t, func() {
				try.To(sender.ObserveReceipt(t.Context(), receipt))
				_, err := sender.Prepare(t.Context(), recoveryTestText)
				assert.Error(err) // Documented after-ACK refusal.
				_, err = sender.Prepare(t.Context(), "different")
				assert.Error(err)
			})
			for _, e := range []*useEndpoint{i, r} {
				e.reopen(t)
				m := messageComponent(t, e)
				record := try.To1(m.Read(t.Context()))
				assert.That(bytes.Equal(record.Envelope, saved))
				assert.That(bytes.Equal(record.Receipt, savedReceipt))
				clear(record.Envelope)
				clear(record.Receipt)
				assert.That(
					bytes.Equal(try.To1(m.Read(t.Context())).Envelope, saved),
				)
				e.noLegacy(t)
			}
			assert.That(bytes.Equal(frameI, messageEvidenceFrame(t, i)))
			assert.That(bytes.Equal(frameR, messageEvidenceFrame(t, r)))
			assert.That(
				bytes.Equal(
					evidenceI,
					try.To1(wire.Marshal(try.To1(i.u.Read()))),
				),
			)
			assert.That(
				bytes.Equal(
					evidenceR,
					try.To1(wire.Marshal(try.To1(r.u.Read()))),
				),
			)
		})
	}
}

func TestRecoveryMessageSecurityV2(t *testing.T) {
	for _, action := range []string{"deny", "delete"} {
		for _, phase := range []string{
			"before-prepare", "before-accept", "after-inbox", "before-ack",
		} {
			t.Run(action+"/"+phase, func(t *testing.T) {
				defer assert.PushTester(t)()
				f := readyMessagePair(t, wallet.Requester)
				i, r := f.initiator, f.responder
				sender, recipient := messageComponent(
					t,
					i,
				), messageComponent(
					t,
					r,
				)
				var envelope, receipt []byte
				if phase != "before-prepare" {
					envelope = try.To1(
						sender.Prepare(t.Context(), recoveryTestText),
					)
				}
				if phase == "after-inbox" || phase == "before-ack" {
					receipt = try.To1(recipient.Accept(t.Context(), envelope))
				}
				e := i
				if phase == "before-accept" || phase == "after-inbox" {
					e = r
				}
				for _, endpoint := range []*useEndpoint{i, r} {
					try.To(endpoint.survivor.wallet.db.Close())
				}
				try.To1(e.security(action))
				e.state(t, recoveryuse.Canceled)
				b := e.u.recordBinding()
				e.d.owner.Lock()
				try.To1(policy.AllowLocal(e.d.vault, b.Root, b.Local, b.Peer))
				e.d.owner.Unlock()
				e.d.messageUnchanged(t, func() {
					m := messageComponent(t, e)
					_, err := m.Read(t.Context())
					assert.Error(err)
					_, err = m.Prepare(t.Context(), recoveryTestText)
					assert.Error(err)
					_, err = m.Accept(t.Context(), envelope)
					assert.Error(err)
					assert.Error(m.ObserveReceipt(t.Context(), receipt))
				})
				if phase == "after-inbox" {
					// No remote policy oracle: emitted receipt remains authentic history.
					try.To(sender.ObserveReceipt(t.Context(), receipt))
				}
				try.To(e.d.vault.View(func(tx storage.ReadTx) (err error) {
					defer err2.Handle(&err, nil)
					h := try.To1(
						readLocalHistoryV2(
							tx,
							e.survivor.root,
							e.survivor.local,
							e.survivor.role == wallet.Requester,
						),
					)
					assert.Equal(h.held, action == "deny")
					p := try.To1(readInactivePermission(tx))
					assert.Equal(p.State == recoveryDeleted, action == "delete")
					return nil
				}))
			})
		}
	}
}

func TestRecoveryMessageStoppedAndSupersededV2(t *testing.T) {
	t.Run("stopped", func(t *testing.T) {
		defer assert.PushTester(t)()
		f := readyMessagePair(t, wallet.Target)
		raw := try.To1(
			messageComponent(
				t,
				f.initiator,
			).Prepare(t.Context(), recoveryTestText),
		)
		recipient := messageComponent(t, f.responder)
		try.To1(recipient.Accept(t.Context(), raw))
		try.To(f.standby.Stop(f.responder.survivor.credential))
		f.responder.d.messageUnchanged(t, func() {
			_, err := recipient.Accept(t.Context(), raw)
			assert.Error(err)
			_, err = recipient.Read(t.Context())
			assert.Error(err)
		})
	})
	for _, occupied := range []bool{false, true} {
		t.Run(fmt.Sprintf("higher-attempt/occupied=%t", occupied), func(t *testing.T) {
			defer assert.PushTester(t)()
			f := newRecoveryUsePair(t, wallet.Requester, false)
			i, r := f.initiator, f.responder
			i.authorize(t)
			r.authorize(t)
			request := try.To1(i.u.SendUse(t.Context()))
			try.To1(r.u.RespondUse(t.Context(), request))
			recipient := messageComponent(t, r)
			b, _ := try.To2(recipient.snapshot())
			old := signedMessage(
				t,
				recoveryMessagePayloadV2{Binding: b, Text: recoveryTestText},
				i.u.signer,
				recoveryMessagePurposeV2,
			)
			if occupied {
				try.To1(recipient.Accept(t.Context(), old))
			}
			try.To(i.u.TimeoutUse(t.Context()))
			request1 := try.To1(i.u.SendUse(t.Context()))
			response1 := try.To1(r.u.RespondUse(t.Context(), request1))
			try.To(i.u.ReceiveUse(t.Context(), response1))
			fresh := try.To1(
				messageComponent(t, i).Prepare(t.Context(), recoveryTestText),
			)
			r.d.messageUnchanged(t, func() {
				_, err := recipient.Accept(t.Context(), old)
				assert.Error(err)
				if occupied {
					_, err = recipient.Accept(t.Context(), fresh)
					assert.Error(err)
					_, err = recipient.Read(t.Context())
					assert.Error(err)
				}
			})
			if !occupied {
				try.To1(recipient.Accept(t.Context(), fresh))
			}
		})
	}

}

func TestRecoveryMessageCommitRollbackV2(t *testing.T) {
	for _, action := range []string{"prepare", "accept", "ack"} {
		for _, cancellation := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("%s/cancel=%t", action, cancellation),
				func(t *testing.T) {
					defer assert.PushTester(t)()
					f := readyMessagePair(t, wallet.Requester)
					i, r := f.initiator, f.responder
					sender, recipient := messageComponent(
						t,
						i,
					), messageComponent(
						t,
						r,
					)
					var envelope, receipt []byte
					if action != "prepare" {
						envelope = try.To1(
							sender.Prepare(t.Context(), recoveryTestText),
						)
					}
					if action == "ack" {
						receipt = try.To1(
							recipient.Accept(t.Context(), envelope),
						)
					}
					e, m := i, sender
					if action == "accept" {
						e, m = r, recipient
					}
					before := try.To1(os.ReadFile(e.d.path))
					prior := try.To1(wire.Marshal(try.To1(m.Read(t.Context()))))
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					spent := int64(0)
					if cancellation {
						e.d.provider.cancel = cancel
						e.d.provider.cancelAt = e.d.lease.remaining.Load() - 1
						spent = 1
					} else {
						e.d.lease.remaining.Store(0)
					}
					remaining := e.d.lease.remaining.Load()
					var raw []byte
					var err error
					switch action {
					case "prepare":
						raw, err = m.Prepare(ctx, recoveryTestText)
					case "accept":
						raw, err = m.Accept(ctx, envelope)
					case "ack":
						err = m.ObserveReceipt(ctx, receipt)
					}
					assert.Error(err)
					assert.SNil(raw)
					if cancellation {
						assert.ErrorIs(err, context.Canceled)
					} else {
						assert.ErrorIs(err, storage.ErrKeyUsageExhausted)
					}
					assert.That(
						bytes.Equal(before, try.To1(os.ReadFile(e.d.path))),
					)
					assert.Equal(e.d.lease.remaining.Load(), remaining-spent)
					e.reopen(t)
					assert.That(
						bytes.Equal(
							prior,
							try.To1(
								wire.Marshal(
									try.To1(
										messageComponent(
											t,
											e,
										).Read(t.Context()),
									),
								),
							),
						),
					)
					assert.Equal(e.d.lease.remaining.Load(), remaining-spent)
				},
			)
		}
	}
}

func TestRecoveryMessageConcurrentV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := readyMessagePair(t, wallet.Target)
	sender, recipient := messageComponent(
		t,
		f.initiator,
	), messageComponent(
		t,
		f.responder,
	)
	for _, accept := range []bool{false, true} {
		e := f.initiator
		var envelope []byte
		if accept {
			e = f.responder
			envelope = try.To1(sender.Prepare(t.Context(), recoveryTestText))
		}
		remaining := e.d.lease.remaining.Load()
		signatures := 0
		original := e.u.signer
		e.u.signer = useFaultSigner{
			Handle: original,
			before: func() { signatures++ },
		}
		var wg sync.WaitGroup
		done := make(chan error, 8)
		results := make([][]byte, 8)
		for j := range 8 {
			wg.Go(func() {
				defer err2.Catch(
					func(err error) error { done <- err; return nil },
					func(p any) { panic(p) },
				)
				if accept {
					results[j] = try.To1(
						recipient.Accept(t.Context(), envelope),
					)
				} else {
					results[j] = try.To1(sender.Prepare(t.Context(), recoveryTestText))
				}
				done <- nil
			})
		}
		wg.Wait()
		close(done)
		for err := range done {
			assert.NoError(err)
		}
		for _, raw := range results {
			assert.That(bytes.Equal(raw, results[0]))
		}
		assert.Equal(signatures, 1)
		assert.Equal(e.d.lease.remaining.Load(), remaining-1)
		e.u.signer = original
	}
}

func TestRecoveryMessageSignerAndFinalGuardsV2(t *testing.T) {
	for _, accept := range []bool{false, true} {
		for _, mode := range []string{"signer", "panic", "cancel", "deny"} {
			t.Run(
				fmt.Sprintf("accept=%t/%s", accept, mode),
				func(t *testing.T) {
					defer assert.PushTester(t)()
					f := readyMessagePair(t, wallet.Requester)
					e, m := f.initiator, messageComponent(t, f.initiator)
					var envelope []byte
					if accept {
						envelope = try.To1(
							m.Prepare(t.Context(), recoveryTestText),
						)
						e, m = f.responder, messageComponent(t, f.responder)
					}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					marker := "synthetic-private-message-marker"
					token := &struct{}{}
					s := useFaultSigner{Handle: e.u.signer, before: func() {
						assert.ThatNot(e.d.owner.TryLock())
						// A storage transaction can enter: signing has no active View/Update.
						try.To(
							e.d.vault.Update(
								func(storage.WriteTx) error { return nil },
							),
						)
					}}
					switch mode {
					case "signer":
						s.failure = errors.New(marker)
					case "panic":
						s.panicValue = token
					case "cancel":
						s.before = cancel
					case "deny":
						s.before = func() {
							b := e.u.recordBinding()
							try.To1(
								policy.DenyLocal(
									e.d.vault,
									b.Root,
									b.Local,
									b.Peer,
								),
							)
						}
					}
					e.u.signer = s
					var trace bytes.Buffer
					previous := err2.ErrorTracer()
					err2.SetErrorTracer(&trace)
					defer err2.SetErrorTracer(previous)
					func() {
						if mode == "panic" {
							defer func() { assert.That(recover() == token) }()
						}
						var raw []byte
						var err error
						if accept {
							raw, err = m.Accept(ctx, envelope)
						} else {
							raw, err = m.Prepare(ctx, recoveryTestText)
						}
						assert.Error(err)
						assert.SNil(raw)
					}()
					assert.ThatNot(
						bytes.Contains(trace.Bytes(), []byte(marker)),
					)
					assert.ThatNot(
						bytes.Contains(trace.Bytes(), []byte(recoveryTestText)),
					)
					try.To(e.d.vault.View(func(tx storage.ReadTx) (err error) {
						defer err2.Handle(&err, nil)
						_, found := try.To2(tx.Get([]byte(recoveryMessageKey)))
						assert.ThatNot(found)
						return nil
					}))
				},
			)
		}
	}
}

// Compare private frames as predicates so a failure cannot dump Vault bytes.
func (f vaultFixture) messageUnchanged(t *testing.T, fn func()) {
	t.Helper()
	defer assert.PushTester(t)()
	before := try.To1(os.ReadFile(f.path))
	remaining := f.lease.remaining.Load()
	fn()
	assert.Equal(f.lease.remaining.Load(), remaining)
	assert.That(bytes.Equal(before, try.To1(os.ReadFile(f.path))))
}

func TestRecoveryMessageOwnerOrderingV2(t *testing.T) {
	for _, accept := range []bool{false, true} {
		for _, action := range []string{"deny", "delete"} {
			t.Run(
				fmt.Sprintf("accept=%t/%s", accept, action),
				func(t *testing.T) {
					defer assert.PushTester(t)()
					f := readyMessagePair(t, wallet.Requester)
					e, m := f.initiator, messageComponent(t, f.initiator)
					var envelope []byte
					if accept {
						envelope = try.To1(
							m.Prepare(t.Context(), recoveryTestText),
						)
						e, m = f.responder, messageComponent(t, f.responder)
					}
					gate := useSignerGate{
						e.u.signer,
						make(chan struct{}),
						make(chan struct{}),
					}
					e.u.signer = gate
					done, secured := make(chan error, 1), make(chan error, 1)
					go func() {
						defer err2.Catch(
							func(err error) error { done <- err; return nil },
							func(p any) { panic(p) },
						)
						if accept {
							try.To1(m.Accept(t.Context(), envelope))
						} else {
							try.To1(m.Prepare(t.Context(), recoveryTestText))
						}
						done <- nil
					}()
					<-gate.entered
					assert.ThatNot(e.d.owner.TryLock())
					go func() {
						defer err2.Catch(
							func(err error) error { secured <- err; return nil },
							func(p any) { panic(p) },
						)
						try.To1(e.security(action))
						secured <- nil
					}()
					close(gate.release)
					assert.NoError(<-done)
					assert.NoError(<-secured)
					e.state(t, recoveryuse.Canceled)
					e.d.messageUnchanged(t, func() {
						if accept {
							_, err := m.Accept(t.Context(), envelope)
							assert.Error(err)
						} else {
							_, err := m.Prepare(t.Context(), recoveryTestText)
							assert.Error(err)
						}
					})
				},
			)
		}
	}
}

// Snapshot the entire known local frame except the one new message slot.
// This includes exact staging and permission bytes, beyond the use transcript.
func messageEvidenceFrame(t *testing.T, e *useEndpoint) []byte {
	t.Helper()
	defer assert.PushTester(t)()
	records := map[string][]byte{}
	try.To(e.d.vault.View(func(tx storage.ReadTx) (err error) {
		defer err2.Handle(&err, nil)
		try.To(tx.Each(func(name, value []byte) error {
			if string(name) != recoveryMessageKey {
				records[string(name)] = bytes.Clone(value)
			}
			return nil
		}))
		ns := try.To1(tx.Child([]byte(inactiveRecoveryNamespace)))
		try.To(ns.Each(func(name, value []byte) error {
			records[inactiveRecoveryNamespace+"/"+string(name)] = bytes.Clone(
				value,
			)
			return nil
		}))
		return nil
	}))
	return try.To1(wire.Marshal(records))
}
