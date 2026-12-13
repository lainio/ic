package pw

import (
	"bytes"
	"testing"

	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/core/wire"
	"github.com/lainio/ic/internal/recoveryuse"
	"github.com/lainio/ic/wallet"
)

func TestRecoveryUseWireBindingsV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, wallet.Requester, false)
	i, r := f.initiator, f.responder
	i.authorize(t)
	r.authorize(t)
	request := try.To1(i.u.SendUse(t.Context()))
	p := try.To1(verifyRecoveryUseRequest(request, i.u.binding))
	for name, mutate := range map[string]func(*recoveryUseRequestV2){
		"version": func(p *recoveryUseRequestV2) {
			p.Binding.Version++
		},
		"root": func(p *recoveryUseRequestV2) {
			p.Binding.Root = p.Binding.Requester
		},
		"original-requester": func(p *recoveryUseRequestV2) {
			p.Binding.Requester = p.Binding.Root
		},
		"original-target": func(p *recoveryUseRequestV2) {
			p.Binding.Target = p.Binding.Root
		},
		"origin": func(p *recoveryUseRequestV2) {
			p.Binding.AcceptedDigest[0] ^= 1
		},
		"initiator": func(p *recoveryUseRequestV2) {
			p.Binding.Initiator = p.Binding.Responder
		},
		"responder": func(p *recoveryUseRequestV2) {
			p.Binding.Responder = p.Binding.Initiator
		},
		"generation": func(p *recoveryUseRequestV2) {
			p.Binding.Generation++
		},
		"contact": func(p *recoveryUseRequestV2) {
			p.Binding.Hostname = "other.onion"
		},
		"attempt": func(p *recoveryUseRequestV2) {
			p.Attempt = 2
		},
		"nonce-short": func(p *recoveryUseRequestV2) {
			p.Nonce = p.Nonce[:31]
		},
		"nonce-long": func(p *recoveryUseRequestV2) {
			p.Nonce = append(p.Nonce, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			defer assert.PushTester(t)()
			var altered recoveryUseRequestV2
			try.To(wire.UnmarshalCanonical(&altered, try.To1(wire.Marshal(p))))
			mutate(&altered)
			raw := signedUseRequest(
				t,
				altered,
				i.u.signer,
				recoveryUseRequestPurposeV2,
			)
			r.d.unchanged(t, func() {
				response, err := r.u.RespondUse(t.Context(), raw)
				assert.Error(err)
				assert.SNil(response)
			})
		})
	}
	badSignature := bytes.Clone(request)
	badSignature[len(badSignature)-1] ^= 1
	noncanonical := append([]byte{0x98, 0x02}, request[1:]...)
	for _, raw := range [][]byte{nil, {0xff}, append(bytes.Clone(request), 0),
		make([]byte, recoveryuse.MaxMessageBytes+1), noncanonical, badSignature,
		signedUseRequest(t, p, i.u.signer, FirstUsePurposeV2),
		signedUseRequest(t, p, r.u.signer, recoveryUseRequestPurposeV2), f.legacy} {
		r.d.unchanged(t, func() {
			response, err := r.u.RespondUse(t.Context(), raw)
			assert.Error(err)
			assert.SNil(response)
		})
	}
	response := try.To1(r.u.RespondUse(t.Context(), request))
	expected := recoveryUseResponse(p, request)
	for name, mutate := range map[string]func(*recoveryUseResponseV2){
		"version": func(p *recoveryUseResponseV2) {
			p.Version++
		},
		"nonce": func(p *recoveryUseResponseV2) {
			p.Request.Nonce[0] ^= 1
		},
		"attempt": func(p *recoveryUseResponseV2) {
			p.Request.Attempt++
		},
		"digest": func(p *recoveryUseResponseV2) {
			p.RequestDigest[0] ^= 1
		},
		"target": func(p *recoveryUseResponseV2) {
			p.Request.Binding.Responder = p.Request.Binding.Initiator
		},
	} {
		t.Run("response/"+name, func(t *testing.T) {
			defer assert.PushTester(t)()
			var altered recoveryUseResponseV2
			try.To(
				wire.UnmarshalCanonical(
					&altered,
					try.To1(wire.Marshal(expected)),
				),
			)
			mutate(&altered)
			raw := signedUseResponse(
				t,
				altered,
				r.u.signer,
				recoveryUseResponsePurposeV2,
			)
			i.d.unchanged(
				t,
				func() { assert.Error(i.u.ReceiveUse(t.Context(), raw)) },
			)
		})
	}
	badSignature = bytes.Clone(response)
	badSignature[len(badSignature)-1] ^= 1
	for _, raw := range [][]byte{nil, {0xff}, append(bytes.Clone(response), 0),
		make([]byte, recoveryuse.MaxMessageBytes+1), badSignature,
		append([]byte{0x98, 0x02}, response[1:]...),
		signedUseResponse(t, expected, r.u.signer, FirstUseResponsePurposeV2),
		signedUseResponse(t, expected, i.u.signer, recoveryUseResponsePurposeV2)} {
		i.d.unchanged(
			t,
			func() { assert.Error(i.u.ReceiveUse(t.Context(), raw)) },
		)
	}
	// Same request payload, different authentic signature: exact signed-byte
	// digest prevents this response from satisfying the committed request.
	other := signedUseRequest(t, p, i.u.signer, recoveryUseRequestPurposeV2)
	assert.ThatNot(bytes.Equal(other, request))
	try.To1(verifyRecoveryUseRequest(other, i.u.binding))
	otherResponse := signedUseResponse(t, recoveryUseResponse(p, other),
		r.u.signer, recoveryUseResponsePurposeV2)
	assert.Error(i.u.ReceiveUse(t.Context(), otherResponse))
	try.To(i.u.ReceiveUse(t.Context(), response))
}

func TestRecoveryUseNonceReuseAndConfigurationV2(t *testing.T) {
	defer assert.PushTester(t)()
	f := newRecoveryUsePair(t, wallet.Target, false)
	i, r := f.initiator, f.responder
	i.authorize(t)
	r.authorize(t)
	request := try.To1(i.u.SendUse(t.Context()))
	try.To1(r.u.RespondUse(t.Context(), request))
	p := try.To1(verifyRecoveryUseRequest(request, i.u.binding))
	p.Attempt = 1
	reused := signedUseRequest(t, p, i.u.signer, recoveryUseRequestPurposeV2)
	r.d.unchanged(t, func() {
		raw, err := r.u.RespondUse(t.Context(), reused)
		assert.Error(err)
		assert.SNil(raw)
	})
	_, err := r.u.SendUse(t.Context())
	assert.Error(err)
	_, err = i.u.RespondUse(t.Context(), request)
	assert.Error(err)
	for _, mode := range []string{
		"root", "local", "role", "direction", "key", "standby",
	} {
		bad := *i.p.restore
		selected := i.u.initiatorRole
		wrapping, standby := i.survivor.wrapping, i.u.standby
		switch mode {
		case "root":
			bad.root = i.survivor.local
		case "local":
			bad.local = r.survivor.local
		case "role":
			bad.role = r.survivor.role
		case "direction":
			selected = r.survivor.role
		case "key":
			wrapping = r.survivor.wrapping
		case "standby":
			standby = r.u.standby
		}
		_, err := newRecoveryUseV2(
			&permissionRecoveryV2{restore: &bad},
			selected,
			wrapping,
			standby,
		)
		assert.Error(err)
	}
}
