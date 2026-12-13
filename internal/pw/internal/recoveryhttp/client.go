// Package recoveryhttp delivers bounded recovery-use bytes in the dedicated
// development composition. HTTP success carries no protocol authority.
package recoveryhttp

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/recoveryuse"
)

const (
	Path           = "/peer/pw/recovery-use"
	MessagePath    = "/peer/pw/recovery-message"
	HealthPath     = "/peer/pw/recovery-health"
	MediaType      = "application/cbor"
	proxyAddress   = "recovery-proxy.invalid:1"
	requestTimeout = 30 * time.Second
)

var (
	ErrConfiguration = errors.New("recovery transport: invalid configuration")
	ErrInput         = errors.New("recovery transport: invalid input")
	// ErrDelivery never implies that the responder did not commit. Callers must
	// explicitly choose subsequent local protocol actions; there is no retry.
	ErrDelivery = errors.New(
		"recovery transport: delivery failed; commit unknown",
	)
	// ErrRefused is an untrusted HTTP refusal, not authenticated peer policy.
	ErrRefused = errors.New("recovery transport: HTTP refusal; commit unknown")
)

type Client struct {
	host      string
	transport *http.Transport
	http      *http.Client
}

// NewClient pins one authenticated onion name and one private Unix SOCKS socket.
// The proxy label is only an internal net/http routing key, never a TCP target.
func NewClient(host, socket string) (_ *Client, err error) {
	defer err2.Handle(&err, nil)
	try.To(validateHost(host))
	try.To(privateSocket(socket))
	t := &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "socks5h", Host: proxyAddress}),
		DialContext: func(ctx context.Context, network, address string) (
			_ net.Conn, err error,
		) {
			defer assert.PushAsserter(assert.Plain)()
			defer err2.Handle(&err, nil)
			assert.That(network == "tcp" && address == proxyAddress,
				ErrConfiguration)
			try.To(privateSocket(socket))
			d := net.Dialer{Timeout: requestTimeout}
			conn := try.Out1(d.DialContext(ctx, "unix", socket)).
				Handle(func(error) error { return ErrDelivery }).Val1
			return conn, nil
		},
		DisableKeepAlives: true, DisableCompression: true,
		MaxResponseHeaderBytes: 4096, ResponseHeaderTimeout: requestTimeout,
	}
	return &Client{host: host, transport: t, http: &http.Client{
		Transport: t, Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

func privateSocket(path string) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.That(filepath.IsAbs(path), ErrConfiguration)
	for i, p := range []string{filepath.Dir(path), path} {
		info := try.Out1(os.Lstat(p)).Handle(func(error) error {
			return ErrConfiguration
		}).Val1
		assert.Equal(info.Mode().Perm()&0077, os.FileMode(0), ErrConfiguration)
		if i == 0 {
			assert.That(info.IsDir(), ErrConfiguration)
		} else {
			assert.That(info.Mode()&os.ModeSocket != 0, ErrConfiguration)
		}
	}
	return nil
}

func validateHost(host string) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.Equal(len(host), 62, ErrConfiguration)
	assert.That(strings.HasSuffix(host, ".onion"), ErrConfiguration)
	encoding := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").
		WithPadding(base32.NoPadding)
	raw := try.Out1(encoding.DecodeString(host[:56])).Handle(func(error) error {
		return ErrConfiguration
	}).Val1
	assert.SLen(raw, 35, ErrConfiguration)
	assert.Equal(raw[34], byte(3), ErrConfiguration)
	sum := sha3.Sum256(
		append(append([]byte(".onion checksum"), raw[:32]...), 3),
	)
	assert.That(bytes.Equal(raw[32:34], sum[:2]), ErrConfiguration)
	assert.That(encoding.EncodeToString(raw) == host[:56], ErrConfiguration)
	return nil
}

// Post sends exactly once. It neither creates an attempt nor admits a response.
func (c *Client) Post(ctx context.Context, raw []byte) (_ []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.SNotEmpty(raw, ErrInput)
	assert.SShorter(raw, recoveryuse.MaxMessageBytes+1, ErrInput)
	return c.exchange(ctx, http.MethodPost, Path, raw)
}

// PostMessage sends once to the fixed development message route. Its result
// remains untrusted until the sender separately verifies and commits its ACK.
func (c *Client) PostMessage(
	ctx context.Context,
	raw []byte,
) (_ []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.SNotEmpty(raw, ErrInput)
	assert.SShorter(raw, recoveryuse.MaxMessageBytes+1, ErrInput)
	return c.exchange(ctx, http.MethodPost, MessagePath, raw)
}

// Probe is a fixed read-only development readiness request. Only the owner test
// installs this route. Its disposable challenge proves reachability, not use.
func (c *Client) Probe(ctx context.Context, challenge []byte) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.SLen(challenge, 32, ErrInput)
	raw := try.To1(c.exchange(ctx, http.MethodGet, HealthPath, nil))
	assert.That(bytes.Equal(raw, challenge), ErrDelivery)
	return nil
}

func (c *Client) exchange(ctx context.Context, method, path string,
	raw []byte,
) (_ []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	// net/http detaches in-progress dialing from request cancellation to allow
	// reuse. This composition never reuses it: also cancel abandoned SOCKS work.
	defer c.transport.CloseIdleConnections()
	// An opaque ReadCloser prevents NewRequest from installing GetBody replay.
	body := io.NopCloser(bytes.NewReader(bytes.Clone(raw)))
	req := try.Out1(http.NewRequestWithContext(ctx, method,
		"http://"+c.host+path, body)).Handle(deliveryError).Val1
	req.ContentLength = int64(len(raw))
	req.Header.Set("Content-Type", MediaType)
	req.Close = true
	response := try.Out1(c.http.Do(req)).Handle(deliveryError).Val1
	defer response.Body.Close()
	assert.Equal(response.StatusCode, http.StatusOK, ErrRefused)
	assert.That(len(response.Header.Values("Content-Type")) == 1 &&
		response.Header.Get("Content-Type") == MediaType, ErrDelivery)
	assert.That(
		len(response.Header.Values("Content-Encoding")) == 0,
		ErrDelivery,
	)
	assert.That(len(response.Trailer) == 0, ErrDelivery)
	assert.That(response.ContentLength >= 1 &&
		response.ContentLength <= recoveryuse.MaxMessageBytes, ErrDelivery)
	result := try.Out1(io.ReadAll(io.LimitReader(response.Body,
		recoveryuse.MaxMessageBytes+1))).Handle(deliveryError).Val1
	assert.That(int64(len(result)) == response.ContentLength, ErrDelivery)
	assert.That(len(response.Trailer) == 0, ErrDelivery)
	return result, nil
}

func deliveryError(error) error { return ErrDelivery }

func (c *Client) Close() { c.transport.CloseIdleConnections() }
