package torcontrol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

// Standby owns one non-detached service and its control connection.
// It retains no private token. Only Observe authenticates current local
// presence; owning a handle proves neither presence nor reachability.
// Trusted composition must use a dedicated Tor, separate from verification.
type Standby struct {
	mu       sync.Mutex
	control  controller
	id       string
	closed   bool
	closeErr error
}

// Start imports an exact key into an independently selected offline Tor.
// Success transfers connection ownership; cancellation of the finished request
// cannot stop the service. Failure returns no handle and closes the connection.
func (c Client) Start(ctx context.Context, hostname string, token []byte,
) (_ *Standby, err error) {
	defer err2.Handle(&err, nil)
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	try.To(ValidateToken(token))
	try.To(validateHostname([]byte(hostname)))
	conn, cookie := try.To2(c.connect(ctx))
	defer clear(cookie)
	return startStandby(ctx, conn, cookie, hostname, token)
}

func startStandby(ctx context.Context, conn net.Conn, cookie []byte,
	hostname string, token []byte,
) (_ *Standby, err error) {
	return importStandby(ctx, conn, cookie, hostname, token,
		"1", "127.0.0.1:8080")
}

var ErrLive = errors.New("torcontrol: explicit live configuration required")

// StartLive is an explicit development publication path. Trusted composition
// supplies the address of its already bound private IPv4 loopback listener.
// It never changes Tor configuration or falls back to the offline path.
func (c Client) StartLive(ctx context.Context, hostname string, token []byte,
	backend netip.AddrPort,
) (_ *Standby, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.That(backend.Addr() == netip.MustParseAddr("127.0.0.1"), ErrLive)
	assert.That(backend.Port() != 0, ErrLive)
	try.To(ValidateToken(token))
	try.To(validateHostname([]byte(hostname)))
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	conn, cookie := try.To2(c.connect(ctx))
	defer clear(cookie)
	return importStandby(
		ctx,
		conn,
		cookie,
		hostname,
		token,
		"0",
		backend.String(),
	)
}

func importStandby(ctx context.Context, conn net.Conn, cookie []byte,
	hostname string, token []byte, disabled, backend string,
) (_ *Standby, err error) {
	defer assert.PushAsserter(assert.Plain)()
	s := &Standby{control: controller{conn,
		bufio.NewReaderSize(conn, maxReplyBytes)}}
	// Error cleanup and panic cleanup both close; unexpected panics propagate.
	defer err2.Handle(&err, func(e error) error {
		if s.Close() != nil {
			return ErrCleanup
		}
		return e
	}, func(p any) {
		_ = s.Close()
		panic(p)
	})
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	// Closing, rather than resetting a deadline, avoids a late callback racing
	// deadline clearing. If cancellation has begun, ownership cannot transfer.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	try.Out(conn.SetDeadline(deadline)).Handle(controlError)
	try.Out(ctx.Err()).Handle(controlError)
	try.To(ValidateToken(token))
	try.To(validateHostname([]byte(hostname)))
	auth := make([]byte, len("AUTHENTICATE ")+hex.EncodedLen(len(cookie)))
	defer clear(auth)
	copy(auth, "AUTHENTICATE ")
	hex.Encode(auth[len("AUTHENTICATE "):], cookie)
	assert.Equal(len(try.To1(s.control.command(auth))), 0, ErrReply)
	config := try.To1(s.control.command([]byte("GETCONF DisableNetwork")))
	modeErr := ErrOffline
	if disabled == "0" {
		modeErr = ErrLive
	}
	assert.Equal(len(config), 1, modeErr)
	assert.That(
		bytes.Equal(config["DisableNetwork"], []byte(disabled)),
		modeErr,
	)
	command := append(append([]byte("ADD_ONION "), token...),
		[]byte(" Port=80,"+backend)...)
	defer clear(command)
	fields := try.To1(s.control.command(command))
	defer clear(fields["PrivateKey"])
	public := append(bytes.Clone(fields["ServiceID"]), []byte(".onion")...)
	try.To(validateHostname(public))
	s.id = string(fields["ServiceID"])
	assert.Equal(len(fields), 1, ErrReply)
	assert.That(bytes.Equal(public, []byte(hostname)), ErrMismatch)
	try.To(s.present())
	assert.That(stop(), ErrControl)
	try.Out(ctx.Err()).Handle(controlError)
	try.Out(conn.SetDeadline(time.Time{})).Handle(controlError)
	try.Out(ctx.Err()).Handle(controlError)
	return s, nil
}

func (s *Standby) present() (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	fields := try.To1(s.control.command([]byte("GETINFO onions/current")))
	assert.Equal(len(fields), 1, ErrReply)
	assert.That(bytes.Equal(fields["onions/current"], []byte(s.id)), ErrMismatch)
	return nil
}

// Observe performs a fresh bounded query on the owning connection. An error
// never means active. No durable running flag or automatic restart exists.
func (s *Standby) Observe(ctx context.Context) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	assert.ThatNot(s.closed, ErrControl)
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	// Cancellation closes the connection and therefore loses this service.
	stop := context.AfterFunc(ctx, func() { _ = s.control.conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	try.Out(s.control.conn.SetDeadline(deadline)).Handle(controlError)
	try.Out(ctx.Err()).Handle(controlError)
	try.To(s.present())
	assert.That(stop(), ErrControl)
	try.Out(ctx.Err()).Handle(controlError)
	return nil
}

// Close always closes after bounded DEL_ONION and an empty owning-list check.
// Nil means both deletion and close were confirmed. After uncertain cleanup,
// subsequent Close returns the same error; it never converts loss into success.
// Connection closure is the non-detached fallback, not proof of deletion.
func (s *Standby) Close() (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	s.closed = true
	defer func() {
		if s.control.conn.Close() != nil {
			err = ErrCleanup
		}
		s.closeErr = err
	}()
	// A panic still closes the connection and leaves an uncertain terminal result.
	s.closeErr = ErrCleanup
	defer err2.Handle(&err, func(error) error { return ErrCleanup },
		func(p any) { err = ErrCleanup; panic(p) })
	try.Out(s.control.conn.SetDeadline(time.Now().Add(operationTimeout))).
		Handle(func(error) error { return ErrCleanup })
	if s.id != "" {
		try.To(s.control.remove([]byte(s.id)))
	}
	return nil
}
