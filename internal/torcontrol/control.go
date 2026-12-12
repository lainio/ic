// Package torcontrol is a development-only, synchronous offline Tor adapter.
// Trusted composition must supply a fresh isolated Tor, never a Node's Tor.
// DisableNetwork is verified but does not replace the execution sandbox.
package torcontrol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
)

const (
	MaxTokenBytes    = 256
	maxReplyBytes    = 4096
	operationTimeout = 5 * time.Second
)

var (
	ErrControl  = errors.New("torcontrol: controller failure")
	ErrReply    = errors.New("torcontrol: invalid reply")
	ErrOffline  = errors.New("torcontrol: offline configuration required")
	ErrToken    = errors.New("torcontrol: invalid opaque key")
	ErrMismatch = errors.New("torcontrol: key does not match declaration")
	ErrCleanup  = errors.New("torcontrol: cleanup failed")
)

// Client contains trusted local configuration, never candidate-selected paths.
// Generate and Match close their authenticated Unix connection; Start transfers
// it to a Standby. No Detach is used. Offline objects are not live publication.
type Client struct {
	SocketPath string
	CookiePath string
}

func (c Client) Generate(ctx context.Context) (
	hostname string, token []byte, err error,
) {
	defer err2.Handle(&err, nil)
	conn, cookie := try.To2(c.connect(ctx))
	defer clear(cookie)
	return operate(ctx, conn, cookie, "", nil)
}

func (c Client) Match(ctx context.Context, hostname string, token []byte,
) (err error) {
	defer err2.Handle(&err, nil)
	try.To(ValidateToken(token))
	try.To(validateHostname([]byte(hostname)))
	conn, cookie := try.To2(c.connect(ctx))
	defer clear(cookie)
	try.To2(operate(ctx, conn, cookie, hostname, token))
	return nil
}

func (c Client) connect(ctx context.Context) (
	_ net.Conn, _ []byte, err error,
) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	for _, path := range []string{c.SocketPath, c.CookiePath} {
		info := try.Out1(os.Lstat(filepath.Dir(path))).Handle(controlError).Val1
		assert.That(info.IsDir(), ErrControl)
		assert.Equal(info.Mode().Perm()&0077, os.FileMode(0), ErrControl)
	}
	socket := try.Out1(os.Lstat(c.SocketPath)).Handle(controlError).Val1
	assert.That(socket.Mode()&os.ModeSocket != 0, ErrControl)
	assert.Equal(socket.Mode().Perm()&0077, os.FileMode(0), ErrControl)
	info := try.Out1(os.Lstat(c.CookiePath)).Handle(controlError).Val1
	assert.That(info.Mode().IsRegular(), ErrControl)
	assert.Equal(info.Mode().Perm()&0077, os.FileMode(0), ErrControl)
	f := try.Out1(os.Open(c.CookiePath)).Handle(controlError).Val1
	cookie, readErr := io.ReadAll(io.LimitReader(f, 33))
	closeErr := f.Close()
	owned := false
	defer func() {
		if !owned {
			clear(cookie)
		}
	}()
	try.Out(readErr).Handle(controlError)
	try.Out(closeErr).Handle(controlError)
	assert.SLen(cookie, 32, ErrControl)
	dialer := net.Dialer{Timeout: operationTimeout}
	conn := try.Out1(dialer.DialContext(ctx, "unix", c.SocketPath)).
		Handle(controlError).Val1
	owned = true
	return conn, cookie, nil
}

// ValidateToken checks framing only. C Tor validates the actual opaque secret;
// the bytes are never interpreted as an Ed25519 seed or reconstructed locally.
func ValidateToken(token []byte) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.SLonger(token, len("ED25519-V3:"), ErrToken)
	assert.SShorter(token, MaxTokenBytes+1, ErrToken)
	assert.That(bytes.HasPrefix(token, []byte("ED25519-V3:")), ErrToken)
	value := token[len("ED25519-V3:"):]
	for _, b := range value {
		assert.That(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' ||
			b >= '0' && b <= '9' || b == '+' || b == '/' || b == '=', ErrToken)
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(value)))
	defer clear(decoded)
	try.Out1(base64.StdEncoding.Strict().Decode(decoded, value)).
		Handle(func(error) error { return ErrToken })
	return nil
}

func validateHostname(host []byte) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.SLen(host, 62, ErrReply)
	assert.That(bytes.HasSuffix(host, []byte(".onion")), ErrReply)
	encoding := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").
		WithPadding(base32.NoPadding)
	raw := make([]byte, 35)
	try.Out1(encoding.Decode(raw, host[:56])).Handle(replyError)
	assert.Equal(raw[34], byte(3), ErrReply)
	sum := sha3.Sum256(
		append(append([]byte(".onion checksum"), raw[:32]...), 3),
	)
	assert.That(bytes.Equal(raw[32:34], sum[:2]), ErrReply)
	return nil
}

func controlError(error) error { return ErrControl }
func replyError(error) error   { return ErrReply }

type controller struct {
	conn   net.Conn
	reader *bufio.Reader
}

func operate(ctx context.Context, conn net.Conn, cookie []byte,
	expected string, input []byte,
) (hostname string, token []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	c := controller{conn, bufio.NewReaderSize(conn, maxReplyBytes)}
	var serviceID []byte
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer func() {
		stop()
		if len(serviceID) != 0 && c.remove(serviceID) != nil {
			err = ErrCleanup
		}
		if conn.Close() != nil {
			err = ErrCleanup
		}
		if err != nil {
			clear(token)
			hostname, token = "", nil
		}
	}()
	defer err2.Handle(&err, nil)
	deadline, _ := ctx.Deadline()
	try.Out(conn.SetDeadline(deadline)).Handle(controlError)
	try.Out(ctx.Err()).Handle(controlError)
	auth := make([]byte, len("AUTHENTICATE ")+hex.EncodedLen(len(cookie)))
	defer clear(auth)
	copy(auth, "AUTHENTICATE ")
	hex.Encode(auth[len("AUTHENTICATE "):], cookie)
	assert.Equal(len(try.To1(c.command(auth))), 0, ErrReply)
	config := try.To1(c.command([]byte("GETCONF DisableNetwork")))
	assert.Equal(len(config), 1, ErrOffline)
	assert.That(bytes.Equal(config["DisableNetwork"], []byte("1")), ErrOffline)
	key := []byte("NEW:ED25519-V3")
	if input != nil {
		try.To(ValidateToken(input))
		key = bytes.Clone(input)
	}
	defer clear(key)
	command := append(append([]byte("ADD_ONION "), key...),
		[]byte(" Port=80,127.0.0.1:8080")...)
	defer clear(command)
	fields := try.To1(c.command(command))
	defer clear(fields["PrivateKey"])
	public := append(bytes.Clone(fields["ServiceID"]), []byte(".onion")...)
	try.To(validateHostname(public))
	serviceID = bytes.Clone(fields["ServiceID"])
	if input == nil {
		assert.Equal(len(fields), 2, ErrReply)
		try.To(ValidateToken(fields["PrivateKey"]))
		token = bytes.Clone(fields["PrivateKey"])
	} else {
		assert.Equal(len(fields), 1, ErrReply)
		assert.That(bytes.Equal(public, []byte(expected)), ErrMismatch)
	}
	return string(public), token, nil
}

func (c controller) remove(id []byte) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, func(error) error { return ErrCleanup })
	assert.Equal(len(try.To1(c.command(append([]byte("DEL_ONION "), id...)))),
		0, ErrCleanup)
	// This is the owning connection's list, never a global absence claim.
	fields := try.To1(c.command([]byte("GETINFO onions/current")))
	assert.Equal(len(fields), 1, ErrCleanup)
	value, found := fields["onions/current"]
	assert.That(found, ErrCleanup)
	assert.SLen(value, 0, ErrCleanup)
	return nil
}

func (c controller) command(
	command []byte,
) (result map[string][]byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.SShorter(command, 513, ErrControl)
	framed := append(bytes.Clone(command), '\r', '\n')
	defer clear(framed)
	written := try.Out1(c.conn.Write(framed)).Handle(controlError).Val1
	assert.Equal(written, len(framed), ErrControl)
	fields := make(map[string][]byte)
	defer func() {
		if result == nil {
			for _, value := range fields {
				clear(value)
			}
		}
	}()
	remaining := maxReplyBytes
	for {
		line := try.To1(c.line(&remaining))
		defer clear(line)
		// All replies, including errors, may contain secrets. Never render them.
		assert.SLonger(line, 3, ErrReply)
		assert.That(bytes.Equal(line[:3], []byte("250")), ErrReply)
		separator := line[3]
		assert.That(
			separator == '-' || separator == ' ' || separator == '+',
			ErrReply,
		)
		body := line[4:]
		if !bytes.Equal(body, []byte("OK")) {
			// GETCONF may end with a single 250 key=value. ADD_ONION,
			// authentication, deletion and GETINFO must terminate with OK.
			assert.That(separator != ' ' ||
				bytes.Equal(command, []byte("GETCONF DisableNetwork")), ErrReply)
			try.To(c.field(fields, body, separator, &remaining))
		} else {
			assert.Equal(separator, byte(' '), ErrReply)
		}
		clear(line)
		if separator == ' ' {
			return fields, nil
		}
	}
}

func (c controller) field(fields map[string][]byte, body []byte,
	separator byte, remaining *int,
) (err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	name, value, found := bytes.Cut(body, []byte("="))
	assert.That(found, ErrReply)
	// Convert only recognized public field names to strings.
	allowed := ""
	for _, key := range []string{"ServiceID", "PrivateKey", "DisableNetwork", "onions/current"} {
		if bytes.Equal(name, []byte(key)) {
			allowed = key
			break
		}
	}
	assert.NotEmpty(allowed, ErrReply)
	_, duplicate := fields[allowed]
	assert.ThatNot(duplicate, ErrReply)
	fields[allowed] = bytes.Clone(value)
	if separator == '+' {
		assert.Equal(allowed, "onions/current", ErrReply)
		assert.SLen(value, 0, ErrReply)
		// Dedicated owners accept at most one ID. Callers distinguish exact
		// presence from the empty list required after DEL_ONION.
		line := try.To1(c.line(remaining))
		defer clear(line)
		if !bytes.Equal(line, []byte(".")) {
			try.To(validateHostname(append(bytes.Clone(line), []byte(".onion")...)))
			fields[allowed] = bytes.Clone(line)
			end := try.To1(c.line(remaining))
			defer clear(end)
			assert.That(bytes.Equal(end, []byte(".")), ErrReply)
		}
	}
	return nil
}

func (c controller) line(remaining *int) (result []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	line := make([]byte, 0, 256)
	defer func() {
		if result == nil {
			clear(line)
		}
	}()
	for {
		assert.That(*remaining > 0, ErrReply)
		b := try.Out1(c.reader.ReadByte()).Handle(controlError).Val1
		*remaining--
		line = append(line, b)
		if b == '\n' {
			assert.That(len(line) >= 2 && line[len(line)-2] == '\r', ErrReply)
			return line[:len(line)-2], nil
		}
		assert.That(b == '\r' || b >= 32 && b <= 126, ErrReply)
	}
}
