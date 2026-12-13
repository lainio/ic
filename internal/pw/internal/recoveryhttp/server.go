package recoveryhttp

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/lainio/err2"
	"github.com/lainio/err2/assert"
	"github.com/lainio/err2/try"
	"github.com/lainio/ic/internal/recoveryuse"
)

// Responder is supplied once by trusted composition, never by an HTTP request.
type Responder interface {
	RespondUse(context.Context, []byte) ([]byte, error)
}

// MessageResponder is installed only by trusted development composition.
type MessageResponder interface {
	Accept(context.Context, []byte) ([]byte, error)
}

var ErrWorker = errors.New("recovery transport: unexpected worker panic")

type Server struct {
	*http.Server
	// Composition must supervise this buffered first-failure channel. Unexpected
	// handler panics abort the connection and are never successful refusals.
	Failures <-chan error
}

// Bind fixes a private numeric IPv4 backend before authorized Tor import.
func Bind(ctx context.Context) (_ net.Listener, err error) {
	defer err2.Handle(&err, nil)
	lc := net.ListenConfig{}
	l := try.Out1(lc.Listen(ctx, "tcp4", "127.0.0.1:0")).
		Handle(func(error) error { return ErrConfiguration }).Val1
	return l, nil
}

// NewServer does not start a worker. Composition owns Serve, Shutdown and its
// worker result. Panics abort the HTTP connection through net/http's policy;
// raw panic diagnostics are discarded and no response can imply admission.
func NewServer(listener net.Listener, host string, responder Responder) (
	_ *Server, err error,
) {
	return newServer(listener, host, responder, nil)
}

// NewMessageServer explicitly enables the one additional fixed route.
func NewMessageServer(listener net.Listener, host string, responder Responder,
	message MessageResponder,
) (_ *Server, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.INotNil(message, ErrConfiguration)
	return newServer(listener, host, responder, message)
}

func newServer(listener net.Listener, host string, responder Responder,
	message MessageResponder,
) (_ *Server, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	assert.INotNil(listener, ErrConfiguration)
	address := try.Out1(netip.ParseAddrPort(listener.Addr().String())).
		Handle(func(error) error { return ErrConfiguration }).Val1
	assert.That(address.Addr() == netip.MustParseAddr("127.0.0.1") &&
		address.Port() != 0, ErrConfiguration)
	try.To(validateHost(host))
	assert.INotNil(responder, ErrConfiguration)
	failures := make(chan error, 1)
	return &Server{Server: &http.Server{
		Handler: &handler{
			host:      host,
			responder: responder,
			failures:  failures,
			message:   message,
		},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: time.Second,
		MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0),
	}, Failures: failures}, nil
}

type handler struct {
	host      string
	responder Responder
	message   MessageResponder
	failures  chan<- error
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Explicit panic policy: notify the supervisor with a sanitized sentinel,
	// then abort through net/http without exposing the panic value in its log.
	defer func() {
		if recover() != nil {
			select {
			case h.failures <- ErrWorker:
			default: // The first failure remains pending for the supervisor.
			}
			panic(http.ErrAbortHandler)
		}
	}()
	response, err := h.respond(r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", MediaType)
	if err != nil {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(response)))
	w.WriteHeader(http.StatusOK)
	// The domain operation released the owner/Vault boundary before this write.
	// Failed delivery cannot roll back committed Seen or inbox evidence.
	try.Out1(w.Write(response)).Handle(func(error) error {
		// Delivery loss is not a local rollback or a reason to retry.
		return nil
	})
}

func (h *handler) respond(r *http.Request) (_ []byte, err error) {
	defer assert.PushAsserter(assert.Plain)()
	defer err2.Handle(&err, nil)
	defer r.Body.Close()
	assert.That(r.Method == http.MethodPost, ErrInput)
	assert.That(r.Host == h.host, ErrInput)
	path := Path
	if r.URL.Path == MessagePath {
		assert.INotNil(h.message, ErrInput)
		path = MessagePath
	}
	assert.That(r.RequestURI == path && r.URL.Path == path &&
		r.URL.RawQuery == "" && r.URL.RawPath == "" &&
		!r.URL.IsAbs(), ErrInput)
	assert.That(len(r.Header.Values("Content-Type")) == 1 &&
		r.Header.Get("Content-Type") == MediaType, ErrInput)
	assert.That(len(r.Header.Values("Content-Encoding")) == 0 &&
		len(r.Trailer) == 0, ErrInput)
	assert.That(r.Header.Get("Authorization") == "" &&
		r.Header.Get("Proxy-Authorization") == "" &&
		r.Header.Get("Cookie") == "", ErrInput)
	assert.That(r.ContentLength > 0 &&
		r.ContentLength <= recoveryuse.MaxMessageBytes, ErrInput)
	raw := try.Out1(io.ReadAll(io.LimitReader(r.Body,
		recoveryuse.MaxMessageBytes+1))).Handle(func(error) error {
		return ErrInput
	}).Val1
	assert.That(int64(len(raw)) == r.ContentLength, ErrInput)
	assert.That(len(r.Trailer) == 0, ErrInput)
	var result []byte
	if path == MessagePath {
		result = try.Out1(h.message.Accept(r.Context(), raw)).
			Handle(func(error) error { return ErrInput }).Val1
	} else {
		result = try.Out1(h.responder.RespondUse(r.Context(), raw)).
			Handle(func(error) error { return ErrInput }).Val1
	}
	assert.SNotEmpty(result, ErrInput)
	assert.SShorter(result, recoveryuse.MaxMessageBytes+1, ErrInput)
	return result, nil
}
