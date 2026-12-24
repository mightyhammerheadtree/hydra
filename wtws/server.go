// Package wtws implements the WTWS/1 protocol server: WebTransport
// sessions whose bidi streams relay TCP connections and whose QUIC
// datagrams carry UDP associations — a WebSocket-shaped tunnel (streams
// you read/write like sockets) over native WebTransport, with no
// WebSocket hop and no signaling server.
//
// The browser client is wtws.js (client/wtws.js in this repo); it works
// against this server unchanged, and this server works against the JS
// reference server's clients. Embed in three lines:
//
//	srv, err := wtws.NewServer(wtws.Config{Addr: ":4433", Token: "s3cret"})
//	if err != nil { log.Fatal(err) }
//	log.Fatal(srv.ListenAndServe())
//
// By default NewServer mints (or reuses, via KeyFile) a self-signed
// certificate and exposes its pin via CertHashB64 for use in the client's
// serverCertificateHashes — no domain or CA needed. Serve your own app
// from the same HTTP/3 server via Config.FallbackHandler, or take over
// sessions entirely via Config.OnSession.
package wtws

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

// Config configures a WTWS Server. The zero value is usable: it listens on
// Addr (required for ListenAndServe) with an ephemeral self-signed cert
// and no auth token.
type Config struct {
	// Addr is the UDP listen address ("host:port") for ListenAndServe.
	Addr string

	// TLSConfig, when set, is served as-is (CertHashB64 derives from its
	// first certificate when present). When nil, a self-signed cert is
	// used: persisted via KeyFile/CertFile when KeyFile is set, ephemeral
	// otherwise.
	TLSConfig *tls.Config
	KeyFile   string // PEM (or 32-byte seed) private key for the auto cert; created if missing
	CertFile  string // where to write the auto cert (PEM); "" = don't write

	// Token, when non-empty, is required in the client's HELLO frame.
	Token string

	// DenyPrivate refuses relay destinations in loopback/private/
	// link-local/CGNAT ranges (SSRF guard). Off by default: nanoweb-style
	// embedding needs to reach a loopback app helper through the tunnel.
	DenyPrivate bool

	// DialTimeout bounds each relay dial (default 10s).
	DialTimeout time.Duration

	// DialTCP/DialUDP override relay dialing (custom routing, auditing,
	// allowlists). Nil = default dialers (see dial.go).
	DialTCP func(ctx context.Context, host string, port uint16) (net.Conn, error)
	DialUDP func(ctx context.Context, host string, port uint16) (*net.UDPConn, error)

	// OnSession, when set, is called for every authenticated-pending
	// session before the default relay handling. Return true to take
	// full ownership of the session (the relay handler is skipped);
	// return false to fall through to WTWS relaying. Note the hook runs
	// BEFORE the HELLO/token check: return true only for sessions you
	// fully handle (including your own auth), false otherwise.
	OnSession func(ctx context.Context, sess *webtransport.Session) bool

	// CheckOrigin validates the HTTP upgrade request's Origin. Nil means
	// allow all: WTWS authenticates in-band (HELLO token) and is designed
	// to be embedded cross-origin (the browser app and the tunnel server
	// are routinely on different origins). Set it to restrict origins.
	CheckOrigin func(r *http.Request) bool

	// FallbackHandler serves non-WebTransport requests reaching the
	// HTTP/3 server (your app's pages/API on the same port). Nil = 404.
	FallbackHandler http.Handler

	// Logger receives server logs. Nil = discard.
	Logger *log.Logger
}

// Server is a WTWS/1 WebTransport server. Create with NewServer; run with
// ListenAndServe (standalone), ServePacketConn (own UDP socket), or mount
// Handler() on an HTTP/3 server you manage with webtransport-go.
type Server struct {
	cfg     *Config
	wt      *webtransport.Server
	tlsConf *tls.Config
	hashB64 string
	log     *log.Logger

	mu       sync.Mutex
	sessions map[*webtransport.Session]struct{}
	closed   bool
}

// NewServer builds a Server from cfg, resolving TLS material (see Config).
func NewServer(cfg Config) (*Server, error) {
	c := cfg // copy; Server owns it
	s := &Server{cfg: &c, sessions: make(map[*webtransport.Session]struct{})}
	if c.Logger != nil {
		s.log = c.Logger
	} else {
		s.log = log.New(io.Discard, "wtws: ", log.LstdFlags)
	}

	tlsConf := c.TLSConfig
	if tlsConf == nil {
		var cert tls.Certificate
		var err error
		if c.KeyFile != "" || c.CertFile != "" {
			cert, s.hashB64, err = LoadOrCreateCert(c.KeyFile, c.CertFile)
		} else {
			cert, s.hashB64, err = EphemeralSelfSigned()
		}
		if err != nil {
			return nil, err
		}
		tlsConf = &tls.Config{Certificates: []tls.Certificate{cert}}
	} else if len(tlsConf.Certificates) > 0 && len(tlsConf.Certificates[0].Certificate) > 0 {
		s.hashB64 = CertHashB64(tlsConf.Certificates[0].Certificate[0])
	}

	checkOrigin := c.CheckOrigin
	if checkOrigin == nil {
		// Allow all by default (see Config.CheckOrigin). webtransport-go's
		// own same-origin default would break the primary use case: a
		// browser page on one origin tunneling through a server on another.
		checkOrigin = func(*http.Request) bool { return true }
	}

	s.tlsConf = tlsConf
	s.wt = &webtransport.Server{
		H3: http3.Server{
			Addr:      c.Addr,
			TLSConfig: http3.ConfigureTLSConfig(tlsConf),
			QUICConfig: &quic.Config{
				EnableDatagrams: true,
			},
			Handler: http.HandlerFunc(s.httpHandler),
		},
		CheckOrigin: checkOrigin,
	}
	return s, nil
}

// CertHashB64 is the pin for this server's certificate, for use in the
// browser client's serverCertificateHashes (base64 SHA-256 of the DER
// cert, unpadded). Empty when a custom TLSConfig without certificates was
// supplied.
func (s *Server) CertHashB64() string { return s.hashB64 }

// TLSConfig returns the effective TLS configuration (the supplied one, or
// the auto-generated self-signed pair). Useful for serving HTTPS pages
// with the same certificate — e.g. a demo page browsers must reach before
// they can pin the hash.
func (s *Server) TLSConfig() *tls.Config { return s.tlsConf }

// ListenAndServe starts the HTTP/3 + WebTransport server on Config.Addr
// and blocks until Close or a fatal error.
func (s *Server) ListenAndServe() error { return s.wt.ListenAndServe() }

// ServePacketConn serves WebTransport over an already-bound UDP socket
// (tests, custom listeners, socket activation). Blocks like ListenAndServe.
func (s *Server) ServePacketConn(c net.PacketConn) error { return s.wt.Serve(c) }

// Close shuts the server down: active sessions are closed with
// "server shutting down", then the listener stops.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	sessions := make([]*webtransport.Session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		_ = sess.CloseWithError(0, "server shutting down")
	}
	return s.wt.Close()
}

// Handler returns the HTTP/3 request handler: WebTransport upgrades are
// handled as WTWS sessions, everything else goes to Config.FallbackHandler
// (or 404). Mount it as the Handler of an http3.Server you serve through
// this Server's ListenAndServe/ServePacketConn — i.e. the normal path is
// FallbackHandler; Handler() exists for advanced embeddings where you
// drive the webtransport.Server yourself.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.httpHandler) }

func isWTUpgrade(r *http.Request) bool {
	// http3 surfaces the :protocol pseudo-header as r.Proto for extended
	// CONNECT (webtransport-go checks the same thing in Upgrade).
	return r.Method == http.MethodConnect && r.Proto == "webtransport"
}

func (s *Server) httpHandler(w http.ResponseWriter, r *http.Request) {
	if !isWTUpgrade(r) {
		if s.cfg.FallbackHandler != nil {
			s.cfg.FallbackHandler.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}
	sess, err := s.wt.Upgrade(w, r)
	if err != nil {
		s.log.Printf("upgrade failed: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = sess.CloseWithError(0, "server shutting down")
		return
	}
	s.sessions[sess] = struct{}{}
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.sessions, sess)
			s.mu.Unlock()
		}()
		s.serveSession(sess)
	}()
}

func (s *Server) serveSession(sess *webtransport.Session) {
	ctx := sess.Context()
	if s.cfg.OnSession != nil && s.cfg.OnSession(ctx, sess) {
		return // application owns this session now
	}
	s.handleSession(ctx, sessionAdapter{s: sess})
}
