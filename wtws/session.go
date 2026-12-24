package wtws

import (
	"context"
	"crypto/subtle"
	"io"
	"net"
	"sync"
	"time"

	"github.com/quic-go/webtransport-go"
)

// wtStream is the minimal bidi-stream surface the session handler needs.
// *webtransport.Stream satisfies it; tests substitute in-memory fakes.
type wtStream interface {
	io.Reader
	io.Writer
	io.Closer
	CancelRead(webtransport.StreamErrorCode)
	CancelWrite(webtransport.StreamErrorCode)
}

// wtSession is the minimal session surface the handler needs.
type wtSession interface {
	Context() context.Context
	AcceptStream(ctx context.Context) (wtStream, error)
	SendDatagram(b []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
	CloseWithError(webtransport.SessionErrorCode, string) error
}

type sessionAdapter struct{ s *webtransport.Session }

func (a sessionAdapter) Context() context.Context { return a.s.Context() }

func (a sessionAdapter) AcceptStream(ctx context.Context) (wtStream, error) {
	st, err := a.s.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (a sessionAdapter) SendDatagram(b []byte) error { return a.s.SendDatagram(b) }

func (a sessionAdapter) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return a.s.ReceiveDatagram(ctx)
}

func (a sessionAdapter) CloseWithError(code webtransport.SessionErrorCode, msg string) error {
	return a.s.CloseWithError(code, msg)
}

type udpAssoc struct {
	conn *net.UDPConn
}

type wtwsSession struct {
	sess wtSession
	cfg  *Config

	mu     sync.Mutex
	assocs map[byte]*udpAssoc
}

func authOK(got, want string) bool {
	if want == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// handleSession runs one WTWS session to completion: HELLO auth on the
// control stream, UDP associations over datagrams, TCP relay per stream.
// Blocks until the session context ends.
func (srv *Server) handleSession(ctx context.Context, sess wtSession) {
	s := &wtwsSession{sess: sess, cfg: srv.cfg, assocs: make(map[byte]*udpAssoc)}
	defer s.closeAllAssocs()

	ctrl, err := sess.AcceptStream(ctx)
	if err != nil {
		return
	}
	token, err := readHello(ctrl)
	if err != nil {
		_ = sess.CloseWithError(1, "bad handshake")
		return
	}
	if !authOK(token, srv.cfg.Token) {
		_ = writeHelloReply(ctrl, false, "bad token")
		_ = ctrl.Close()
		// Grace before closing the session: webtransport-go resets all
		// streams on session close, discarding the client's unread reply
		// buffer if the close capsule lands first. 500ms is orders of
		// magnitude beyond loopback/WAN delivery of the (already sent)
		// reply; honest clients close the session themselves on
		// rejection, which ends the wait immediately.
		select {
		case <-ctx.Done():
		case <-time.After(500 * time.Millisecond):
			_ = sess.CloseWithError(1, "unauthorized")
		}
		return
	}
	if err := writeHelloReply(ctrl, true, ""); err != nil {
		return
	}

	// Control stream drives UDP associations for the life of the session;
	// incoming datagrams route to associations; every later bidi stream
	// is one relayed TCP connection.
	go s.controlLoop(ctx, ctrl)
	go s.datagramLoop(ctx)
	go s.acceptTCPStreams(ctx)

	<-ctx.Done()
}

func (s *wtwsSession) closeAllAssocs() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, a := range s.assocs {
		_ = a.conn.Close()
		delete(s.assocs, id)
	}
}

// --- control stream ---------------------------------------------------------

func (s *wtwsSession) controlLoop(ctx context.Context, ctrl wtStream) {
	defer func() {
		// The control stream is the session's lifeline; if it dies the
		// session is unusable.
		_ = s.sess.CloseWithError(1, "control stream ended")
	}()
	for {
		t, err := readExact(ctrl, 1)
		if err != nil {
			return
		}
		switch t[0] {
		case frameAssociate:
			id, host, port, err := readAssociatePayload(ctrl)
			if err != nil {
				return
			}
			conn, derr := s.cfg.dialUDP(ctx, host, port)
			if derr != nil {
				if werr := writeAssociateReply(ctrl, id, false, derr.Error()); werr != nil {
					return
				}
				continue
			}
			s.mu.Lock()
			if old, ok := s.assocs[id]; ok {
				_ = old.conn.Close()
			}
			s.assocs[id] = &udpAssoc{conn: conn}
			s.mu.Unlock()
			if werr := writeAssociateReply(ctrl, id, true, ""); werr != nil {
				return
			}
			go s.udpReadPump(id, conn)
		case frameRelease:
			idb, err := readExact(ctrl, 1)
			if err != nil {
				return
			}
			s.mu.Lock()
			if a, ok := s.assocs[idb[0]]; ok {
				_ = a.conn.Close()
				delete(s.assocs, idb[0])
			}
			s.mu.Unlock()
		default:
			return
		}
	}
}

func (s *wtwsSession) udpReadPump(id byte, conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		// Oversized-for-datagram replies are dropped by SendDatagram's
		// error (ignored here); TCP streams have no such limit.
		_ = s.sess.SendDatagram(encodeDatagram(id, buf[:n]))
	}
}

func (s *wtwsSession) datagramLoop(ctx context.Context) {
	for {
		dg, err := s.sess.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		id, payload, err := decodeDatagram(dg)
		if err != nil {
			continue
		}
		s.mu.Lock()
		a, ok := s.assocs[id]
		s.mu.Unlock()
		if !ok {
			continue
		}
		_, _ = a.conn.Write(payload)
	}
}

// --- TCP streams ------------------------------------------------------------

func (s *wtwsSession) acceptTCPStreams(ctx context.Context) {
	for {
		st, err := s.sess.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.handleTCPStream(ctx, st)
	}
}

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func relayCopy(dst io.Writer, src io.Reader) {
	buf := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(buf)
	_, _ = io.CopyBuffer(dst, src, *buf)
}

func (s *wtwsSession) handleTCPStream(ctx context.Context, st wtStream) {
	defer func() { _ = st.Close() }()

	host, port, err := readConnect(st)
	if err != nil {
		st.CancelRead(0)
		return
	}
	conn, err := s.cfg.dialTCP(ctx, host, port)
	if err != nil {
		_ = writeAll(st, []byte{statusErr})
		return
	}
	defer func() { _ = conn.Close() }()
	if err := writeAll(st, []byte{statusOK}); err != nil {
		return
	}

	// Relay both directions. FIN on one side half-closes the peer
	// (CloseWrite on the TCP side, stream Close on ours) instead of
	// truncating the other direction. Session teardown cancels both.
	done := make(chan struct{}, 2)
	go func() {
		relayCopy(conn, st)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		relayCopy(st, conn)
		_ = st.Close()
		done <- struct{}{}
	}()

	finished := 0
	for finished < 2 {
		select {
		case <-done:
			finished++
		case <-ctx.Done():
			_ = conn.Close()
			st.CancelWrite(0)
			st.CancelRead(0)
			for finished < 2 {
				<-done
				finished++
			}
		}
	}
}
