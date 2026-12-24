// WTWS session handling: auth on the control stream, TCP relay on
// per-connection bidi streams, UDP associations over QUIC datagrams.
package main

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/quic-go/webtransport-go"
)

type serverConfig struct {
	token       string
	denyPrivate bool
}

type udpAssoc struct {
	conn *net.UDPConn
}

type wtwsSession struct {
	sess *webtransport.Session
	cfg  serverConfig

	mu     sync.Mutex
	assocs map[byte]*udpAssoc
}

func handleSession(ctx context.Context, sess *webtransport.Session, cfg serverConfig) {
	s := &wtwsSession{sess: sess, cfg: cfg, assocs: make(map[byte]*udpAssoc)}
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
	if !authOK(token, cfg.token) {
		_ = writeHelloReply(ctrl, false, "bad token")
		_ = ctrl.Close()
		_ = sess.CloseWithError(1, "unauthorized")
		return
	}
	if err := writeHelloReply(ctrl, true, ""); err != nil {
		return
	}

	// Control stream drives UDP associations for the life of the session.
	go s.controlLoop(ctx, ctrl)
	// Incoming datagrams are routed to UDP associations.
	go s.datagramLoop(ctx)
	// Every later bidi stream is one TCP connection.
	go s.acceptTCPStreams(ctx)

	<-ctx.Done()
}

func authOK(got, want string) bool {
	if want == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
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

func (s *wtwsSession) controlLoop(ctx context.Context, ctrl *webtransport.Stream) {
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
			go s.udpReadPump(ctx, id, conn)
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

func (s *wtwsSession) udpReadPump(ctx context.Context, id byte, conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		// Oversized-for-datagram replies are dropped (QUIC datagram size
		// limits); TCP streams have no such limit.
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

func (s *wtwsSession) handleTCPStream(ctx context.Context, st *webtransport.Stream) {
	defer func() { _ = st.Close() }()

	host, port, err := readConnect(st)
	if err != nil {
		_ = st.CancelRead(0)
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
		_, _ = io.Copy(conn, st)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(st, conn)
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

// --- dialing (with optional --deny-private SSRF guard) ----------------------

func isDeniedIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		o := ip4
		return o[0] == 0 || o[0] == 10 || o[0] == 127 || o[0] >= 224 ||
			(o[0] == 100 && (o[1]&0xC0) == 0x40) || // CGNAT 100.64/10
			(o[0] == 169 && o[1] == 254) || // link-local incl. cloud metadata
			(o[0] == 172 && (o[1]&0xF0) == 16) ||
			(o[0] == 192 && o[1] == 168) ||
			(o[0] == 198 && (o[1]&0xFE) == 18) // benchmarking 198.18/15
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		(len(ip) == net.IPv6len && (ip[0]&0xFE) == 0xFC) // ULA fc00::/7
}

// resolveAllowed resolves host to IPs, dropping denied ones when the
// deny-private policy is on. Errors when nothing allowed remains.
func (cfg serverConfig) resolveAllowed(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if cfg.denyPrivate && isDeniedIP(ip) {
			return nil, errDenied
		}
		return []net.IP{ip}, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if cfg.denyPrivate {
		kept := ips[:0]
		for _, ip := range ips {
			if !isDeniedIP(ip) {
				kept = append(kept, ip)
			}
		}
		ips = kept
		if len(ips) == 0 {
			return nil, errDenied
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for host %q", host)
	}
	return ips, nil
}

func (cfg serverConfig) dialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ips, err := cfg.resolveAllowed(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), fmt.Sprint(port)))
}

func (cfg serverConfig) dialUDP(ctx context.Context, host string, port uint16) (*net.UDPConn, error) {
	ips, err := cfg.resolveAllowed(ctx, host)
	if err != nil {
		return nil, err
	}
	return net.DialUDP("udp", nil, &net.UDPAddr{IP: ips[0], Port: int(port)})
}
