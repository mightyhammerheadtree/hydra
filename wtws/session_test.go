package wtws

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/webtransport-go"
)

// --- in-memory fake stream pair (half-close aware, like QUIC streams) ------

type fakePipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool // write side closed: reads drain then EOF
}

func newFakePipe() *fakePipe {
	p := &fakePipe{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

type fakeStream struct {
	r *fakePipe // read from peer's writes
	w *fakePipe // write to peer's reads

	readErrMu sync.Mutex
	readErr   error
}

func fakeStreamPair() (a, b *fakeStream) {
	p1, p2 := newFakePipe(), newFakePipe()
	return &fakeStream{r: p2, w: p1}, &fakeStream{r: p1, w: p2}
}

func (s *fakeStream) Read(b []byte) (int, error) {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	for len(s.r.buf) == 0 && !s.r.closed {
		s.readErrMu.Lock()
		re := s.readErr
		s.readErrMu.Unlock()
		if re != nil {
			return 0, re
		}
		s.r.cond.Wait()
	}
	if len(s.r.buf) > 0 {
		n := copy(b, s.r.buf)
		s.r.buf = s.r.buf[n:]
		return n, nil
	}
	return 0, io.EOF
}

func (s *fakeStream) Write(b []byte) (int, error) {
	s.w.mu.Lock()
	defer s.w.mu.Unlock()
	if s.w.closed {
		return 0, io.ErrClosedPipe
	}
	s.w.buf = append(s.w.buf, b...)
	s.w.cond.Broadcast()
	return len(b), nil
}

// Close closes the write side (FIN), matching webtransport.Stream.Close.
func (s *fakeStream) Close() error { return s.CloseWrite() }

func (s *fakeStream) CloseWrite() error {
	s.w.mu.Lock()
	s.w.closed = true
	s.w.cond.Broadcast()
	s.w.mu.Unlock()
	return nil
}

func (s *fakeStream) CancelRead(webtransport.StreamErrorCode) {
	s.readErrMu.Lock()
	s.readErr = errors.New("stream reset (read cancelled)")
	s.readErrMu.Unlock()
	s.r.mu.Lock()
	s.r.cond.Broadcast()
	s.r.mu.Unlock()
}

func (s *fakeStream) CancelWrite(webtransport.StreamErrorCode) { _ = s.CloseWrite() }

// --- fake session -----------------------------------------------------------

type fakeSession struct {
	ctx    context.Context
	cancel context.CancelFunc

	streams   chan wtStream
	dgIn      chan []byte
	mu        sync.Mutex
	dgOut     [][]byte
	closeCode *webtransport.SessionErrorCode
	closeMsg  string
}

func newFakeSession() *fakeSession {
	ctx, cancel := context.WithCancel(context.Background())
	return &fakeSession{
		ctx:     ctx,
		cancel:  cancel,
		streams: make(chan wtStream, 32),
		dgIn:    make(chan []byte, 32),
	}
}

func (f *fakeSession) Context() context.Context { return f.ctx }

func (f *fakeSession) AcceptStream(ctx context.Context) (wtStream, error) {
	select {
	case st := <-f.streams:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.ctx.Done():
		return nil, f.ctx.Err()
	}
}

func (f *fakeSession) SendDatagram(b []byte) error {
	f.mu.Lock()
	f.dgOut = append(f.dgOut, append([]byte(nil), b...))
	f.mu.Unlock()
	return nil
}

func (f *fakeSession) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case dg := <-f.dgIn:
		return dg, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.ctx.Done():
		return nil, f.ctx.Err()
	}
}

func (f *fakeSession) CloseWithError(code webtransport.SessionErrorCode, msg string) error {
	f.mu.Lock()
	c := code
	f.closeCode = &c
	f.closeMsg = msg
	f.mu.Unlock()
	f.cancel()
	return nil
}

func (f *fakeSession) sentDatagrams() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.dgOut...)
}

// --- helpers ----------------------------------------------------------------

func startTCPEcho(t *testing.T) (port uint16, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), func() { _ = ln.Close() }
}

func startUDPEcho(t *testing.T) (port uint16, closeFn func()) {
	t.Helper()
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	c, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(buf[:n], src)
		}
	}()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port), func() { _ = c.Close() }
}

func writeHelloClient(t *testing.T, s wtStream, token string) {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteByte(frameHello)
	_ = writeU16(&buf, uint16(len(token)))
	buf.WriteString(token)
	if _, err := s.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
}

func readStatusReply(t *testing.T, s wtStream, framed bool) (status byte, msg string) {
	t.Helper()
	if framed {
		hdr, err := readExact(s, 2)
		if err != nil {
			t.Fatal(err)
		}
		n, err := readU16(s)
		if err != nil {
			t.Fatal(err)
		}
		b, err := readExact(s, int(n))
		if err != nil {
			t.Fatal(err)
		}
		return hdr[1], string(b)
	}
	b, err := readExact(s, 1)
	if err != nil {
		t.Fatal(err)
	}
	return b[0], ""
}

// --- tests ------------------------------------------------------------------

func TestBadTokenRejected(t *testing.T) {
	srv := &Server{cfg: &Config{Token: "sekret"}}
	sess := newFakeSession()
	ctrlClient, ctrlServer := fakeStreamPair()
	sess.streams <- ctrlServer

	done := make(chan struct{})
	go func() {
		srv.handleSession(sess.ctx, sess)
		close(done)
	}()

	writeHelloClient(t, ctrlClient, "wrong")
	status, msg := readStatusReply(t, ctrlClient, true)
	if status != statusErr || msg != "bad token" {
		t.Fatalf("reply status=%d msg=%q, want err/bad token", status, msg)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleSession did not return after bad token")
	}
	sess.mu.Lock()
	if sess.closeCode == nil || *sess.closeCode != 1 {
		t.Fatalf("session close code = %v, want 1", sess.closeCode)
	}
	sess.mu.Unlock()
}

func TestHelloOKThenTCPStreamAndUDPAssoc(t *testing.T) {
	echoPort, closeEcho := startTCPEcho(t)
	defer closeEcho()
	udpPort, closeUDP := startUDPEcho(t)
	defer closeUDP()

	srv := &Server{cfg: &Config{Token: "sekret"}}
	sess := newFakeSession()
	ctrlClient, ctrlServer := fakeStreamPair()
	sess.streams <- ctrlServer

	go srv.handleSession(sess.ctx, sess)

	writeHelloClient(t, ctrlClient, "sekret")
	status, _ := readStatusReply(t, ctrlClient, true)
	if status != statusOK {
		t.Fatalf("HELLO reply status = %d, want ok", status)
	}

	// UDP association over the control stream.
	var abuf bytes.Buffer
	abuf.WriteByte(frameAssociate)
	abuf.WriteByte(9)
	_ = writeHostPort(&abuf, "127.0.0.1", udpPort)
	if _, err := ctrlClient.Write(abuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	hdr, err := readExact(ctrlClient, 3) // [0x02][id][status]
	if err != nil {
		t.Fatal(err)
	}
	if hdr[0] != frameAssociateRepl || hdr[1] != 9 || hdr[2] != statusOK {
		t.Fatalf("ASSOC_REPLY = %v", hdr)
	}
	if n, err := readU16(ctrlClient); err != nil || n != 0 {
		t.Fatalf("ASSOC_REPLY msgLen = %d err=%v", n, err)
	}

	// Datagram into the association comes back out as a session datagram.
	sess.dgIn <- encodeDatagram(9, []byte("udp-ping"))
	deadline := time.Now().Add(2 * time.Second)
	for {
		found := false
		for _, dg := range sess.sentDatagrams() {
			if bytes.Equal(dg, encodeDatagram(9, []byte("udp-ping"))) {
				found = true
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no UDP echo datagram; got %v", sess.sentDatagrams())
		}
		time.Sleep(5 * time.Millisecond)
	}

	// TCP stream: CONNECT to the echo server, ping/pong.
	tcpClient, tcpServer := fakeStreamPair()
	sess.streams <- tcpServer
	if err := WriteConnectHeader(tcpClient, "127.0.0.1", echoPort); err != nil {
		t.Fatal(err)
	}
	st, _ := readStatusReply(t, tcpClient, false)
	if st != statusOK {
		t.Fatalf("CONNECT status = %d, want ok", st)
	}
	if _, err := tcpClient.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got, err := readExact(tcpClient, 4)
	if err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q err=%v", got, err)
	}
	sess.cancel()
}

func TestTCPStreamRefused(t *testing.T) {
	// Grab a port then close it so CONNECT is refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()

	srv := &Server{cfg: &Config{}}
	sess := newFakeSession()
	s := &wtwsSession{sess: sess, cfg: srv.cfg}
	tcpClient, tcpServer := fakeStreamPair()
	go s.handleTCPStream(sess.ctx, tcpServer)
	if err := WriteConnectHeader(tcpClient, "127.0.0.1", deadPort); err != nil {
		t.Fatal(err)
	}
	st, _ := readStatusReply(t, tcpClient, false)
	if st != statusErr {
		t.Fatalf("CONNECT refused status = %d, want err", st)
	}
	sess.cancel()
}

func TestTCPStreamHalfClose(t *testing.T) {
	// Target reads until EOF, then replies "bye" — verifies FIN
	// propagates as half-close without truncating the reply direction.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.ReadAll(c) // until server-side CloseWrite
		_, _ = c.Write([]byte("bye"))
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	srv := &Server{cfg: &Config{}}
	sess := newFakeSession()
	s := &wtwsSession{sess: sess, cfg: srv.cfg}
	tcpClient, tcpServer := fakeStreamPair()
	go s.handleTCPStream(sess.ctx, tcpServer)

	if err := WriteConnectHeader(tcpClient, "127.0.0.1", port); err != nil {
		t.Fatal(err)
	}
	st, _ := readStatusReply(t, tcpClient, false)
	if st != statusOK {
		t.Fatalf("CONNECT status = %d, want ok", st)
	}
	if _, err := tcpClient.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = tcpClient.CloseWrite() // FIN: target sees EOF, then replies

	got := make([]byte, 3)
	if _, err := io.ReadFull(tcpClient, got); err != nil {
		t.Fatalf("read after half-close: %v", err)
	}
	if string(got) != "bye" {
		t.Fatalf("after half-close got %q, want bye", got)
	}
	sess.cancel()
}
