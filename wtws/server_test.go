package wtws

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/webtransport-go"
)

// startLoopbackServer starts a WTWS server on an ephemeral UDP port.
func startLoopbackServer(t *testing.T, cfg Config) (*Server, string) {
	t.Helper()
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:0"
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	udpConn, err := net.ListenPacket("udp", cfg.Addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServePacketConn(udpConn) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, udpConn.LocalAddr().String()
}

func dialWTWS(t *testing.T, addr string) *webtransport.Session {
	t.Helper()
	d := &webtransport.Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // pin-tested separately
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, sess, err := d.Dial(ctx, "https://"+addr+"/wtws", http.Header{})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = sess.CloseWithError(0, "test done") })
	return sess
}

func clientHello(t *testing.T, sess *webtransport.Session, token string) *webtransport.Stream {
	t.Helper()
	ctrl, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteByte(frameHello)
	_ = writeU16(&buf, uint16(len(token)))
	buf.WriteString(token)
	if _, err := ctrl.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	hdr, err := readExact(ctrl, 2)
	if err != nil {
		t.Fatal(err)
	}
	n, err := readU16(ctrl)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := readExact(ctrl, int(n))
	if err != nil {
		t.Fatal(err)
	}
	if hdr[0] != frameHelloReply {
		t.Fatalf("HELLO_REPLY frame = 0x%02x", hdr[0])
	}
	if hdr[1] != statusOK {
		t.Fatalf("HELLO rejected: status=%d msg=%q", hdr[1], msg)
	}
	return ctrl
}

// TestLoopbackFullSession exercises a real WebTransport session end to end:
// HELLO, TCP relay (CONNECT to a local echo server), UDP association.
func TestLoopbackFullSession(t *testing.T) {
	echoPort, closeEcho := startTCPEcho(t)
	defer closeEcho()
	udpPort, closeUDP := startUDPEcho(t)
	defer closeUDP()

	srv, addr := startLoopbackServer(t, Config{Token: "sekret"})
	if srv.CertHashB64() == "" {
		t.Fatal("expected a cert hash for the auto-signed cert")
	}
	want := CertHashB64(srv.TLSConfig().Certificates[0].Certificate[0])
	if srv.CertHashB64() != want {
		t.Fatalf("CertHashB64 = %q, want %q", srv.CertHashB64(), want)
	}

	sess := dialWTWS(t, addr)
	ctrl := clientHello(t, sess, "sekret")

	// TCP stream.
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteConnectHeader(st, "127.0.0.1", echoPort); err != nil {
		t.Fatal(err)
	}
	sb, err := readExact(st, 1)
	if err != nil || sb[0] != statusOK {
		t.Fatalf("CONNECT status = %v err=%v", sb, err)
	}
	if _, err := st.Write([]byte("hello-quic")); err != nil {
		t.Fatal(err)
	}
	got, err := readExact(st, len("hello-quic"))
	if err != nil || string(got) != "hello-quic" {
		t.Fatalf("echo = %q err=%v", got, err)
	}

	// UDP association.
	var abuf bytes.Buffer
	abuf.WriteByte(frameAssociate)
	abuf.WriteByte(5)
	_ = writeHostPort(&abuf, "127.0.0.1", udpPort)
	if _, err := ctrl.Write(abuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	hdr, err := readExact(ctrl, 3)
	if err != nil {
		t.Fatal(err)
	}
	if hdr[0] != frameAssociateRepl || hdr[1] != 5 || hdr[2] != statusOK {
		t.Fatalf("ASSOC_REPLY = %v", hdr)
	}
	if n, err := readU16(ctrl); err != nil || n != 0 {
		t.Fatalf("ASSOC_REPLY msgLen = %d err=%v", n, err)
	}
	if err := sess.SendDatagram(encodeDatagram(5, []byte("udp-echo-me"))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dg, err := sess.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("ReceiveDatagram: %v", err)
	}
	if !bytes.Equal(dg, encodeDatagram(5, []byte("udp-echo-me"))) {
		t.Fatalf("datagram echo = %v", dg)
	}
}

// TestLoopbackBadToken: HELLO with a wrong token is rejected in-band.
func TestLoopbackBadToken(t *testing.T) {
	_, addr := startLoopbackServer(t, Config{Token: "sekret"})
	sess := dialWTWS(t, addr)
	ctrl, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteByte(frameHello)
	_ = writeU16(&buf, 5)
	buf.WriteString("wrong")
	if _, err := ctrl.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	hdr, err := readExact(ctrl, 2)
	if err != nil {
		t.Fatal(err)
	}
	n, err := readU16(ctrl)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := readExact(ctrl, int(n))
	if err != nil {
		t.Fatal(err)
	}
	if hdr[1] != statusErr || string(msg) != "bad token" {
		t.Fatalf("bad-token reply status=%d msg=%q", hdr[1], msg)
	}
}

// TestDenyPrivateLoopback: with DenyPrivate, CONNECT to 127.0.0.1 fails.
func TestDenyPrivateLoopback(t *testing.T) {
	echoPort, closeEcho := startTCPEcho(t)
	defer closeEcho()
	_, addr := startLoopbackServer(t, Config{DenyPrivate: true})
	sess := dialWTWS(t, addr)
	_ = clientHello(t, sess, "")
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteConnectHeader(st, "127.0.0.1", echoPort); err != nil {
		t.Fatal(err)
	}
	sb, err := readExact(st, 1)
	if err != nil {
		t.Fatal(err)
	}
	if sb[0] != statusErr {
		t.Fatalf("CONNECT to loopback under deny-private = %d, want err", sb[0])
	}
}

// TestLoadOrCreateCertStableHash: persisted key yields the same cert hash.
func TestLoadOrCreateCertStableHash(t *testing.T) {
	dir := t.TempDir()
	_, h1, err := LoadOrCreateCert(dir+"/wtws-key.pem", dir+"/wtws-cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	_, h2, err := LoadOrCreateCert(dir+"/wtws-key.pem", dir+"/wtws-cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	if h1 == "" || h1 != h2 {
		t.Fatalf("hash not stable: %q vs %q", h1, h2)
	}
	// And the key file is a PEM private key (JS-compatible format).
	b, err := os.ReadFile(dir + "/wtws-key.pem")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("PRIVATE KEY")) {
		n := 40
		if len(b) < n {
			n = len(b)
		}
		t.Fatalf("key file is not PEM: %q", b[:n])
	}
}
