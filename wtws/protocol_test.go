package wtws

import (
	"bytes"
	"net"
	"strings"
	"testing"
)

func TestStatusFrameBytes(t *testing.T) {
	var buf bytes.Buffer
	if err := writeHelloReply(&buf, true, "ignored"); err != nil {
		t.Fatal(err)
	}
	want := []byte{0x01, 0x00, 0x00, 0x00}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("HELLO_REPLY ok = % x, want % x", buf.Bytes(), want)
	}

	buf.Reset()
	if err := writeHelloReply(&buf, false, "bad token"); err != nil {
		t.Fatal(err)
	}
	want = append([]byte{0x01, 0x01, 0x00, 0x09}, []byte("bad token")...)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("HELLO_REPLY err = % x, want % x", buf.Bytes(), want)
	}

	buf.Reset()
	if err := writeAssociateReply(&buf, 7, false, "boom"); err != nil {
		t.Fatal(err)
	}
	want = append([]byte{0x02, 0x07, 0x01, 0x00, 0x04}, []byte("boom")...)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("ASSOC_REPLY err = % x, want % x", buf.Bytes(), want)
	}
}

func TestStatusFrameTruncation(t *testing.T) {
	var buf bytes.Buffer
	long := strings.Repeat("x", 600)
	if err := writeHelloReply(&buf, false, long); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if len(b) != 4+512 {
		t.Fatalf("truncated reply len = %d, want %d", len(b), 4+512)
	}
	if b[2] != 0x02 || b[3] != 0x00 { // 512 = 0x0200
		t.Fatalf("msgLen = %02x%02x, want 0200", b[2], b[3])
	}
}

func TestConnectHeaderBytes(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteConnectHeader(&buf, "127.0.0.1", 8080); err != nil {
		t.Fatal(err)
	}
	want := append([]byte{0x10, 0x00, 0x09}, []byte("127.0.0.1")...)
	want = append(want, 0x1F, 0x90) // 8080 BE
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("CONNECT = % x, want % x", buf.Bytes(), want)
	}
	host, port, err := ReadConnectHeader(bytes.NewReader(want))
	if err != nil || host != "127.0.0.1" || port != 8080 {
		t.Fatalf("round-trip = %q:%d err=%v", host, port, err)
	}
	if _, _, err := ReadConnectHeader(bytes.NewReader([]byte{0x42})); err == nil {
		t.Fatal("expected error on bad frame byte")
	}
}

func TestHelloRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteByte(frameHello)
	_ = writeU16(&buf, 6)
	buf.WriteString("sekret")
	tok, err := readHello(&buf)
	if err != nil || tok != "sekret" {
		t.Fatalf("readHello = %q err=%v", tok, err)
	}
}

func TestDatagramCodec(t *testing.T) {
	b := encodeDatagram(3, []byte("hi"))
	if !bytes.Equal(b, []byte{3, 'h', 'i'}) {
		t.Fatalf("encode = %v", b)
	}
	id, payload, err := decodeDatagram(b)
	if err != nil || id != 3 || string(payload) != "hi" {
		t.Fatalf("decode = %d %q err=%v", id, payload, err)
	}
	if _, _, err := decodeDatagram(nil); err == nil {
		t.Fatal("expected error on empty datagram")
	}
}

func TestCertHashGolden(t *testing.T) {
	// SHA-256("") base64 unpadded — formula check independent of impl path.
	got := CertHashB64(nil)
	want := "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	if got != want {
		t.Fatalf("CertHashB64(nil) = %q, want %q", got, want)
	}
}

func TestIsDeniedIP(t *testing.T) {
	denied := []string{"127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "fd00::1", "198.18.0.1"}
	for _, s := range denied {
		if !IsDeniedIP(parseIPForTest(s)) {
			t.Errorf("%s should be denied", s)
		}
	}
	allowed := []string{"8.8.8.8", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"}
	for _, s := range allowed {
		if IsDeniedIP(parseIPForTest(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func parseIPForTest(s string) net.IP { return net.ParseIP(s) }
