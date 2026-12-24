// WTWS/1 wire protocol — shared framing between server and client.
//
// A WebTransport session is one client connection. The first bidi stream
// the client opens is the CONTROL stream:
//
//	client → server: HELLO        [0x01][u16 tokenLen][token]
//	server → client: HELLO_REPLY  [0x01][status u8][u16 msgLen][msg?]
//
// — then the control stream carries multiplexed UDP associations:
//
//	client → server: ASSOCIATE    [0x02][assocId u8][hostPort]
//	server → client: ASSOC_REPLY  [0x02][assocId u8][status u8][u16 msgLen][msg?]
//	client → server: RELEASE      [0x03][assocId u8]
//
// where hostPort = [u16 hostLen][host bytes][u16 port BE] and error
// messages in replies are truncated to 512 bytes (matching wtws.js).
//
// Every later bidi stream is one TCP connection:
//
//	client → server: CONNECT      [0x10][hostPort]   (first frame)
//	server → client: status u8    (0x00 ok, 0x01 error)
//	then: raw bytes both ways until either side half-closes (FIN).
//
// UDP payloads ride QUIC datagrams: [assocId u8][payload...], both ways.
// A session with no datagram support (HTTP/2 fallback) gets an error on
// ASSOCIATE — UDP-over-WTWS requires QUIC datagrams in v1.
//
// This implementation is byte-compatible with the JavaScript reference
// (wtws/server.mjs + wtws/session.mjs + wtws/client/wtws.js): a browser
// client works against either server unchanged.
package wtws

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	frameHello         = 0x01
	frameHelloReply    = 0x01
	frameAssociate     = 0x02
	frameAssociateRepl = 0x02
	frameRelease       = 0x03
	frameConnect       = 0x10
)

const (
	statusOK  = 0x00
	statusErr = 0x01
)

const (
	maxTokenLen = 4096
	maxHostLen  = 1024
	maxErrMsg   = 512 // error message truncation in status replies (wtws.js parity)
)

var errDenied = errors.New("destination denied by --deny-private policy")

// ProtocolName is the WTWS protocol identifier.
const ProtocolName = "wtws/1"

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func readExact(r io.Reader, n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeU16(w io.Writer, v uint16) error {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return writeAll(w, b[:])
}

func readU16(r io.Reader) (uint16, error) {
	b, err := readExact(r, 2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func appendU16(b []byte, v uint16) []byte {
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], v)
	return append(b, tmp[:]...)
}

func writeHostPort(w io.Writer, host string, port uint16) error {
	if len(host) > maxHostLen {
		return fmt.Errorf("host too long")
	}
	if err := writeU16(w, uint16(len(host))); err != nil {
		return err
	}
	if err := writeAll(w, []byte(host)); err != nil {
		return err
	}
	return writeU16(w, port)
}

func readHostPort(r io.Reader) (string, uint16, error) {
	n, err := readU16(r)
	if err != nil {
		return "", 0, err
	}
	if n > maxHostLen {
		return "", 0, fmt.Errorf("host too long")
	}
	hb, err := readExact(r, int(n))
	if err != nil {
		return "", 0, err
	}
	port, err := readU16(r)
	if err != nil {
		return "", 0, err
	}
	return string(hb), port, nil
}

// --- status replies ---------------------------------------------------------

func truncateMsg(msg string) string {
	if len(msg) > maxErrMsg {
		return msg[:maxErrMsg]
	}
	return msg
}

// writeStatusFrame writes [type][status][u16 msgLen][msg?] (HELLO_REPLY form).
func writeStatusFrame(w io.Writer, frameType byte, ok bool, msg string) error {
	status := byte(statusOK)
	if !ok {
		status = statusErr
	} else {
		msg = ""
	}
	msg = truncateMsg(msg)
	head := appendU16([]byte{frameType, status}, uint16(len(msg)))
	if err := writeAll(w, head); err != nil {
		return err
	}
	if len(msg) > 0 {
		return writeAll(w, []byte(msg))
	}
	return nil
}

// --- control stream frames --------------------------------------------------

func readHello(r io.Reader) (string, error) {
	t, err := readExact(r, 1)
	if err != nil {
		return "", err
	}
	if t[0] != frameHello {
		return "", fmt.Errorf("expected HELLO frame (0x%02x), got 0x%02x", frameHello, t[0])
	}
	n, err := readU16(r)
	if err != nil {
		return "", err
	}
	if n > maxTokenLen {
		return "", fmt.Errorf("token too long")
	}
	tok, err := readExact(r, int(n))
	if err != nil {
		return "", err
	}
	return string(tok), nil
}

func writeHelloReply(w io.Writer, ok bool, msg string) error {
	return writeStatusFrame(w, frameHelloReply, ok, msg)
}

func readAssociatePayload(r io.Reader) (byte, string, uint16, error) {
	idb, err := readExact(r, 1)
	if err != nil {
		return 0, "", 0, err
	}
	host, port, err := readHostPort(r)
	return idb[0], host, port, err
}

func writeAssociateReply(w io.Writer, id byte, ok bool, msg string) error {
	status := byte(statusOK)
	if !ok {
		status = statusErr
	} else {
		msg = ""
	}
	msg = truncateMsg(msg)
	head := appendU16([]byte{frameAssociateRepl, id, status}, uint16(len(msg)))
	if err := writeAll(w, head); err != nil {
		return err
	}
	if len(msg) > 0 {
		return writeAll(w, []byte(msg))
	}
	return nil
}

// --- TCP stream frames ------------------------------------------------------

// ReadConnectHeader reads the CONNECT frame that begins every TCP stream
// and returns the requested destination. Exported for embedders building
// custom stream handlers.
func ReadConnectHeader(r io.Reader) (host string, port uint16, err error) {
	return readConnect(r)
}

func readConnect(r io.Reader) (string, uint16, error) {
	t, err := readExact(r, 1)
	if err != nil {
		return "", 0, err
	}
	if t[0] != frameConnect {
		return "", 0, fmt.Errorf("expected CONNECT frame (0x%02x), got 0x%02x", frameConnect, t[0])
	}
	return readHostPort(r)
}

// WriteConnectHeader writes a CONNECT frame (client side / embedders).
func WriteConnectHeader(w io.Writer, host string, port uint16) error {
	if err := writeAll(w, []byte{frameConnect}); err != nil {
		return err
	}
	return writeHostPort(w, host, port)
}

// --- datagrams --------------------------------------------------------------

func encodeDatagram(id byte, payload []byte) []byte {
	b := make([]byte, 1+len(payload))
	b[0] = id
	copy(b[1:], payload)
	return b
}

func decodeDatagram(b []byte) (byte, []byte, error) {
	if len(b) < 1 {
		return 0, nil, errors.New("empty datagram")
	}
	return b[0], b[1:], nil
}
