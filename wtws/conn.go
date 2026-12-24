package wtws

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/quic-go/webtransport-go"
)

// StreamConn adapts a WebTransport bidi stream to net.Conn — the
// WebSocket-like handle embedders expect: grab a stream, read/write bytes
// (or length-prefixed messages, below), done. LocalAddr/RemoteAddr report
// the owning session's addresses.
type StreamConn struct {
	st     wtStream
	local  net.Addr
	remote net.Addr
}

// NewStreamConn wraps a raw webtransport stream as a net.Conn.
func NewStreamConn(sess *webtransport.Session, st *webtransport.Stream) *StreamConn {
	c := &StreamConn{st: st}
	if sess != nil {
		c.local = sess.LocalAddr()
		c.remote = sess.RemoteAddr()
	}
	return c
}

// AcceptStreamConn accepts the next bidi stream on sess and wraps it.
func AcceptStreamConn(ctx context.Context, sess *webtransport.Session) (*StreamConn, error) {
	st, err := sess.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return NewStreamConn(sess, st), nil
}

func (c *StreamConn) Read(b []byte) (int, error)  { return c.st.Read(b) }
func (c *StreamConn) Write(b []byte) (int, error) { return c.st.Write(b) }
func (c *StreamConn) Close() error                { return c.st.Close() }

func (c *StreamConn) LocalAddr() net.Addr  { return c.local }
func (c *StreamConn) RemoteAddr() net.Addr { return c.remote }

// Deadlines: forwarded when the underlying stream supports them
// (*webtransport.Stream does); accepted-and-ignored otherwise.
func (c *StreamConn) SetDeadline(t time.Time) error {
	if d, ok := c.st.(interface{ SetDeadline(time.Time) error }); ok {
		return d.SetDeadline(t)
	}
	return nil
}

func (c *StreamConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.st.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

func (c *StreamConn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.st.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}

// --- length-prefixed messages (websocket-style framing for app streams) ---

const maxMessageLen = 16 << 20 // 16 MiB sanity cap

// SendMessage writes one length-prefixed message: [u32 BE len][payload].
// This is a convenience for application streams (see Config.OnSession);
// the WTWS relay protocol itself never uses this framing.
func (c *StreamConn) SendMessage(payload []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if err := writeAll(c.st, hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		return writeAll(c.st, payload)
	}
	return nil
}

// RecvMessage reads one length-prefixed message written by SendMessage.
func (c *StreamConn) RecvMessage() ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.st, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxMessageLen {
		return nil, fmt.Errorf("wtws: message too large: %d bytes", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.st, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
