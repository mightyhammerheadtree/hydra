// wtwsbench — WTWS/1 transport benchmark client (Go).
//
// Measures a WTWS server over loopback with the same mode set used for the
// Pulsar Direct bench (bench/pulsar/bench.mjs): handshake, download,
// upload, echo, request/response latency, concurrency. Output is one JSON
// object on stdout; diagnostics go to stderr.
//
// Targets are raw TCP servers (bench/transport-targets.mjs): echo, sink,
// source. The bench drives them through WTWS CONNECT streams, exactly as a
// browser's wtws.js would.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/mightyhammerheadtree/wtws/wtws"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/webtransport-go"
)

const MiB = 1024 * 1024

var pattern = func() []byte {
	b := make([]byte, 64*1024)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}()

type benchClient struct {
	sess *webtransport.Session
	ctrl *webtransport.Stream
}

func connect(addr, token string) (*benchClient, error) {
	d := &webtransport.Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, sess, err := d.Dial(ctx, "https://"+addr+"/wtws", http.Header{})
	if err != nil {
		return nil, err
	}
	ctrl, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteByte(0x01) // HELLO
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(token)))
	buf.WriteString(token)
	if _, err := ctrl.Write(buf.Bytes()); err != nil {
		return nil, err
	}
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(ctrl, hdr); err != nil {
		return nil, err
	}
	var ml [2]byte
	if _, err := io.ReadFull(ctrl, ml[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(ml[:]))
	if _, err := io.ReadFull(ctrl, msg); err != nil {
		return nil, err
	}
	if hdr[1] != 0 {
		return nil, fmt.Errorf("HELLO rejected: status=%d msg=%q", hdr[1], msg)
	}
	return &benchClient{sess: sess, ctrl: ctrl}, nil
}

func (c *benchClient) close() { _ = c.sess.CloseWithError(0, "bench done") }

func (c *benchClient) openTCP(target string) (*webtransport.Stream, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	st, err := c.sess.OpenStream()
	if err != nil {
		return nil, err
	}
	// Reuse the library's CONNECT framing (same bytes wtws.js sends).
	if err := wtws.WriteConnectHeader(st, host, uint16(port64)); err != nil {
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil {
		return nil, err
	}
	if status[0] != 0 {
		return nil, fmt.Errorf("CONNECT %s refused", target)
	}
	return st, nil
}

func medianFloat(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	return s[len(s)/2]
}

func mibps(bytes int64, ms float64) float64 {
	return float64(bytes) / MiB / (ms / 1000)
}

func round1(x float64) float64 { return float64(int64(x*10+0.5)) / 10 }

func writePattern(w io.Writer, total int64) error {
	sent := int64(0)
	for sent < total {
		n := int64(len(pattern))
		if rem := total - sent; rem < n {
			n = rem
		}
		if _, err := w.Write(pattern[:n]); err != nil {
			return err
		}
		sent += n
	}
	return nil
}

func countRead(r io.Reader, want int64) (int64, error) {
	buf := make([]byte, 32*1024)
	var got int64
	for got < want {
		n, err := r.Read(buf)
		got += int64(n)
		if got >= want {
			return got, nil // final chunk may arrive together with EOF
		}
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

type result struct {
	Tool            string  `json:"tool"`
	HandshakeMs     float64 `json:"handshake_ms,omitempty"`
	DownloadMiBs    float64 `json:"download_mib_s,omitempty"`
	UploadMiBs      float64 `json:"upload_mib_s,omitempty"`
	EchoMiBs        float64 `json:"echo_mib_s,omitempty"`
	RRMedianMs      float64 `json:"rr_median_ms,omitempty"`
	RRRps           float64 `json:"rr_rps,omitempty"`
	ConcurrencyMiBs float64 `json:"concurrency_mib_s,omitempty"`
}

func main() {
	addr := flag.String("addr", "127.0.0.1:4433", "WTWS server UDP address")
	token := flag.String("token", "", "WTWS auth token")
	echoT := flag.String("echo", "", "echo target host:port")
	sinkT := flag.String("sink", "", "sink target host:port")
	sourceT := flag.String("source", "", "source target host:port")
	mib := flag.Int64("mib", 20, "bulk transfer size in MiB")
	reps := flag.Int("reps", 3, "repetitions for bulk modes (median taken)")
	mode := flag.String("mode", "all", "all|handshake|download|upload|echo|rr|concurrency")
	flag.Parse()

	total := *mib * MiB
	out := result{Tool: "wtws-go"}
	fail := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "wtwsbench: "+format+"\n", args...)
		os.Exit(1)
	}
	want := func(m string) bool { return *mode == "all" || *mode == m }

	if want("handshake") {
		var times []float64
		for i := 0; i < 5; i++ {
			t0 := time.Now()
			c, err := connect(*addr, *token)
			if err != nil {
				fail("handshake: %v", err)
			}
			times = append(times, float64(time.Since(t0).Microseconds())/1000)
			c.close()
			time.Sleep(50 * time.Millisecond)
		}
		out.HandshakeMs = float64(int64(medianFloat(times)*10+0.5)) / 10
	}

	client, err := connect(*addr, *token)
	if err != nil {
		fail("connect: %v", err)
	}
	defer client.close()

	if want("download") {
		var speeds []float64
		for r := 0; r < *reps; r++ {
			st, err := client.openTCP(*sourceT)
			if err != nil {
				fail("download open: %v", err)
			}
			t0 := time.Now()
			got, err := countRead(st, total)
			ms := float64(time.Since(t0).Microseconds()) / 1000
			st.CancelWrite(0)
			st.CancelRead(0)
			if err != nil {
				fail("download read: %v", err)
			}
			speeds = append(speeds, mibps(got, ms))
			time.Sleep(30 * time.Millisecond)
		}
		out.DownloadMiBs = round1(medianFloat(speeds))
	}
	if want("upload") {
		var speeds []float64
		for r := 0; r < *reps; r++ {
			st, err := client.openTCP(*sinkT)
			if err != nil {
				fail("upload open: %v", err)
			}
			t0 := time.Now()
			err = writePattern(st, total)
			ms := float64(time.Since(t0).Microseconds()) / 1000
			_ = st.Close()
			if err != nil {
				fail("upload write: %v", err)
			}
			speeds = append(speeds, mibps(total, ms))
			time.Sleep(30 * time.Millisecond)
		}
		out.UploadMiBs = round1(medianFloat(speeds))
	}
	if want("echo") {
		var speeds []float64
		for r := 0; r < *reps; r++ {
			st, err := client.openTCP(*echoT)
			if err != nil {
				fail("echo open: %v", err)
			}
			type readRes struct {
				got int64
				err error
			}
			readCh := make(chan readRes, 1)
			go func() {
				got, err := countRead(st, total)
				readCh <- readRes{got, err}
			}()
			t0 := time.Now()
			if err := writePattern(st, total); err != nil {
				fail("echo write: %v", err)
			}
			rr := <-readCh
			ms := float64(time.Since(t0).Microseconds()) / 1000
			_ = st.Close()
			if rr.err != nil {
				fail("echo read: %v", rr.err)
			}
			speeds = append(speeds, mibps(rr.got, ms))
			time.Sleep(30 * time.Millisecond)
		}
		out.EchoMiBs = round1(medianFloat(speeds))
	}
	if want("rr") {
		st, err := client.openTCP(*echoT)
		if err != nil {
			fail("rr open: %v", err)
		}
		oneK := make([]byte, 1024)
		var lat []float64
		buf := make([]byte, 1024)
		for i := 0; i < 200; i++ {
			t0 := time.Now()
			if _, err := st.Write(oneK); err != nil {
				fail("rr write: %v", err)
			}
			if _, err := io.ReadFull(st, buf); err != nil {
				fail("rr read: %v", err)
			}
			lat = append(lat, float64(time.Since(t0).Microseconds())/1000)
		}
		_ = st.Close()
		med := medianFloat(lat)
		out.RRMedianMs = float64(int64(med*1000+0.5)) / 1000
		out.RRRps = float64(int64(1000/med + 0.5))
	}
	if want("concurrency") {
		const streams = 10
		const each = 5 * MiB
		t0 := time.Now()
		var wg sync.WaitGroup
		var mu sync.Mutex
		var totalGot int64
		errCh := make(chan error, streams)
		for i := 0; i < streams; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, err := client.openTCP(*sourceT)
				if err != nil {
					errCh <- err
					return
				}
				defer func() { st.CancelWrite(0); st.CancelRead(0) }()
				got, err := countRead(st, each)
				if err != nil {
					errCh <- err
					return
				}
				mu.Lock()
				totalGot += got
				mu.Unlock()
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				fail("concurrency: %v", err)
			}
		}
		ms := float64(time.Since(t0).Microseconds()) / 1000
		out.ConcurrencyMiBs = round1(mibps(totalGot, ms))
	}

	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(out); err != nil {
		fail("json: %v", err)
	}
}
