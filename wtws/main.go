// WTWS — a WebTransport tunnel server (wtws/1).
//
// One WebTransport (HTTP/3 + QUIC) session per client. Inside it:
// reliable bidi streams carry TCP connections, QUIC datagrams carry
// UDP associations. See protocol.go for the framing.
//
// Browsers require a publicly-trusted cert for WebTransport *or* a
// `serverCertificateHashes` pin. By default WTWS generates a stable
// self-signed cert (short-lived, weekly-aligned, like upstream's
// example) and prints its SHA-256 hash for clients to pin — no domain
// or CA needed. With --cert/--key you can serve a real certificate
// (e.g. Let's Encrypt) instead and clients need no pin.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

//go:embed client/demo.html
var demoHTML string

//go:embed client/wtws.js
var clientJS string

func main() {
	addr := flag.String("addr", ":4433", "WebTransport (UDP/QUIC) listen address")
	demoAddr := flag.String("demo-addr", "127.0.0.1:8080", "demo page listen address (empty disables)")
	demoTLS := flag.Bool("demo-tls", false, "serve the demo page over HTTPS with the WTWS cert (needed for LAN browsers)")
	token := flag.String("token", os.Getenv("WTWS_TOKEN"), "auth token clients must present (or WTWS_TOKEN env; empty = open)")
	denyPrivate := flag.Bool("deny-private", false, "refuse destinations in loopback/private/link-local/CGNAT ranges (SSRF guard)")
	keyFile := flag.String("key-file", "wtws-key.pem", "file holding the raw 32-byte P-256 seed for the auto-generated cert")
	certFile := flag.String("cert", "", "serve this certificate instead of the auto-generated one (with --key)")
	keyPEM := flag.String("key", "", "private key for --cert")
	certOut := flag.String("cert-out", "wtws-cert.pem", "where to write the auto-generated certificate (PEM)")
	flag.Parse()

	var cert tls.Certificate
	var hashB64 string
	var err error
	if *certFile != "" || *keyPEM != "" {
		if *certFile == "" || *keyPEM == "" {
			log.Fatal("wtws: --cert and --key must be given together")
		}
		cert, err = tls.LoadX509KeyPair(*certFile, *keyPEM)
		if err != nil {
			log.Fatalf("wtws: load cert/key: %v", err)
		}
		sum := sha256.Sum256(cert.Certificate[0])
		hashB64 = base64.RawStdEncoding.EncodeToString(sum[:])
	} else {
		cert, hashB64, err = loadOrCreateCert(*keyFile, *certOut)
		if err != nil {
			log.Fatalf("wtws: cert: %v", err)
		}
	}

	cfg := serverConfig{token: *token, denyPrivate: *denyPrivate}
	tlsConf := &tls.Config{Certificates: []tls.Certificate{cert}}
	wt := makeWtServer(tlsConf, *addr, cfg)

	_, wtPort, perr := net.SplitHostPort(*addr)
	if perr != nil || wtPort == "" {
		wtPort = "4433"
	}
	lan := lanIP()
	fmt.Println()
	fmt.Println("  WTWS — WebTransport tunnel (wtws/1)")
	fmt.Println("  ---------------------------------------------------")
	fmt.Printf("  WT    : https://%s:%s/wtws\n", lan, wtPort)
	fmt.Printf("  CERT  : sha-256 %s (pin via serverCertificateHashes)\n", hashB64)
	if *demoAddr != "" {
		scheme := "http"
		if *demoTLS {
			scheme = "https"
		}
		fmt.Printf("  DEMO  : %s://%s/  (test page; embeds the cert hash)\n", scheme, *demoAddr)
	}
	if cfg.token != "" {
		fmt.Println("  AUTH  : token required")
	} else {
		fmt.Println("  AUTH  : open (no --token set — anyone who can reach this port can relay)")
	}
	if cfg.denyPrivate {
		fmt.Println("  DENY  : private/loopback/link-local destinations refused")
	}
	fmt.Println()

	if *demoAddr != "" {
		go serveDemo(*demoAddr, *demoTLS, cert, hashB64, wtPort)
	}
	log.Fatalf("wtws: %v", wt.ListenAndServe())
}

func makeWtServer(tlsConf *tls.Config, addr string, cfg serverConfig) *webtransport.Server {
	h3Server := &http3.Server{
		Addr:      addr,
		TLSConfig: http3.ConfigureTLSConfig(tlsConf),
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
		},
	}
	webtransport.ConfigureHTTP3Server(h3Server)
	mux := http.NewServeMux()
	wt := &webtransport.Server{
		ApplicationProtocols: []string{"wtws/1"},
		H3:                   h3Server,
		// Auth happens in-band on the control stream (HELLO token), so
		// any origin may open a session — embedding is the point.
		CheckOrigin: func(*http.Request) bool { return true },
	}
	mux.HandleFunc("/wtws", func(w http.ResponseWriter, r *http.Request) {
		sess, err := wt.Upgrade(w, r)
		if err != nil {
			log.Printf("wtws: upgrade failed: %v", err)
			w.WriteHeader(500)
			return
		}
		go handleSession(sess.Context(), sess, cfg)
	})
	h3Server.Handler = mux
	return wt
}

func serveDemo(addr string, useTLS bool, cert tls.Certificate, hashB64, wtPort string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		html := strings.ReplaceAll(demoHTML, "__WTWS_CERT_HASH__", hashB64)
		html = strings.ReplaceAll(html, "__WTWS_PORT__", wtPort)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, html)
	})
	mux.HandleFunc("/wtws.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, clientJS)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true,"protocol":"wtws/1"}`)
	})

	srv := &http.Server{Addr: addr, Handler: mux}
	var err error
	if useTLS {
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	log.Fatalf("wtws: demo server: %v", err)
}

// loadOrCreateCert returns a self-signed cert whose SHA-256 hash clients
// pin via serverCertificateHashes. The P-256 seed is persisted in
// keyFile (0600) so the key — and therefore the cert within its weekly
// validity window — is stable across restarts. Browsers require the
// pinned cert to be currently valid and to expire within ~two weeks;
// the window is aligned to whole weeks + 13 days, like upstream's
// example, keeping the hash stable for a week at a time.
func loadOrCreateCert(keyFile, certOut string) (tls.Certificate, string, error) {
	var seed []byte
	if b, err := os.ReadFile(keyFile); err == nil {
		if len(b) != 32 {
			return tls.Certificate{}, "", fmt.Errorf("key file %s has %d bytes, expected 32 (raw P-256 seed); delete it to regenerate", keyFile, len(b))
		}
		seed = b
	} else {
		seed = make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			return tls.Certificate{}, "", err
		}
		if err := os.WriteFile(keyFile, seed, 0o600); err != nil {
			return tls.Certificate{}, "", fmt.Errorf("write key file: %w", err)
		}
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed)
	if err != nil {
		return tls.Certificate{}, "", err
	}

	now := time.Now().UTC()
	validFrom := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	validFrom = validFrom.AddDate(0, 0, -int((validFrom.Weekday()+6)%7)) // Monday
	validUntil := validFrom.Add(13 * 24 * time.Hour)

	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(validFrom.Unix()),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             validFrom,
		NotAfter:              validUntil,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.ParseIP("::1")},
	}
	// Passing nil makes ECDSA signing deterministic (RFC 6979).
	der, err := x509.CreateCertificate(nil, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if certOut != "" {
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := os.WriteFile(certOut, pemBytes, 0o644); err != nil {
			log.Printf("wtws: warning: could not write cert file %s: %v", certOut, err)
		}
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv},
		base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

func lanIP() string {
	c, err := net.Dial("udp", "8.8.8.8:53")
	if err != nil {
		return "127.0.0.1"
	}
	defer func() { _ = c.Close() }()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok && a.IP != nil {
		return a.IP.String()
	}
	return "127.0.0.1"
}
