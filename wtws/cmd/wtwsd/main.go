// wtwsd — standalone WTWS/1 WebTransport tunnel server (demo binary).
//
// One WebTransport (HTTP/3 + QUIC) session per client. Inside it: reliable
// bidi streams carry TCP connections, QUIC datagrams carry UDP
// associations. See ../../protocol.go for the framing.
//
// Browsers require a publicly-trusted cert for WebTransport *or* a
// `serverCertificateHashes` pin. By default wtwsd generates a stable
// self-signed cert (short-lived, weekly-aligned, like the JS reference)
// and prints its SHA-256 hash for clients to pin — no domain or CA needed.
// With --cert/--key you can serve a real certificate instead and clients
// need no pin. For embedding in your own application, import the wtws
// package instead of running this binary.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mightyhammerheadtree/wtws/wtws"
)

func main() {
	addr := flag.String("addr", ":4433", "WebTransport (UDP/QUIC) listen address")
	demoAddr := flag.String("demo-addr", "127.0.0.1:8080", "demo page listen address (empty disables)")
	demoTLS := flag.Bool("demo-tls", false, "serve the demo page over HTTPS with the WTWS cert (needed for LAN browsers)")
	token := flag.String("token", os.Getenv("WTWS_TOKEN"), "auth token clients must present (or WTWS_TOKEN env; empty = open)")
	denyPrivate := flag.Bool("deny-private", false, "refuse destinations in loopback/private/link-local/CGNAT ranges (SSRF guard)")
	keyFile := flag.String("key-file", "wtws-key.pem", "private key file for the auto-generated cert (created if missing, 0600)")
	certFile := flag.String("cert", "", "serve this certificate instead of the auto-generated one (with --key)")
	keyPEM := flag.String("key", "", "private key for --cert")
	certOut := flag.String("cert-out", "wtws-cert.pem", "where to write the auto-generated certificate (PEM)")
	flag.Parse()

	cfg := wtws.Config{
		Addr:        *addr,
		Token:       *token,
		DenyPrivate: *denyPrivate,
		KeyFile:     *keyFile,
		CertFile:    *certOut,
		Logger:      log.Default(),
		DialTimeout: 10 * time.Second,
	}
	if *certFile != "" || *keyPEM != "" {
		if *certFile == "" || *keyPEM == "" {
			log.Fatal("wtwsd: --cert and --key must be given together")
		}
		cert, err := tls.LoadX509KeyPair(*certFile, *keyPEM)
		if err != nil {
			log.Fatalf("wtwsd: load cert/key: %v", err)
		}
		cfg.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
		cfg.KeyFile = ""
	}

	srv, err := wtws.NewServer(cfg)
	if err != nil {
		log.Fatalf("wtwsd: %v", err)
	}
	hashB64 := srv.CertHashB64()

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
	if cfg.Token != "" {
		fmt.Println("  AUTH  : token required")
	} else {
		fmt.Println("  AUTH  : open (no --token set — anyone who can reach this port can relay)")
	}
	if cfg.DenyPrivate {
		fmt.Println("  DENY  : private/loopback/link-local destinations refused")
	}
	fmt.Println()

	if *demoAddr != "" {
		go serveDemo(*demoAddr, *demoTLS, srv, hashB64, wtPort)
	}

	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigc
		fmt.Println("\nwtwsd: shutting down")
		_ = srv.Close()
	}()

	log.Fatalf("wtwsd: %v", srv.ListenAndServe())
}

func serveDemo(addr string, useTLS bool, srv *wtws.Server, hashB64, wtPort string) {
	s := &http.Server{
		Addr:              addr,
		Handler:           wtws.DemoHandler(hashB64, wtPort),
		ReadHeaderTimeout: 5 * time.Second,
	}
	var err error
	if useTLS {
		// Reuse the tunnel cert for the demo page (self-signed; browsers
		// were told to pin it anyway).
		s.TLSConfig = srv.TLSConfig()
		err = s.ListenAndServeTLS("", "")
	} else {
		err = s.ListenAndServe()
	}
	log.Fatalf("wtwsd: demo server: %v", err)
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
