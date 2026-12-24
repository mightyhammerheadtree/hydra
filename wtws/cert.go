package wtws

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// CertHashB64 returns the SHA-256 fingerprint of a DER certificate in the
// unpadded standard base64 form browsers expect in
// `serverCertificateHashes` — identical to the JS reference
// (wtws/cert.mjs certHashB64), so a hash printed by either server pins
// either server's clients.
func CertHashB64(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawStdEncoding.EncodeToString(sum[:])
}

// LoadOrCreateCert returns a self-signed certificate (plus its pin hash)
// that stays stable across restarts within its validity window.
//
// keyFile may hold:
//   - a PEM private key (PKCS#8 "PRIVATE KEY" or EC "EC PRIVATE KEY") —
//     the format the JS server writes; or
//   - a raw 32-byte P-256 seed (earlier Go scaffold format).
//
// If keyFile does not exist, a new P-256 key is generated and written
// there as PKCS#8 PEM with 0600 permissions ("" = ephemeral key).
// certFile (may be "") receives the minted certificate in PEM, and is
// REUSED on later calls while it still matches the key and has ≥2 days
// of validity left — ECDSA signing is randomized, so re-minting would
// change the DER (and thus the pin) on every restart; reuse is what
// keeps the hash stable (same mechanism as wtws/cert.mjs). The
// certificate is valid for a week-aligned ~13-day window: browsers
// require pinned certs to be valid now and expire within ~14 days.
func LoadOrCreateCert(keyFile, certFile string) (tls.Certificate, string, error) {
	priv, err := loadOrCreateKey(keyFile)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if certFile != "" {
		if cert, hashB64, ok := reuseCertFile(certFile, priv); ok {
			return cert, hashB64, nil
		}
	}
	cert, hashB64, err := selfSignedCert(priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if certFile != "" {
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
		if err := os.WriteFile(certFile, pemBytes, 0o644); err != nil {
			// Non-fatal: the cert itself is usable; persistence is a nicety.
			fmt.Fprintf(os.Stderr, "wtws: warning: could not write cert file %s: %v\n", certFile, err)
		}
	}
	return cert, hashB64, nil
}

// reuseCertFile returns the persisted certificate when it parses, matches
// priv's public key, and still has ≥2 days of validity — the stability
// mechanism for the pin hash (see LoadOrCreateCert).
func reuseCertFile(certFile string, priv *ecdsa.PrivateKey) (tls.Certificate, string, bool) {
	b, err := os.ReadFile(certFile)
	if err != nil {
		return tls.Certificate{}, "", false
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return tls.Certificate{}, "", false
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return tls.Certificate{}, "", false
	}
	pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return tls.Certificate{}, "", false
	}
	wantPub, err := x509.MarshalPKIXPublicKey(parsed.PublicKey)
	if err != nil || !bytes.Equal(pub, wantPub) {
		return tls.Certificate{}, "", false
	}
	now := time.Now()
	if now.Before(parsed.NotBefore.Add(-time.Hour)) || parsed.NotAfter.Sub(now) < 48*time.Hour {
		return tls.Certificate{}, "", false
	}
	cert := tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: priv}
	return cert, CertHashB64(block.Bytes), true
}

func loadOrCreateKey(keyFile string) (*ecdsa.PrivateKey, error) {
	if keyFile == "" {
		// Ephemeral key: nothing to load or persist.
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	b, err := os.ReadFile(keyFile)
	if err != nil && !os.IsNotExist(err) {
		// Never clobber an existing key because of a transient read error.
		return nil, fmt.Errorf("read key file %s: %w", keyFile, err)
	}
	if err == nil {
		// PEM forms first (PKCS#8 / SEC1), then raw 32-byte seed.
		if block, _ := pem.Decode(b); block != nil {
			if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if ec, ok := k.(*ecdsa.PrivateKey); ok {
					return ec, nil
				}
				return nil, fmt.Errorf("key file %s: not an EC private key", keyFile)
			}
			if ec, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return ec, nil
			}
			return nil, fmt.Errorf("key file %s: unrecognized PEM private key", keyFile)
		}
		if len(b) == 32 {
			// Raw 32-byte P-256 scalar seed (JS cert.mjs parity): the seed
			// IS the private key. Validate 0 < k < N, derive the public key.
			curve := elliptic.P256()
			k := new(big.Int).SetBytes(b)
			if k.Sign() <= 0 || k.Cmp(curve.Params().N) >= 0 {
				return nil, fmt.Errorf("key file %s: P-256 seed out of range", keyFile)
			}
			priv := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve}, D: k}
			priv.PublicKey.X, priv.PublicKey.Y = curve.ScalarBaseMult(b)
			return priv, nil
		}
		return nil, fmt.Errorf("key file %s: expected PEM private key or 32-byte P-256 seed (%d bytes); delete it to regenerate", keyFile, len(b))
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(keyFile, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write key file: %w", err)
	}
	return priv, nil
}

// EphemeralSelfSigned mints an in-memory self-signed certificate (hash
// changes on every restart). Used when Config has no TLS material and no
// key file — fine for local development and tests.
func EphemeralSelfSigned() (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return selfSignedCert(priv)
}

func selfSignedCert(priv *ecdsa.PrivateKey) (tls.Certificate, string, error) {
	now := time.Now().UTC()
	validFrom := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	validFrom = validFrom.AddDate(0, 0, -int((validFrom.Weekday()+6)%7)) // Monday 00:00 UTC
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
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, CertHashB64(der), nil
}
