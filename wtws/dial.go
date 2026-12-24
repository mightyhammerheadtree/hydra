package wtws

import (
	"context"
	"fmt"
	"net"
	"time"
)

// IsDeniedIP reports whether ip falls in a loopback/private/link-local/
// CGNAT/benchmarking range — the WTWS SSRF guard set (parity with
// wtws/session.mjs isDeniedIp). Exported so embedders can reuse the same
// policy in custom dialers.
func IsDeniedIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		o := ip4
		return o[0] == 0 || o[0] == 10 || o[0] == 127 || o[0] >= 224 ||
			(o[0] == 100 && (o[1]&0xC0) == 0x40) || // CGNAT 100.64/10
			(o[0] == 169 && o[1] == 254) || // link-local incl. cloud metadata 169.254.169.254
			(o[0] == 172 && (o[1]&0xF0) == 16) || // 172.16/12
			(o[0] == 192 && o[1] == 168) || // 192.168/16
			(o[0] == 198 && (o[1]&0xFE) == 18) // benchmarking 198.18/15
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		(len(ip) == net.IPv6len && (ip[0]&0xFE) == 0xFC) // ULA fc00::/7
}

// resolveAllowed resolves host to IPs, dropping denied ones when the
// deny-private policy is on. Errors when nothing allowed remains.
func (cfg *Config) resolveAllowed(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if cfg.DenyPrivate && IsDeniedIP(ip) {
			return nil, errDenied
		}
		return []net.IP{ip}, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if cfg.DenyPrivate {
		kept := make([]net.IP, 0, len(ips))
		for _, ip := range ips {
			if !IsDeniedIP(ip) {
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

func (cfg *Config) dialTimeout() time.Duration {
	if cfg.DialTimeout > 0 {
		return cfg.DialTimeout
	}
	return 10 * time.Second
}

// defaultDialTCP dials host:port relay-style: all resolved addresses race
// (happy eyeballs — a dead first address must not cost the full timeout),
// Nagle is disabled, and losing attempts are torn down.
func (cfg *Config) defaultDialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ips, err := cfg.resolveAllowed(ctx, host)
	if err != nil {
		return nil, err
	}
	timeout := cfg.dialTimeout()
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(ips))
	for _, ip := range ips {
		go func(ip net.IP) {
			d := net.Dialer{Timeout: timeout}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), fmt.Sprint(port)))
			if err == nil {
				// Tunnel latency: no Nagle delay on small requests.
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
			}
			results <- result{c, err}
		}(ip)
	}
	var firstErr error
	received := 0
	for received < len(ips) {
		r := <-results
		received++
		if r.err == nil {
			// Winner: drain the remaining attempts, closing latecomers.
			if remaining := len(ips) - received; remaining > 0 {
				go func() {
					for i := 0; i < remaining; i++ {
						extra := <-results
						if extra.conn != nil {
							_ = extra.conn.Close()
						}
					}
				}()
			}
			return r.conn, nil
		}
		if firstErr == nil {
			firstErr = r.err
		}
	}
	return nil, firstErr
}

func (cfg *Config) defaultDialUDP(ctx context.Context, host string, port uint16) (*net.UDPConn, error) {
	ips, err := cfg.resolveAllowed(ctx, host)
	if err != nil {
		return nil, err
	}
	return net.DialUDP("udp", nil, &net.UDPAddr{IP: ips[0], Port: int(port)})
}

func (cfg *Config) dialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if cfg.DialTCP != nil {
		return cfg.DialTCP(ctx, host, port)
	}
	return cfg.defaultDialTCP(ctx, host, port)
}

func (cfg *Config) dialUDP(ctx context.Context, host string, port uint16) (*net.UDPConn, error) {
	if cfg.DialUDP != nil {
		return cfg.DialUDP(ctx, host, port)
	}
	return cfg.defaultDialUDP(ctx, host, port)
}
