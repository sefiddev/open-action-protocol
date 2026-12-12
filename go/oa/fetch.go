package oa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Fetch safety (spec §3.2): every document a party fetches by a URL someone else chose (a business's discovery
// document, an agent's document named in a handshake) is fetched only over https, never through a redirect, with
// timeouts and a size cap, and never from a special-use address: loopback, private, link-local (the cloud metadata
// address 169.254.169.254 among them), carrier-grade NAT, multicast, unspecified. The address is checked after DNS,
// on the connection itself, so a name that resolves somewhere safe on the first lookup and to 127.0.0.1 on the next
// (DNS rebinding) is still refused. A URL whose host is literally localhost, 127.0.0.1 or ::1 is allowed: local
// development on the same machine, as UCP allows.

// ErrUnsafeURL is a URL a party must not fetch.
var ErrUnsafeURL = errors.New("open action: refused to fetch this URL (§3.2)")

// SafeHTTPClient is an http.Client that follows §3.2. The client's own Timeout bounds the whole fetch.
func SafeHTTPClient(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: nil, // a proxy would hide the address this checks
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			local := isLocalName(host)
			conn, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if !local {
				ap, err := netip.ParseAddrPort(conn.RemoteAddr().String())
				if err != nil || SpecialAddr(ap.Addr()) {
					conn.Close()
					return nil, fmt.Errorf("%w: %s resolves to a special-use address", ErrUnsafeURL, host)
				}
			}
			return conn, nil
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return fmt.Errorf("%w: a redirect", ErrUnsafeURL)
		},
	}
}

// CheckFetchURL refuses a URL that is not https (or plain http to the local machine), or carries a user and password.
func CheckFetchURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return ErrUnsafeURL
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLocalName(u.Hostname())) {
		return nil
	}
	return ErrUnsafeURL
}

func isLocalName(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]"
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")
var benchmarking = netip.MustParsePrefix("198.18.0.0/15")
var thisNet = netip.MustParsePrefix("0.0.0.0/8")

// SpecialAddr is an address no fetched URL may reach (RFC 6890): loopback, private, link-local, CGNAT, multicast,
// unspecified, benchmarking, "this network", and IPv4-mapped forms of those.
func SpecialAddr(a netip.Addr) bool {
	a = a.Unmap()
	return !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() ||
		cgnat.Contains(a) || benchmarking.Contains(a) || thisNet.Contains(a)
}
