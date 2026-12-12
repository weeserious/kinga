package parse

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/weeserious/kinga/internal/event"
)

// accessLine is the part of Traefik's JSON access log Kinga uses. The two
// request_ fields are headers Traefik is told to keep (see the platform's
// Traefik config); everything else is dropped there.
type accessLine struct {
	ClientHost       string `json:"ClientHost"`
	RequestHost      string `json:"RequestHost"`
	RequestMethod    string `json:"RequestMethod"`
	RequestPath      string `json:"RequestPath"`
	DownstreamStatus int    `json:"DownstreamStatus"`
	RouterName       string `json:"RouterName"`
	StartUTC         string `json:"StartUTC"`
	CFConnectingIP   string `json:"request_Cf-Connecting-Ip"`
	UserAgent        string `json:"request_User-Agent"`
}

// Traefik parses one line of Traefik's JSON access log. Traefik's own
// messages share the stream and are skipped.
//
// Behind Cloudflare the TCP peer is a Cloudflare server, and the visitor is
// in the CF-Connecting-IP header. That header is only believed when the peer
// really is Cloudflare: anyone can send it. "via" records which it was, so a
// rule can spot scanners that hit the server's IP directly.
func Traefik(line string) (event.Event, bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "{") || !strings.Contains(line, `"RequestPath"`) {
		return event.Event{}, false
	}
	var a accessLine
	if err := json.Unmarshal([]byte(line), &a); err != nil {
		return event.Event{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, a.StartUTC)
	if err != nil {
		return event.Event{}, false
	}
	peer, ok := addr(a.ClientHost)
	if !ok {
		return event.Event{}, false
	}

	ip, via := peer, "direct"
	switch {
	case IsCloudflare(peer):
		via = "cloudflare"
		if real, ok := addr(a.CFConnectingIP); ok {
			ip = real
		}
	case peer.IsPrivate() || peer.IsLoopback():
		via = "internal" // the cluster talking to itself: probes, Prometheus
	}

	path := a.RequestPath
	// Match rules against the decoded path too, so "%2e%2e/" is caught as "../".
	decoded, err := url.PathUnescape(path)
	if err != nil {
		decoded = path
	}
	return event.Event{
		Time: at, Source: event.SourceWeb, Kind: event.WebRequest, IP: ip,
		Fields: map[string]string{
			"method": a.RequestMethod,
			"host":   a.RequestHost,
			"path":   decoded,
			"status": strconv.Itoa(a.DownstreamStatus),
			"ua":     a.UserAgent,
			"via":    via,
			"router": a.RouterName,
		},
		Raw: line,
	}, true
}

// Cloudflare's published ranges (https://www.cloudflare.com/ips/), the same
// list the platform's Nginx configs trust.
var cloudflare = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// IsCloudflare reports whether an address belongs to Cloudflare.
func IsCloudflare(a netip.Addr) bool {
	for _, p := range cloudflare {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
