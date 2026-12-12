package web

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// The public pages show attacks, not addresses. An attacking IP is cut to
// its network (203.0.113.x): enough to see a campaign coming from one
// block, not enough to point at one machine, which is often someone's
// hijacked router anyway.

// MaskIP shortens an address for the public page.
func MaskIP(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.x", b[0], b[1], b[2])
	}
	p, _ := a.Prefix(48)
	return strings.TrimSuffix(p.Addr().String(), "::") + "::x"
}

var (
	ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	// Candidate IPv6: hex groups with at least three colons. Each candidate is
	// checked with a real parser, so timestamps (21:29:58) are left alone.
	ipv6Re = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){3,7}`)
	// The server's own address and network card. Cloudflare hides the
	// server's IP; printing it on a public page would undo that.
	dstRe = regexp.MustCompile(`\bDST=\S+`)
	macRe = regexp.MustCompile(`\bMAC=\S*`)
	// SSH key fingerprints identify the owner's keys.
	fpRe = regexp.MustCompile(`SHA256:[A-Za-z0-9+/=]+`)
	// JSON fields from Traefik that name the server side.
	jsonAddrRe = regexp.MustCompile(`"(ClientAddr|RequestAddr|ServiceAddr|ServiceURL|ServiceName)":"[^"]*"`)
)

// MaskLine makes a raw log line safe to publish.
func MaskLine(line string) string {
	line = dstRe.ReplaceAllString(line, "DST=[server]")
	line = macRe.ReplaceAllString(line, "MAC=[hidden]")
	line = fpRe.ReplaceAllString(line, "SHA256:[hidden]")
	line = jsonAddrRe.ReplaceAllString(line, `"$1":"[hidden]"`)
	line = ipv4Re.ReplaceAllStringFunc(line, func(s string) string {
		if _, err := netip.ParseAddr(s); err != nil {
			return s
		}
		return MaskIP(s)
	})
	line = ipv6Re.ReplaceAllStringFunc(line, func(s string) string {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is6() {
			return s
		}
		return MaskIP(s)
	})
	return line
}

// Evidence formats a stored log line for the public page. Web requests are
// cut down to the fields worth reading (Traefik's JSON also names internal
// pods and services); everything else goes through MaskLine.
func Evidence(line string) string {
	if !strings.HasPrefix(line, "{") {
		return MaskLine(line)
	}
	var r struct {
		Start  string `json:"StartUTC"`
		Host   string `json:"RequestHost"`
		Method string `json:"RequestMethod"`
		Path   string `json:"RequestPath"`
		Status int    `json:"DownstreamStatus"`
		Peer   string `json:"ClientHost"`
		Real   string `json:"request_Cf-Connecting-Ip"`
		UA     string `json:"request_User-Agent"`
	}
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		return "[unreadable line]"
	}
	from := r.Real
	if from == "" {
		from = r.Peer
	}
	if len(r.Start) > 19 {
		r.Start = r.Start[:19]
	}
	if len(r.UA) > 80 {
		r.UA = r.UA[:80] + "…"
	}
	return MaskLine(fmt.Sprintf("%s  %s %s%s -> %d  from %s  %q", r.Start, r.Method, hostName(r.Host), r.Path, r.Status, MaskIP(from), r.UA))
}

func hostName(h string) string {
	bare := h
	if ap, err := netip.ParseAddrPort(h); err == nil {
		bare = ap.Addr().String()
	}
	bare = strings.TrimSuffix(strings.TrimPrefix(bare, "["), "]")
	if _, err := netip.ParseAddr(bare); err == nil {
		return "[server]"
	}
	return h
}
