package parse

import (
	"regexp"
	"strings"
	"time"

	"github.com/weeserious/kinga/internal/event"
)

// kv picks KEY=value pairs out of a kernel firewall line.
var kv = regexp.MustCompile(`\b(SRC|DST|PROTO|DPT|SPT)=(\S+)`)

// Firewall parses /var/log/ufw.log. Only blocks are kept: with logging at
// "low", that is all ufw writes anyway.
func Firewall(line string) (event.Event, bool) {
	at, prog, msg, ok := syslogLine(line)
	if !ok || prog != "kernel" || !strings.Contains(msg, "[UFW BLOCK]") {
		return event.Event{}, false
	}
	f := map[string]string{}
	for _, m := range kv.FindAllStringSubmatch(msg, -1) {
		f[m[1]] = m[2]
	}
	ip, ok := addr(f["SRC"])
	if !ok {
		return event.Event{}, false
	}
	return event.Event{
		Time: at, Source: event.SourceFirewall, Kind: event.FirewallBlock, IP: ip,
		Fields: map[string]string{"port": f["DPT"], "proto": strings.ToLower(f["PROTO"])},
		Raw:    line,
	}, true
}

// fail2ban writes its own format, in the server's local time with no zone:
// "2026-12-11 19:00:57,369 fail2ban.actions [4147]: NOTICE [sshd] Ban 203.0.113.7"
var f2b = regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ fail2ban\.\S+\s+\[\d+\]:\s+\S+\s+\[([^\]]+)\] (Ban|Unban|Found) (\S+)`)

// Fail2ban parses /var/log/fail2ban.log. loc is the server's time zone.
func Fail2ban(line string, loc *time.Location) (event.Event, bool) {
	m := f2b.FindStringSubmatch(line)
	if m == nil {
		return event.Event{}, false
	}
	if loc == nil {
		loc = time.UTC
	}
	at, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], loc)
	if err != nil {
		return event.Event{}, false
	}
	ip, ok := addr(m[4])
	if !ok {
		return event.Event{}, false
	}
	kind := map[string]string{"Ban": event.Fail2banBan, "Unban": event.Fail2banUnban, "Found": event.Fail2banFound}[m[3]]
	return event.Event{
		Time: at, Source: event.SourceFail2ban, Kind: kind, IP: ip,
		Fields: map[string]string{"jail": m[2]}, Raw: line,
	}, true
}
