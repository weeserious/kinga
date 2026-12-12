// Package parse turns raw log lines into events.
//
// Each parser takes one line and says whether it understood it. Lines it
// doesn't care about (most of auth.log is cron and PAM chatter) are skipped,
// not errors.
package parse

import (
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/weeserious/kinga/internal/event"
)

// Parser reads one line of one kind of log.
type Parser func(line string) (event.Event, bool)

// For returns the parser for a source name.
func For(source string, loc *time.Location) Parser {
	switch source {
	case event.SourceAuth:
		return Auth
	case event.SourceFirewall:
		return Firewall
	case event.SourceFail2ban:
		return func(line string) (event.Event, bool) { return Fail2ban(line, loc) }
	case event.SourceWeb:
		return Traefik
	}
	return nil
}

// syslogLine splits an rsyslog line into time, program and message. Ubuntu
// writes RFC 3339 timestamps ("2026-12-11T21:29:58.387354+01:00 host prog[pid]: msg");
// older systems write "Dec 11 21:29:58 host prog[pid]: msg", which has no year.
var (
	rfc3339Line = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\S+)\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s?(.*)$`)
	bsdLine     = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d)\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s?(.*)$`)
)

func syslogLine(line string) (at time.Time, prog, msg string, ok bool) {
	if m := rfc3339Line.FindStringSubmatch(line); m != nil {
		t, err := time.Parse(time.RFC3339Nano, m[1])
		if err != nil {
			return time.Time{}, "", "", false
		}
		return t, m[2], m[3], true
	}
	if m := bsdLine.FindStringSubmatch(line); m != nil {
		t, err := time.ParseInLocation("Jan _2 15:04:05", strings.Join(strings.Fields(m[1]), " "), time.Local)
		if err != nil {
			return time.Time{}, "", "", false
		}
		// No year in the line: assume this year, or last year if that would
		// put it in the future (a December line read in January).
		now := time.Now()
		t = t.AddDate(now.Year(), 0, 0)
		if t.After(now.Add(24 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		return t, m[2], m[3], true
	}
	return time.Time{}, "", "", false
}

// addr parses an IP, dropping an IPv4-in-IPv6 wrapper so the same client
// always has the same key.
func addr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
