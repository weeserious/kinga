package engine

import (
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/weeserious/kinga/internal/event"
	"github.com/weeserious/kinga/internal/rules"
)

func load(t *testing.T, yamls ...string) []*rules.Rule {
	t.Helper()
	fs := fstest.MapFS{}
	for _, y := range yamls {
		id := strings.TrimSpace(strings.SplitN(strings.SplitN(y, "id:", 2)[1], "\n", 2)[0])
		fs[id+".yaml"] = &fstest.MapFile{Data: []byte(y)}
	}
	rs, err := rules.Load(fs)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func ev(sec int, ip, kind string, fields ...string) event.Event {
	f := map[string]string{}
	for i := 0; i+1 < len(fields); i += 2 {
		f[fields[i]] = fields[i+1]
	}
	return event.Event{Time: t0.Add(time.Duration(sec) * time.Second), Kind: kind, IP: netip.MustParseAddr(ip), Fields: f}
}

const brute = `
id: brute
title: Brute
severity: medium
attack: { technique: T1110, tactic: Credential Access }
match: { kind: ssh.failed }
threshold: { count: 3, window: 1m, by: ip }
`

func TestThresholdFiresOnceThenQuietForAWindow(t *testing.T) {
	e := New(load(t, brute), MemSeen{})
	var fired []int
	for s := 0; s < 100; s += 5 { // one attempt every 5 s for 100 s
		if len(e.Process(ev(s, "203.0.113.7", "ssh.failed"))) > 0 {
			fired = append(fired, s)
		}
	}
	// Third attempt at 10 s crosses the line; quiet until 70 s; fires again.
	if len(fired) != 2 || fired[0] != 10 || fired[1] != 70 {
		t.Errorf("fired at %v, want [10 70]", fired)
	}
}

func TestThresholdIsPerKey(t *testing.T) {
	e := New(load(t, brute), MemSeen{})
	n := 0
	for s := 0; s < 6; s++ {
		ip := "203.0.113.7"
		if s%2 == 1 {
			ip = "198.51.100.1"
		}
		n += len(e.Process(ev(s, ip, "ssh.failed")))
	}
	if n != 2 {
		t.Errorf("two addresses, three attempts each: want 2 detections, got %d", n)
	}
}

func TestThresholdWindowSlides(t *testing.T) {
	e := New(load(t, brute), MemSeen{})
	n := 0
	for _, s := range []int{0, 50, 100, 150} { // never three inside one minute
		n += len(e.Process(ev(s, "203.0.113.7", "ssh.failed")))
	}
	if n != 0 {
		t.Errorf("got %d detections, want 0", n)
	}
}

func TestDistinct(t *testing.T) {
	rs := load(t, `
id: scan
title: Scan
severity: low
attack: { technique: T1046, tactic: Discovery }
match: { kind: fw.block }
threshold: { count: 3, window: 1m, by: ip, distinct: port }
`)
	e := New(rs, MemSeen{})
	n := 0
	for s := 0; s < 10; s++ {
		n += len(e.Process(ev(s, "203.0.113.7", "fw.block", "port", "22")))
	}
	if n != 0 {
		t.Fatal("ten packets to one port is not a scan")
	}
	for s, p := range []string{"80", "443"} {
		n += len(e.Process(ev(20+s, "203.0.113.7", "fw.block", "port", p)))
	}
	if n != 1 {
		t.Errorf("three different ports: want 1 detection, got %d", n)
	}
}

func TestFirstSeen(t *testing.T) {
	rs := load(t, `
id: newip
title: New IP
severity: high
attack: { technique: T1078, tactic: Initial Access }
match: { kind: ssh.login }
first_seen: { by: ip, forget: 1d }
`)
	e := New(rs, MemSeen{})
	got := func(sec int, ip string) int { return len(e.Process(ev(sec, ip, "ssh.login"))) }
	if got(0, "203.0.113.7") != 1 {
		t.Error("first login should fire")
	}
	if got(3600, "203.0.113.7") != 0 {
		t.Error("same address an hour later should not")
	}
	if got(3601, "198.51.100.1") != 1 {
		t.Error("another address should")
	}
	if got(3600+2*86400, "203.0.113.7") != 1 {
		t.Error("after it has been forgotten, it is new again")
	}
}

func TestExcept(t *testing.T) {
	rs := load(t, `
id: acct
title: Account
severity: high
attack: { technique: T1136.001, tactic: Persistence }
match: { kind: account.created }
except: { user~: '^_' }
`)
	e := New(rs, MemSeen{})
	sys := event.Event{Time: t0, Kind: "account.created", Fields: map[string]string{"user": "_chrony"}}
	real := event.Event{Time: t0, Kind: "account.created", Fields: map[string]string{"user": "eve"}}
	if len(e.Process(sys)) != 0 || len(e.Process(real)) != 1 {
		t.Error("except should leave out _chrony and keep eve")
	}
}

func TestSweepForgetsIdleWindows(t *testing.T) {
	e := New(load(t, brute), MemSeen{})
	for i := 0; i < 1000; i++ {
		e.Process(ev(i, netip.AddrFrom4([4]byte{203, 0, byte(i / 256), byte(i)}).String(), "ssh.failed"))
	}
	e.Process(ev(3600, "198.51.100.1", "ssh.failed"))
	if e.Tracked() > 1 {
		t.Errorf("%d windows still tracked an hour later", e.Tracked())
	}
}
