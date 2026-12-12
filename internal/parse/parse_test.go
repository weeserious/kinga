package parse

import (
	"testing"
	"time"

	"github.com/weeserious/kinga/internal/event"
)

func TestAuth(t *testing.T) {
	cases := []struct {
		line       string
		kind, ip   string
		user, meth string
	}{
		{"2026-12-11T21:00:01.000001+00:00 vmi1 sshd[1]: Accepted publickey for root from 203.0.113.7 port 1335 ssh2: ED25519 SHA256:x",
			event.SSHLogin, "203.0.113.7", "root", "publickey"},
		{"2026-12-11T21:00:01.000001+00:00 vmi1 sshd[1]: Invalid user oracle from 203.0.113.7 port 50000",
			event.SSHInvalidUser, "203.0.113.7", "oracle", ""},
		{"2026-12-11T21:00:01.000001+00:00 vmi1 sshd[1]: Connection closed by authenticating user root 203.0.113.7 port 39416 [preauth]",
			event.SSHPreauthClose, "203.0.113.7", "root", ""},
		{"2026-12-11T21:00:01.000001+00:00 vmi1 sshd[1]: Disconnected from invalid user admin 2001:db8::5 port 22 [preauth]",
			event.SSHPreauthClose, "2001:db8::5", "admin", ""},
		{"2026-12-11T21:00:01.000001+00:00 vmi1 sshd[1]: Failed password for invalid user git from 198.51.100.2 port 4 ssh2",
			event.SSHFailed, "198.51.100.2", "git", "password"},
		{"2026-12-11T21:00:01.000001+00:00 vmi1 sshd[1]: Connection closed by 198.51.100.2 port 11376",
			event.SSHProbe, "198.51.100.2", "", ""},
		{"2026-12-11T21:00:01.000001+00:00 vmi1 sshd-session[1]: Invalid user x from ::ffff:198.51.100.2 port 4",
			event.SSHInvalidUser, "198.51.100.2", "x", ""}, // IPv4-in-IPv6 unwrapped
		{"Dec  1 09:00:00 vmi1 sshd[1]: Invalid user pi from 203.0.113.9 port 1", // old syslog format
			event.SSHInvalidUser, "203.0.113.9", "pi", ""},
		{"2026-12-11T21:00:01.000001+00:00 vmi1 useradd[2]: new user: name=eve, UID=1001, GID=1001",
			event.AccountCreated, "", "eve", ""},
	}
	for _, c := range cases {
		ev, ok := Auth(c.line)
		if !ok {
			t.Errorf("not parsed: %s", c.line)
			continue
		}
		if ev.Kind != c.kind || ev.Get("ip") != c.ip || ev.Get("user") != c.user || ev.Get("method") != c.meth {
			t.Errorf("%s\n got kind=%s ip=%s user=%s method=%s", c.line, ev.Kind, ev.Get("ip"), ev.Get("user"), ev.Get("method"))
		}
	}

	for _, skip := range []string{
		"2026-12-11T21:00:01.000001+00:00 vmi1 sshd[1]: pam_unix(sshd:session): session opened for user root(uid=0) by root(uid=0)",
		"2026-12-11T21:00:01.000001+00:00 vmi1 CRON[5]: pam_unix(cron:session): session closed for user root",
		"2026-12-11T21:00:01.000001+00:00 vmi1 sshd[1]: Invalid user x from not-an-ip port 4",
		"garbage",
	} {
		if ev, ok := Auth(skip); ok {
			t.Errorf("should be skipped: %s (got %s)", skip, ev.Kind)
		}
	}
}

func TestAuthTimeKeepsOffset(t *testing.T) {
	ev, _ := Auth("2026-12-11T21:29:58.387354+01:00 vmi1 sshd[1]: Invalid user a from 203.0.113.7 port 1")
	if want := time.Date(2026, 12, 11, 20, 29, 58, 387354000, time.UTC); !ev.Time.Equal(want) {
		t.Errorf("time %v, want %v", ev.Time.UTC(), want)
	}
}

func TestFirewall(t *testing.T) {
	ev, ok := Firewall("2026-12-11T21:29:58.387354+01:00 vmi1 kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:50 SRC=203.0.113.7 DST=192.0.2.1 LEN=52 PROTO=TCP SPT=36845 DPT=5615 WINDOW=65535 SYN URGP=0")
	if !ok || ev.Kind != event.FirewallBlock || ev.Get("ip") != "203.0.113.7" || ev.Get("port") != "5615" || ev.Get("proto") != "tcp" {
		t.Fatalf("got %+v", ev)
	}
	if _, ok := Firewall("2026-12-11T21:29:58.387354+01:00 vmi1 kernel: [UFW ALLOW] SRC=203.0.113.7 DPT=22"); ok {
		t.Error("allowed packets aren't events")
	}
}

func TestFail2banUsesServerZone(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	ev, ok := Fail2ban("2026-12-11 19:00:57,369 fail2ban.actions        [4147]: NOTICE  [sshd] Ban 203.0.113.7", berlin)
	if !ok || ev.Kind != event.Fail2banBan || ev.Get("jail") != "sshd" || ev.Get("ip") != "203.0.113.7" {
		t.Fatalf("got %+v", ev)
	}
	if want := time.Date(2026, 12, 11, 18, 0, 57, 0, time.UTC); !ev.Time.Equal(want) {
		t.Errorf("time %v, want %v (19:00 Berlin is 18:00 UTC)", ev.Time.UTC(), want)
	}
	if _, ok := Fail2ban("2026-12-11 19:00:57,373 fail2ban.jail [4147]: INFO    Jail 'sshd' started", berlin); ok {
		t.Error("jail start isn't an event")
	}
}

func TestTraefikTrustsCloudflareHeaderOnlyFromCloudflare(t *testing.T) {
	const viaCF = `{"ClientHost":"172.70.1.10","RequestMethod":"GET","RequestPath":"/%2e%2e/etc/passwd","DownstreamStatus":400,"StartUTC":"2026-12-11T20:00:00.5Z","request_Cf-Connecting-Ip":"203.0.113.7","request_User-Agent":"curl/8"}`
	ev, ok := Traefik(viaCF)
	if !ok {
		t.Fatal("not parsed")
	}
	if ev.Get("ip") != "203.0.113.7" || ev.Get("via") != "cloudflare" {
		t.Errorf("via Cloudflare: ip=%s via=%s", ev.Get("ip"), ev.Get("via"))
	}
	if ev.Get("path") != "/../etc/passwd" {
		t.Errorf("path not decoded: %s", ev.Get("path"))
	}

	// The same header from a non-Cloudflare address is a lie and ignored.
	const spoofed = `{"ClientHost":"198.51.100.9","RequestMethod":"GET","RequestPath":"/","DownstreamStatus":200,"StartUTC":"2026-12-11T20:00:00Z","request_Cf-Connecting-Ip":"1.1.1.1"}`
	ev, _ = Traefik(spoofed)
	if ev.Get("ip") != "198.51.100.9" || ev.Get("via") != "direct" {
		t.Errorf("spoofed: ip=%s via=%s", ev.Get("ip"), ev.Get("via"))
	}

	ev, _ = Traefik(`{"ClientHost":"10.42.0.7","RequestPath":"/healthz","DownstreamStatus":200,"StartUTC":"2026-12-11T20:00:00Z"}`)
	if ev.Get("via") != "internal" {
		t.Errorf("pod address should be internal, got %s", ev.Get("via"))
	}

	if _, ok := Traefik(`time="2026-12-11T20:00:00Z" level=info msg="Configuration loaded"`); ok {
		t.Error("Traefik's own messages aren't requests")
	}
}
