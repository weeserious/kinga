package web

import (
	"strings"
	"testing"
)

func TestMaskIP(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.77":        "203.0.113.x",
		"2001:db8:85a3::8a2e": "2001:db8:85a3::x",
		"not an ip":           "not an ip",
	} {
		if got := MaskIP(in); got != want {
			t.Errorf("MaskIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMaskLineHidesServerAndAttacker(t *testing.T) {
	line := "2026-12-11T21:29:58.387354+01:00 vmi1 kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:50:56:6a:92:7f:c0:69:11:c1:16:f1:08:00 " +
		"SRC=203.0.113.77 DST=192.0.2.1 LEN=52 PROTO=TCP SPT=36845 DPT=5615"
	got := MaskLine(line)
	for _, leak := range []string{"203.0.113.77", "192.0.2.1", "00:50:56"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q still in %q", leak, got)
		}
	}
	for _, keep := range []string{"203.0.113.x", "DST=[server]", "DPT=5615", "21:29:58.387354"} {
		if !strings.Contains(got, keep) {
			t.Errorf("%q missing from %q", keep, got)
		}
	}
}

func TestMaskLineIPv6AndKeys(t *testing.T) {
	got := MaskLine("sshd[1]: Accepted publickey for root from 2001:db8:1:2::5 port 22 ssh2: ED25519 SHA256:abcDEF123+/=")
	if strings.Contains(got, "2001:db8:1:2::5") || strings.Contains(got, "abcDEF123") {
		t.Errorf("leaked: %q", got)
	}
}

func TestMaskLineTraefikJSON(t *testing.T) {
	got := MaskLine(`{"ClientHost":"172.70.1.10","ClientAddr":"172.70.1.10:5555","ServiceURL":"http://10.42.0.9:8080","request_Cf-Connecting-Ip":"203.0.113.77"}`)
	for _, leak := range []string{"10.42.0.9", "203.0.113.77", "172.70.1.10:5555"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q still in %q", leak, got)
		}
	}
}

func TestEvidenceForWebKeepsOnlyTheRequest(t *testing.T) {
	line := `{"ClientHost":"172.70.1.10","RequestHost":"t24.example.org","RequestMethod":"GET","RequestPath":"/.env","DownstreamStatus":404,` +
		`"ServiceURL":{"Host":"10.42.0.9:8080"},"RouterName":"websecure-apps-t24@kubernetes","StartUTC":"2026-12-12T06:27:14.872Z",` +
		`"request_Cf-Connecting-Ip":"203.0.113.77","request_User-Agent":"l9scan/2.0"}`
	got := Evidence(line)
	want := `2026-12-12T06:27:14  GET t24.example.org/.env -> 404  from 203.0.113.x  "l9scan/2.0"`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestEvidenceHidesServerAddressAsHost(t *testing.T) {
	for _, host := range []string{"192.0.2.1", "192.0.2.1:80", "[2001:db8::1]:443", "2001:db8::1"} {
		line := `{"RequestHost":"` + host + `","RequestMethod":"GET","RequestPath":"/boaform/admin/login.asp?u=198.51.100.9","DownstreamStatus":301,` +
			`"StartUTC":"2026-12-12T06:27:31Z","ClientHost":"203.0.113.77","request_User-Agent":"Mozilla/5.0"}`
		got := Evidence(line)
		for _, leak := range []string{"192.0.2.1", "2001:db8::1", "198.51.100.9", "203.0.113.77"} {
			if strings.Contains(got, leak) {
				t.Errorf("host %s: %q still in %q", host, leak, got)
			}
		}
		if !strings.Contains(got, "GET [server]/boaform") {
			t.Errorf("host %s: got %q", host, got)
		}
	}
}
