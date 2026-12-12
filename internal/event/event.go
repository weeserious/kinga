// Package event is the one shape every log line is turned into before the
// rules see it, whatever it came from.
package event

import (
	"net/netip"
	"time"
)

// Sources.
const (
	SourceAuth     = "auth"     // /var/log/auth.log: sshd, useradd, sudo
	SourceFirewall = "firewall" // /var/log/ufw.log: packets ufw dropped
	SourceFail2ban = "fail2ban" // /var/log/fail2ban.log: bans
	SourceWeb      = "web"      // Traefik access log: every HTTP request
)

// Kinds. Rules match on these rather than on raw text, so a change in a
// log format is fixed once, in the parser.
const (
	SSHLogin        = "ssh.login"         // accepted login
	SSHFailed       = "ssh.failed"        // wrong password or key
	SSHInvalidUser  = "ssh.invalid_user"  // user that doesn't exist
	SSHPreauthClose = "ssh.preauth_close" // gave up before logging in
	SSHProbe        = "ssh.probe"         // connected but never tried to log in
	AccountCreated  = "account.created"
	PasswordChanged = "account.password_changed"
	Sudo            = "priv.sudo"
	FirewallBlock   = "fw.block"
	Fail2banBan     = "f2b.ban"
	Fail2banUnban   = "f2b.unban"
	Fail2banFound   = "f2b.found"
	WebRequest      = "web.request"
)

// Event is one parsed log line.
type Event struct {
	Time   time.Time
	Source string
	Kind   string
	IP     netip.Addr // the remote end, when the line has one
	// Everything else, by name: user, method, port, proto, path, host,
	// status, ua, via, jail, cmd. Rules can match any of them.
	Fields map[string]string
	Raw    string
}

// Get returns a field by name, including the built-in ones, so rules can
// treat them all the same way. Missing fields are "".
func (e Event) Get(name string) string {
	switch name {
	case "source":
		return e.Source
	case "kind":
		return e.Kind
	case "ip":
		if e.IP.IsValid() {
			return e.IP.String()
		}
		return ""
	}
	return e.Fields[name]
}
