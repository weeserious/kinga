package parse

import (
	"regexp"

	"github.com/weeserious/kinga/internal/event"
)

// sshd messages, most specific first. With password logins switched off,
// bots mostly show up as "Invalid user" and "Connection closed by
// authenticating user ... [preauth]" rather than "Failed password".
var sshPatterns = []struct {
	kind string
	re   *regexp.Regexp
	// which submatch holds what; 0 means not present
	user, ip, method int
}{
	{event.SSHLogin, regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+`), 2, 3, 1},
	{event.SSHFailed, regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(\S*) from (\S+) port \d+`), 2, 3, 1},
	{event.SSHFailed, regexp.MustCompile(`^error: maximum authentication attempts exceeded for (?:invalid user )?(\S*) from (\S+) port \d+`), 1, 2, 0},
	{event.SSHInvalidUser, regexp.MustCompile(`^Invalid user (\S*) from (\S+) port \d+`), 1, 2, 0},
	{event.SSHPreauthClose, regexp.MustCompile(`^(?:Connection closed by|Disconnected from) (?:authenticating|invalid) user (\S*) (\S+) port \d+ \[preauth\]`), 1, 2, 0},
	{event.SSHProbe, regexp.MustCompile(`^Connection (?:closed|reset) by (\S+) port \d+(?: \[preauth\])?$`), 0, 1, 0},
	{event.SSHProbe, regexp.MustCompile(`^banner exchange: Connection from (\S+) port \d+: invalid format`), 0, 1, 0},
	{event.SSHProbe, regexp.MustCompile(`^Unable to negotiate with (\S+) port \d+`), 0, 1, 0},
}

var (
	newUser = regexp.MustCompile(`^new user: name=([^,\s]+)`)
	// Ubuntu: "pam_unix(passwd:chauthtok): password changed for root"
	passwdSet   = regexp.MustCompile(`password changed for (\S+)`)
	sudoCommand = regexp.MustCompile(`^\s*(\S+) : .*COMMAND=(.*)$`)
)

// Auth parses /var/log/auth.log.
func Auth(line string) (event.Event, bool) {
	at, prog, msg, ok := syslogLine(line)
	if !ok {
		return event.Event{}, false
	}
	ev := event.Event{Time: at, Source: event.SourceAuth, Fields: map[string]string{}, Raw: line}

	switch prog {
	case "sshd", "sshd-session":
		for _, p := range sshPatterns {
			m := p.re.FindStringSubmatch(msg)
			if m == nil {
				continue
			}
			ip, ok := addr(m[p.ip])
			if !ok {
				return event.Event{}, false
			}
			ev.Kind, ev.IP = p.kind, ip
			if p.user > 0 {
				ev.Fields["user"] = m[p.user]
			}
			if p.method > 0 {
				ev.Fields["method"] = m[p.method]
			}
			return ev, true
		}
	case "useradd":
		if m := newUser.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.Fields["user"] = event.AccountCreated, m[1]
			return ev, true
		}
	case "passwd", "chpasswd":
		if m := passwdSet.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.Fields["user"] = event.PasswordChanged, m[1]
			return ev, true
		}
	case "sudo":
		if m := sudoCommand.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.Fields["user"], ev.Fields["cmd"] = event.Sudo, m[1], m[2]
			return ev, true
		}
	}
	return event.Event{}, false
}
