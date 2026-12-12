// Package rules loads detection rules from YAML.
//
// A rule says which events it cares about (match / except), and optionally
// how many of them it takes (threshold) or that it only cares the first time
// a value turns up (first_seen). For example:
//
//	id: ssh-bruteforce
//	title: SSH brute force
//	severity: medium
//	attack: { technique: T1110.001, name: Password Guessing, tactic: Credential Access }
//	match:
//	  kind: [ssh.invalid_user, ssh.failed, ssh.preauth_close]
//	threshold: { count: 10, window: 5m, by: ip }
//
// In match and except, a plain key must equal one of the values, "key*"
// must contain one of them (ignoring case), and "key~" must match the
// regular expression. All keys must hold for the block to match.
package rules

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/weeserious/kinga/internal/event"
)

// Severity orders how much a detection matters.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity reads a severity name.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(s, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want one of %s)", s, strings.Join(severityNames, ", "))
}

func (s *Severity) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseSeverity(n.Value)
	*s = v
	return err
}

// Duration reads "5m", "1h", "30d".
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	s := n.Value
	if strings.HasSuffix(s, "d") {
		var days int
		if _, err := fmt.Sscanf(s, "%dd", &days); err != nil {
			return fmt.Errorf("bad duration %q", s)
		}
		*d = Duration(time.Duration(days) * 24 * time.Hour)
		return nil
	}
	v, err := time.ParseDuration(s)
	*d = Duration(v)
	return err
}

// Attack is where the rule sits in MITRE ATT&CK.
type Attack struct {
	Technique string `yaml:"technique"` // T1110.001
	Name      string `yaml:"name"`
	Tactic    string `yaml:"tactic"` // Credential Access
}

// URL links the technique on attack.mitre.org.
func (a Attack) URL() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(a.Technique, ".", "/") + "/"
}

// Threshold fires once Count matching events share the same By value
// within Window. With Distinct, it counts distinct values of that field
// instead (ten different ports, not ten packets).
type Threshold struct {
	Count    int      `yaml:"count"`
	Window   Duration `yaml:"window"`
	By       string   `yaml:"by"`
	Distinct string   `yaml:"distinct"`
}

// FirstSeen fires only when the value of By hasn't been seen by this rule
// within Forget (a login from an address never used before).
type FirstSeen struct {
	By     string   `yaml:"by"`
	Forget Duration `yaml:"forget"`
}

// Rule is one detection.
type Rule struct {
	ID          string     `yaml:"id"`
	Title       string     `yaml:"title"`
	Description string     `yaml:"description"`
	Severity    Severity   `yaml:"severity"`
	Attack      Attack     `yaml:"attack"`
	Match       Conditions `yaml:"match"`
	Except      Conditions `yaml:"except"`
	Threshold   *Threshold `yaml:"threshold"`
	FirstSeen   *FirstSeen `yaml:"first_seen"`
	// Private rules are about the owner's own activity (their logins). The
	// public dashboard never shows their addresses or log lines.
	Private bool `yaml:"private"`
}

// Matches reports whether an event passes match and not except.
func (r *Rule) Matches(e event.Event) bool {
	return r.Match.matches(e) && (len(r.Except) == 0 || !r.Except.matches(e))
}

// Conditions is a match or except block.
type Conditions []condition

type condition struct {
	field string
	op    byte // '=', '*', '~'
	vals  []string
	re    *regexp.Regexp
}

func (c condition) holds(e event.Event) bool {
	v := e.Get(c.field)
	switch c.op {
	case '~':
		return c.re.MatchString(v)
	case '*':
		v = strings.ToLower(v)
		for _, want := range c.vals {
			if strings.Contains(v, want) {
				return true
			}
		}
	default:
		for _, want := range c.vals {
			if v == want {
				return true
			}
		}
	}
	return false
}

func (cs Conditions) matches(e event.Event) bool {
	for _, c := range cs {
		if !c.holds(e) {
			return false
		}
	}
	return true
}

func (cs *Conditions) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: match/except must be a map", n.Line)
	}
	for i := 0; i < len(n.Content); i += 2 {
		key, val := n.Content[i].Value, n.Content[i+1]
		var vals []string
		switch val.Kind {
		case yaml.ScalarNode:
			vals = []string{val.Value}
		case yaml.SequenceNode:
			if err := val.Decode(&vals); err != nil {
				return err
			}
		default:
			return fmt.Errorf("line %d: %s must be a value or a list", val.Line, key)
		}
		c := condition{field: key, op: '=', vals: vals}
		switch {
		case strings.HasSuffix(key, "~"):
			c.field, c.op = strings.TrimSuffix(key, "~"), '~'
			re, err := regexp.Compile(strings.Join(vals, "|"))
			if err != nil {
				return fmt.Errorf("line %d: %s: %w", val.Line, key, err)
			}
			c.re = re
		case strings.HasSuffix(key, "*"):
			c.field, c.op = strings.TrimSuffix(key, "*"), '*'
			for i := range c.vals {
				c.vals[i] = strings.ToLower(c.vals[i])
			}
		}
		*cs = append(*cs, c)
	}
	return nil
}

var idPattern = regexp.MustCompile(`^[a-z0-9-]+$`)

func (r *Rule) validate() error {
	switch {
	case !idPattern.MatchString(r.ID):
		return fmt.Errorf("id %q: use lowercase letters, digits and dashes", r.ID)
	case r.Title == "":
		return fmt.Errorf("%s: no title", r.ID)
	case len(r.Match) == 0:
		return fmt.Errorf("%s: no match block, so it would fire on everything", r.ID)
	case r.Attack.Technique == "" || r.Attack.Tactic == "":
		return fmt.Errorf("%s: needs attack.technique and attack.tactic", r.ID)
	case r.Threshold != nil && r.FirstSeen != nil:
		return fmt.Errorf("%s: use threshold or first_seen, not both", r.ID)
	}
	if t := r.Threshold; t != nil && (t.Count < 1 || t.Window <= 0 || t.By == "") {
		return fmt.Errorf("%s: threshold needs count, window and by", r.ID)
	}
	if f := r.FirstSeen; f != nil && (f.By == "" || f.Forget <= 0) {
		return fmt.Errorf("%s: first_seen needs by and forget", r.ID)
	}
	return nil
}

// Load reads every *.yaml file in fsys, sorted by id. One bad rule fails
// the whole load: a detection that silently didn't load is worse than a
// service that won't start.
func Load(fsys fs.FS) ([]*Rule, error) {
	files, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, err
	}
	seen := map[string]string{}
	var out []*Rule
	for _, f := range files {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		var r Rule
		if err := yaml.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if err := r.validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if want := strings.TrimSuffix(path.Base(f), ".yaml"); r.ID != want {
			return nil, fmt.Errorf("%s: id %q should match the file name", f, r.ID)
		}
		if prev, dup := seen[r.ID]; dup {
			return nil, fmt.Errorf("%s: id %q already used in %s", f, r.ID, prev)
		}
		seen[r.ID] = f
		out = append(out, &r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no rules found")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
