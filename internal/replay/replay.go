// Package replay runs saved log files through the rules, for tests and for
// "kinga replay", which tries the rules on a real log before deploying them.
package replay

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/parse"
	"github.com/weeserious/kinga/internal/rules"
)

// Header is what a test log says about itself in its leading comments:
//
//	# source: auth
//	# expect: 1
type Header struct {
	Source string
	Expect int // -1 when not given
}

// Result of a replay.
type Result struct {
	Header     Header
	Lines      int
	Parsed     int
	Detections []engine.Detection
}

// Run reads r, parsing lines as source (or as the file's "# source:" line
// when source is ""), and returns every detection.
func Run(r io.Reader, source string, rs []*rules.Rule, loc *time.Location) (Result, error) {
	res := Result{Header: Header{Source: source, Expect: -1}}
	eng := engine.New(rs, engine.MemSeen{})
	var parser parse.Parser
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			k, v, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "#")), ":")
			switch strings.TrimSpace(k) {
			case "source":
				if res.Header.Source == "" {
					res.Header.Source = strings.TrimSpace(v)
				}
			case "expect":
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil {
					return res, fmt.Errorf("bad expect line %q", line)
				}
				res.Header.Expect = n
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if parser == nil {
			if parser = parse.For(res.Header.Source, loc); parser == nil {
				return res, fmt.Errorf("unknown source %q (want auth, firewall, fail2ban or web)", res.Header.Source)
			}
		}
		res.Lines++
		ev, ok := parser(line)
		if !ok {
			continue
		}
		res.Parsed++
		res.Detections = append(res.Detections, eng.Process(ev)...)
	}
	return res, sc.Err()
}
