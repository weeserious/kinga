package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
)

type Expect struct {
	Goal    []string   `json:"goal"`
	Worked  []string   `json:"worked"`
	Mention [][]string `json:"mention"`
}

type Case struct {
	Name     string   `json:"name"`
	Origin   string   `json:"origin"`
	Note     string   `json:"note"`
	Incident Incident `json:"incident"`
	Expect   Expect   `json:"expect"`
}

func LoadCases(fsys fs.FS) ([]Case, error) {
	names, err := fs.Glob(fsys, "*.json")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []Case
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		var c Case
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if c.Name == "" {
			c.Name = strings.TrimSuffix(path.Base(n), ".json")
		}
		if len(c.Expect.Goal) == 0 || len(c.Expect.Worked) == 0 {
			return nil, fmt.Errorf("%s: expect.goal and expect.worked are required", n)
		}
		for _, g := range c.Expect.Goal {
			if !slices.Contains(Goals, g) {
				return nil, fmt.Errorf("%s: unknown goal %q", n, g)
			}
		}
		for _, w := range c.Expect.Worked {
			if !slices.Contains(Worked, w) {
				return nil, fmt.Errorf("%s: unknown worked %q", n, w)
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func Score(c Case, r Result) []string {
	var fails []string
	if !slices.Contains(c.Expect.Goal, r.Goal) {
		fails = append(fails, fmt.Sprintf("goal %s, want %s", r.Goal, strings.Join(c.Expect.Goal, "|")))
	}
	if !slices.Contains(c.Expect.Worked, r.Worked) {
		fails = append(fails, fmt.Sprintf("worked %s, want %s", r.Worked, strings.Join(c.Expect.Worked, "|")))
	}
	text := strings.ToLower(r.Summary + " " + r.WorkedReason + " " + strings.Join(r.NextSteps, " "))
	for _, any := range c.Expect.Mention {
		hit := false
		for _, term := range any {
			if strings.Contains(text, strings.ToLower(term)) {
				hit = true
				break
			}
		}
		if !hit {
			fails = append(fails, "doesn't mention "+strings.Join(any, " or "))
		}
	}
	return fails
}

type Report struct {
	Cases      int
	Passed     int
	Errors     int
	Usage      Usage
	CostMicros int64
	Elapsed    time.Duration
}

func (r Report) PassRate() float64 {
	if r.Cases == 0 {
		return 0
	}
	return float64(r.Passed) / float64(r.Cases)
}

func RunEval(ctx context.Context, m Model, cases []Case, out io.Writer, verbose bool) Report {
	var rep Report
	start := time.Now()
	for _, c := range cases {
		rep.Cases++
		res, use, err := m.Triage(ctx, c.Incident)
		rep.Usage.InputTokens += use.InputTokens
		rep.Usage.OutputTokens += use.OutputTokens
		rep.Usage.CacheReadTokens += use.CacheReadTokens
		rep.Usage.CacheWriteTokens += use.CacheWriteTokens
		if use.Model != "" {
			rep.Usage.Model = use.Model
		}
		if cm, ok := use.CostMicros(); ok {
			rep.CostMicros += cm
		}
		if err != nil {
			rep.Errors++
			fmt.Fprintf(out, "ERROR %-34s %v\n", c.Name, err)
			continue
		}
		fails := Score(c, res)
		if len(fails) == 0 {
			rep.Passed++
			fmt.Fprintf(out, "pass  %-34s %s / %s\n", c.Name, res.Goal, res.Worked)
		} else {
			fmt.Fprintf(out, "FAIL  %-34s %s\n", c.Name, strings.Join(fails, "; "))
		}
		if verbose || len(fails) > 0 {
			fmt.Fprintf(out, "      %s\n      worked: %s\n", res.Summary, res.WorkedReason)
			for _, s := range res.NextSteps {
				fmt.Fprintf(out, "      - %s\n", s)
			}
		}
	}
	rep.Elapsed = time.Since(start)
	fmt.Fprintf(out, "\n%d/%d passed (%.0f%%), %d errors, %s\n", rep.Passed, rep.Cases, 100*rep.PassRate(), rep.Errors, rep.Elapsed.Round(time.Second))
	fmt.Fprintf(out, "tokens: %d in, %d out; cost about $%.4f (%.5f per incident)\n",
		rep.Usage.InputTokens+rep.Usage.CacheReadTokens+rep.Usage.CacheWriteTokens, rep.Usage.OutputTokens,
		float64(rep.CostMicros)/1e6, float64(rep.CostMicros)/1e6/float64(max(rep.Cases, 1)))
	return rep
}
