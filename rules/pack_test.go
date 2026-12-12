package rulepack

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/weeserious/kinga/internal/replay"
	"github.com/weeserious/kinga/internal/rules"
)

// Every rule must have logs that set it off and logs that don't, and both
// must behave. That is what makes rules safe to change: tighten a regex and
// the hit file shows if it stopped catching attacks; loosen it and the miss
// file shows if it started flagging normal traffic.
func TestEveryRuleAgainstItsSamples(t *testing.T) {
	rs, err := rules.Load(FS)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		t.Run(r.ID, func(t *testing.T) {
			for _, kind := range []string{"hit", "miss"} {
				path := filepath.Join("testdata", r.ID+"."+kind+".log")
				f, err := os.Open(path)
				if err != nil {
					t.Fatalf("every rule needs %s: %v", path, err)
				}
				res, err := replay.Run(f, "", rs, time.UTC)
				f.Close()
				if err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				if res.Parsed != res.Lines {
					t.Errorf("%s: only %d of %d lines parsed; the sample is wrong or a parser is", path, res.Parsed, res.Lines)
				}
				n := 0
				for _, d := range res.Detections {
					if d.Rule.ID == r.ID {
						n++
					}
				}
				switch {
				case res.Header.Expect >= 0 && n != res.Header.Expect:
					t.Errorf("%s: fired %d times, want exactly %d", path, n, res.Header.Expect)
				case res.Header.Expect < 0 && kind == "hit" && n == 0:
					t.Errorf("%s: should fire and didn't", path)
				case res.Header.Expect < 0 && kind == "miss" && n > 0:
					t.Errorf("%s: fired %d times and shouldn't have", path, n)
				}
			}
		})
	}
}

// No sample files left behind for rules that were deleted or renamed.
func TestNoOrphanSamples(t *testing.T) {
	rs, err := rules.Load(FS)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, r := range rs {
		ids[r.ID] = true
	}
	files, _ := filepath.Glob(filepath.Join("testdata", "*.log"))
	for _, f := range files {
		base := filepath.Base(f)
		id := base[:len(base)-len(filepath.Ext(base))]
		id = id[:len(id)-len(filepath.Ext(id))] // drop .hit / .miss
		if !ids[id] {
			t.Errorf("%s has no rule", f)
		}
	}
}
