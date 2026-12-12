// Package engine runs events through the rules and says when one fires.
//
// Time is always the event's own time, never the clock: replaying last
// week's log gives the same detections it gave live.
package engine

import (
	"net/netip"
	"time"

	"github.com/weeserious/kinga/internal/event"
	"github.com/weeserious/kinga/internal/rules"
)

// MaxSamples is how many log lines a detection keeps as evidence.
const MaxSamples = 5

// Detection is a rule firing.
type Detection struct {
	Rule    *rules.Rule
	Time    time.Time
	IP      netip.Addr // the source, when the events had one
	Key     string     // what it was grouped by (an IP, a user)
	Count   int        // events behind it
	Samples []event.Event
}

// Seen remembers, for first_seen rules, when a value last turned up.
type Seen interface {
	// Touch records value at t and returns when it was last seen before.
	Touch(rule, value string, t time.Time) (last time.Time, ok bool)
}

// MemSeen is a Seen kept in memory, for replays and tests.
type MemSeen map[string]time.Time

func (m MemSeen) Touch(rule, value string, t time.Time) (time.Time, bool) {
	k := rule + "\x00" + value
	last, ok := m[k]
	if !ok || t.After(last) {
		m[k] = t
	}
	return last, ok
}

type hit struct {
	at       time.Time
	distinct string
}

// window holds recent matching events for one rule and one key.
type window struct {
	hits    []hit
	samples []event.Event
	fired   time.Time // last time it fired; it stays quiet for a window after
	last    time.Time
}

type stateKey struct{ rule, key string }

// Engine is not safe for concurrent use: one goroutine feeds it.
type Engine struct {
	rules  []*rules.Rule
	seen   Seen
	state  map[stateKey]*window
	newest time.Time
	swept  time.Time
}

func New(rs []*rules.Rule, seen Seen) *Engine {
	return &Engine{rules: rs, seen: seen, state: map[stateKey]*window{}}
}

// Process returns the detections an event causes, if any.
func (e *Engine) Process(ev event.Event) []Detection {
	if ev.Time.After(e.newest) {
		e.newest = ev.Time
	}
	var out []Detection
	for _, r := range e.rules {
		if !r.Matches(ev) {
			continue
		}
		switch {
		case r.Threshold != nil:
			if d, ok := e.threshold(r, ev); ok {
				out = append(out, d)
			}
		case r.FirstSeen != nil:
			v := ev.Get(r.FirstSeen.By)
			if v == "" {
				continue
			}
			last, ok := e.seen.Touch(r.ID, v, ev.Time)
			if ok && ev.Time.Sub(last) < time.Duration(r.FirstSeen.Forget) {
				continue
			}
			out = append(out, single(r, ev, v))
		default:
			out = append(out, single(r, ev, ev.Get("ip")))
		}
	}
	e.sweep()
	return out
}

func single(r *rules.Rule, ev event.Event, key string) Detection {
	return Detection{Rule: r, Time: ev.Time, IP: ev.IP, Key: key, Count: 1, Samples: []event.Event{ev}}
}

func (e *Engine) threshold(r *rules.Rule, ev event.Event) (Detection, bool) {
	t := r.Threshold
	key := ev.Get(t.By)
	if key == "" {
		return Detection{}, false
	}
	sk := stateKey{r.ID, key}
	w := e.state[sk]
	if w == nil {
		w = &window{}
		e.state[sk] = w
	}
	span := time.Duration(t.Window)

	// Drop hits that have slid out of the window.
	cut := 0
	for cut < len(w.hits) && ev.Time.Sub(w.hits[cut].at) > span {
		cut++
	}
	w.hits = append(w.hits[cut:], hit{ev.Time, ev.Get(t.Distinct)})
	w.last = ev.Time
	if len(w.samples) < MaxSamples {
		w.samples = append(w.samples, ev)
	}

	n := len(w.hits)
	if t.Distinct != "" {
		uniq := map[string]bool{}
		for _, h := range w.hits {
			uniq[h.distinct] = true
		}
		n = len(uniq)
	}
	// Fire once when it crosses the line, then stay quiet for a window so a
	// long attack is one detection that grows, not hundreds.
	if n < t.Count || (!w.fired.IsZero() && ev.Time.Sub(w.fired) < span) {
		return Detection{}, false
	}
	w.fired = ev.Time
	d := Detection{Rule: r, Time: ev.Time, IP: ev.IP, Key: key, Count: len(w.hits), Samples: w.samples}
	w.samples = nil
	return d, true
}

// sweep forgets windows nobody has touched for a while, so a long run of
// one-off scanners doesn't grow memory without end.
func (e *Engine) sweep() {
	if e.newest.Sub(e.swept) < 10*time.Minute {
		return
	}
	e.swept = e.newest
	for k, w := range e.state {
		var span time.Duration
		for _, r := range e.rules {
			if r.ID == k.rule && r.Threshold != nil {
				span = time.Duration(r.Threshold.Window)
			}
		}
		if e.newest.Sub(w.last) > 2*span {
			delete(e.state, k)
		}
	}
}

// Tracked is how many windows are open, for the metrics page.
func (e *Engine) Tracked() int { return len(e.state) }
