package store

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/event"
	"github.com/weeserious/kinga/internal/rules"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

var (
	t0   = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	scan = &rules.Rule{ID: "port-scan", Title: "Port scan", Severity: rules.Low}
	sqli = &rules.Rule{ID: "web-sql-injection", Title: "SQLi", Severity: rules.High}
)

func det(r *rules.Rule, ip string, at time.Time) engine.Detection {
	a := netip.MustParseAddr(ip)
	return engine.Detection{Rule: r, Time: at, IP: a, Key: ip, Count: 3,
		Samples: []event.Event{{Raw: "line from " + ip}}}
}

func TestOneIncidentPerSourceUntilItGoesQuiet(t *testing.T) {
	s, ctx := open(t), context.Background()

	first, err := s.Record(ctx, det(scan, "203.0.113.7", t0), "NL")
	if err != nil || !first.New || first.Escalated != true {
		t.Fatalf("first detection: %+v %v", first, err)
	}
	// Twenty minutes later the same address tries SQL injection: same
	// incident, now high severity, and that's worth a new alert.
	second, _ := s.Record(ctx, det(sqli, "203.0.113.7", t0.Add(20*time.Minute)), "NL")
	if second.New || second.Incident.ID != first.Incident.ID {
		t.Fatalf("should join incident %d: %+v", first.Incident.ID, second)
	}
	if second.Incident.Severity != rules.High || !second.Escalated {
		t.Errorf("severity %v escalated %v, want high/true", second.Incident.Severity, second.Escalated)
	}
	if err := s.MarkAlerted(ctx, second.Incident.ID, rules.High); err != nil {
		t.Fatal(err)
	}
	// More of the same: no new alert.
	third, _ := s.Record(ctx, det(sqli, "203.0.113.7", t0.Add(30*time.Minute)), "NL")
	if third.Escalated {
		t.Error("already alerted at high; shouldn't escalate again")
	}
	// Quiet for more than an hour: a new incident.
	fourth, _ := s.Record(ctx, det(scan, "203.0.113.7", t0.Add(3*time.Hour)), "NL")
	if !fourth.New {
		t.Error("after an hour's quiet it should be a new incident")
	}

	_, dets, ok, err := s.Incident(ctx, first.Incident.ID)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if len(dets) != 2 {
		t.Fatalf("want 2 detection rows (scan, sqli), got %d", len(dets))
	}
	if dets[1].RuleID != "web-sql-injection" || dets[1].Hits != 2 || dets[1].Events != 6 {
		t.Errorf("sqli row: %+v", dets[1])
	}
}

func TestSamplesAreCapped(t *testing.T) {
	s, ctx := open(t), context.Background()
	var id int64
	for i := 0; i < 20; i++ {
		out, err := s.Record(ctx, det(scan, "203.0.113.7", t0.Add(time.Duration(i)*time.Minute)), "")
		if err != nil {
			t.Fatal(err)
		}
		id = out.Incident.ID
	}
	_, dets, _, _ := s.Incident(ctx, id)
	if len(dets) != 1 || len(dets[0].Samples) > engine.MaxSamples {
		t.Errorf("got %d rows, %d samples", len(dets), len(dets[0].Samples))
	}
}

func TestSeenSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.db")
	s, _ := Open(path)
	if _, ok := (Seen{s}).Touch("r", "203.0.113.7", t0); ok {
		t.Error("nothing seen yet")
	}
	s.Close()
	s, _ = Open(path)
	defer s.Close()
	last, ok := (Seen{s}).Touch("r", "203.0.113.7", t0.Add(time.Hour))
	if !ok || !last.Equal(t0) {
		t.Errorf("got %v %v, want %v true", last, ok, t0)
	}
}

func TestSummaryAndHourly(t *testing.T) {
	s, ctx := open(t), context.Background()
	now := t0.Add(2 * time.Hour)
	_ = s.AddVolume(ctx, map[time.Time]map[string]int{t0: {"firewall": 100, "auth": 5}})
	_, _ = s.Record(ctx, det(scan, "203.0.113.7", t0), "NL")
	_, _ = s.Record(ctx, det(sqli, "198.51.100.1", t0.Add(time.Minute)), "US")

	sum, err := s.Summary(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Events["firewall"] != 100 || sum.Incidents != 2 || sum.Sources != 2 || sum.High != 1 {
		t.Errorf("summary %+v", sum)
	}
	events, incidents, err := s.Hourly(ctx, now, 3)
	if err != nil {
		t.Fatal(err)
	}
	if events[0] != 105 || incidents[0] != 2 {
		t.Errorf("hourly events %v incidents %v", events, incidents)
	}
}
