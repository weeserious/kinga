package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/event"
	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/store"
	rulepack "github.com/weeserious/kinga/rules"
)

// Every page renders with real data, and what must stay hidden does.
func TestPages(t *testing.T) {
	rs, err := rules.Load(rulepack.FS)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*rules.Rule{}
	for _, r := range rs {
		byID[r.ID] = r
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	attacker := netip.MustParseAddr("203.0.113.77")
	owner := netip.MustParseAddr("198.51.100.5")
	_, _ = st.Record(ctx, engine.Detection{Rule: byID["port-scan"], Time: now.Add(-time.Hour), IP: attacker, Key: attacker.String(), Count: 12,
		Samples: []event.Event{{Raw: "2026-12-12T09:00:00+00:00 h kernel: [UFW BLOCK] MAC=00:11:22 SRC=203.0.113.77 DST=192.0.2.1 DPT=6443"}}}, "NL")
	_, _ = st.Record(ctx, engine.Detection{Rule: byID["ssh-login-new-address"], Time: now.Add(-time.Hour), IP: owner, Key: owner.String(), Count: 1,
		Samples: []event.Event{{Raw: "Accepted publickey for root from 198.51.100.5 port 22"}}}, "KE")
	_ = st.AddVolume(ctx, map[time.Time]map[string]int{now.Truncate(time.Hour): {"firewall": 1234}})

	s := &Server{Store: st, Rules: rs, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	h, err := s.Handler()
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code, rec.Body.String()
	}

	code, body := get("/")
	if code != 200 || !strings.Contains(body, "Port scan") || !strings.Contains(body, "1,234") {
		t.Fatalf("index: %d", code)
	}
	if !strings.Contains(body, "203.0.113.x") || strings.Contains(body, "203.0.113.77") {
		t.Error("index: attacker address should be masked")
	}
	if strings.Contains(body, "198.51.100") || !strings.Contains(body, "owner (hidden)") {
		t.Error("index: the owner's login must not show an address")
	}

	code, body = get("/incidents/1")
	if code != 200 || !strings.Contains(body, "DST=[server]") || strings.Contains(body, "192.0.2.1") {
		t.Errorf("incident 1: %d, server address should be hidden", code)
	}
	if strings.Contains(body, "AI summary") {
		t.Error("incident 1: summary shown before there is one")
	}
	summary := `{"summary":"Scanned ports <script>x</script>","goal":"recon","worked":"no","worked_reason":"All dropped.","next_steps":["Nothing to do."]}`
	for _, id := range []int64{1, 2} {
		if err := st.SaveTriage(ctx, store.Triage{IncidentID: id, At: now, Upto: now, Status: store.TriageOK, Model: "claude-opus-5-5", Result: summary}); err != nil {
			t.Fatal(err)
		}
	}
	_, body = get("/incidents/1")
	if !strings.Contains(body, "AI summary") || !strings.Contains(body, "Mapping the server") || !strings.Contains(body, "claude-opus-5-5") {
		t.Error("incident 1: summary missing")
	}
	if strings.Contains(body, "<script>x") {
		t.Error("incident 1: summary not escaped")
	}
	if _, body = get("/incidents/2"); strings.Contains(body, "AI summary") {
		t.Error("incident 2: private incident must not show a summary")
	}
	code, body = get("/incidents/2")
	if code != 200 || strings.Contains(body, "Accepted publickey") {
		t.Errorf("incident 2: %d, private evidence must not be shown", code)
	}
	if code, _ = get("/incidents/999"); code != 404 {
		t.Errorf("missing incident: %d", code)
	}
	if code, body = get("/rules"); code != 200 || !strings.Contains(body, "T1110.003") {
		t.Errorf("rules: %d", code)
	}
}

func TestBlockShown(t *testing.T) {
	rs, err := rules.Load(rulepack.FS)
	if err != nil {
		t.Fatal(err)
	}
	var sqli *rules.Rule
	for _, r := range rs {
		if r.ID == "web-sql-injection" {
			sqli = r
		}
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	attacker := netip.MustParseAddr("203.0.113.77")
	out, err := st.Record(ctx, engine.Detection{Rule: sqli, Time: now.Add(-time.Minute), IP: attacker, Key: attacker.String(), Count: 1}, "NL")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddBlock(ctx, store.Block{IP: attacker.String(), IncidentID: out.Incident.ID, RuleID: sqli.ID,
		At: now.Add(-time.Minute), Until: now.Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st, Rules: rs, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }, Blocking: true}
	h, err := s.Handler()
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	for _, path := range []string{"/", "/incidents/1"} {
		body := get(path)
		if !strings.Contains(body, ">blocked<") {
			t.Errorf("%s does not show the block", path)
		}
		if strings.Contains(body, "203.0.113.77") {
			t.Errorf("%s shows the full address", path)
		}
	}
	if body := get("/"); !strings.Contains(body, "Blocked now") {
		t.Error("index has no blocked count")
	}
	if _, err := st.LiftBlocks(ctx, attacker.String(), now); err != nil {
		t.Fatal(err)
	}
	if body := get("/incidents/1"); !strings.Contains(body, "block lifted") {
		t.Error("a lifted block should say so")
	}
}
