package triage_test

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/event"
	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/store"
	"github.com/weeserious/kinga/internal/triage"
	"github.com/weeserious/kinga/internal/web"
	rulepack "github.com/weeserious/kinga/rules"
)

type fakeModel struct {
	mu   sync.Mutex
	seen []triage.Incident
	err  error
}

func (f *fakeModel) Triage(_ context.Context, in triage.Incident) (triage.Result, triage.Usage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, in)
	use := triage.Usage{Model: "claude-opus-5-5", InputTokens: 1000, OutputTokens: 200}
	if f.err != nil {
		return triage.Result{}, use, f.err
	}
	return triage.Result{Summary: "Looked for .env files and got 404s.", Goal: "secret_hunting", Worked: "no",
		WorkedReason: "Every answer was 404.", NextSteps: []string{"Nothing to do."}}, use, nil
}

type fakeNotify struct{ sent []string }

func (n *fakeNotify) Send(_ context.Context, text string) error {
	n.sent = append(n.sent, text)
	return nil
}

func setup(t *testing.T) (*store.Store, map[string]*rules.Rule, time.Time) {
	t.Helper()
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
	t.Cleanup(func() { st.Close() })
	return st, byID, time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
}

func record(t *testing.T, st *store.Store, r *rules.Rule, ip string, at time.Time, raw string) int64 {
	t.Helper()
	a := netip.MustParseAddr(ip)
	out, err := st.Record(context.Background(), engine.Detection{Rule: r, Time: at, IP: a, Key: ip, Count: 1,
		Samples: []event.Event{{Raw: raw}}}, "NL")
	if err != nil {
		t.Fatal(err)
	}
	return out.Incident.ID
}

func web404(path, ip string) string {
	return `{"RequestHost":"192.0.2.1","RequestMethod":"GET","RequestPath":"` + path + `","DownstreamStatus":404,` +
		`"StartUTC":"2026-12-12T11:40:00Z","ClientHost":"` + ip + `","request_User-Agent":"curl/8"}`
}

func TestWorkerPicksSettledPublicIncidentsOnly(t *testing.T) {
	st, byID, now := setup(t)
	ctx := context.Background()
	probe := byID["web-sensitive-file-probe"]
	settled := record(t, st, probe, "203.0.113.77", now.Add(-20*time.Minute), web404("/.env", "203.0.113.77"))
	record(t, st, probe, "203.0.113.88", now.Add(-2*time.Minute), web404("/.env", "203.0.113.88"))
	record(t, st, byID["port-scan"], "203.0.113.99", now.Add(-time.Hour), "SRC=203.0.113.99 DST=192.0.2.1 DPT=8080")
	record(t, st, byID["ssh-login-new-address"], "198.51.100.5", now.Add(-time.Hour), "Accepted publickey for root from 198.51.100.5")
	record(t, st, probe, "203.0.113.55", now.Add(-48*time.Hour), web404("/.git/config", "203.0.113.55"))

	m, n := &fakeModel{}, &fakeNotify{}
	w := &triage.Worker{Store: st, Model: m, Rules: byID, Mask: web.Evidence, MaskIP: web.MaskIP,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Notify: n, AlertAt: rules.High,
		MinSeverity: rules.Medium, PerDay: 10, Now: func() time.Time { return now }}

	done, err := w.Tick(ctx)
	if err != nil || done != 1 || len(m.seen) != 1 {
		t.Fatalf("done %d err %v calls %d, want one call", done, err, len(m.seen))
	}
	in := m.seen[0]
	prompt, _ := triage.Prompt(in)
	for _, leak := range []string{"203.0.113.77", "192.0.2.1"} {
		if strings.Contains(prompt, leak) {
			t.Errorf("%s sent to the model:\n%s", leak, prompt)
		}
	}
	if in.Source != "203.0.113.x" || in.Detections[0].Title != "Probe for secret files" || !strings.Contains(in.Detections[0].Evidence[0], "[server]/.env -> 404") {
		t.Errorf("built %+v", in)
	}
	tr, ok, err := st.Triage(ctx, settled)
	if err != nil || !ok || tr.Status != store.TriageOK || tr.CostMicros != 8000 || !strings.Contains(tr.Result, "secret_hunting") {
		t.Fatalf("stored %+v %v %v", tr, ok, err)
	}
	if len(n.sent) != 0 {
		t.Errorf("medium incident sent to Telegram: %v", n.sent)
	}

	if done, _ := w.Tick(ctx); done != 0 {
		t.Fatalf("triaged again with nothing new: %d", done)
	}

	record(t, st, byID["web-sql-injection"], "203.0.113.77", now.Add(-15*time.Minute), web404("/?id=1'%20OR%201=1", "203.0.113.77"))
	if done, _ := w.Tick(ctx); done != 1 {
		t.Fatalf("new activity on the incident should get a fresh summary, got %d", done)
	}
	if len(n.sent) != 1 || !strings.Contains(n.sent[0], "Looking for secret files") || strings.Contains(n.sent[0], "<script") {
		t.Errorf("high incident summary not sent: %v", n.sent)
	}
	spend, _ := st.TriageSpend(ctx, now.Add(-24*time.Hour))
	if spend.Calls != 2 || spend.CostMicros != 16000 {
		t.Errorf("spend %+v", spend)
	}
}

func TestWorkerDailyCapAndDeclines(t *testing.T) {
	st, byID, now := setup(t)
	ctx := context.Background()
	for i := 1; i <= 4; i++ {
		ip := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}).String()
		record(t, st, byID["web-sensitive-file-probe"], ip, now.Add(-30*time.Minute), web404("/.env", ip))
	}
	m := &fakeModel{err: triage.ErrDeclined}
	w := &triage.Worker{Store: st, Model: m, Rules: byID, Mask: web.Evidence, MaskIP: web.MaskIP,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), MinSeverity: rules.Medium, PerDay: 3, Now: func() time.Time { return now }}

	if done, _ := w.Tick(ctx); done != 3 {
		t.Fatalf("cap of 3 per day, did %d", done)
	}
	if done, _ := w.Tick(ctx); done != 0 {
		t.Fatalf("over the cap: %d", done)
	}
	now = now.Add(25 * time.Hour)
	w.MaxAge = 48 * time.Hour
	if done, _ := w.Tick(ctx); done != 1 {
		t.Fatalf("declined incidents must not be retried; want only the 4th, got %d", done)
	}
}
