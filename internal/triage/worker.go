package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/weeserious/kinga/internal/notify"
	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/store"
)

var (
	calls = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kinga_triage_total", Help: "Triage calls, by result.",
	}, []string{"status"})
	tokens = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kinga_triage_tokens_total", Help: "Tokens used by triage, by kind.",
	}, []string{"kind"})
	cost = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "kinga_triage_cost_usd_total", Help: "Estimated triage spend in US dollars.",
	})
	capped = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "kinga_triage_capped_total", Help: "Rounds skipped because the daily cap was reached.",
	})
)

func init() {
	prometheus.MustRegister(calls, tokens, cost, capped)
}

type Worker struct {
	Store     *store.Store
	Model     Model
	Rules     map[string]*rules.Rule
	Mask      func(string) string
	MaskIP    func(string) string
	Zone      *time.Location
	Log       *slog.Logger
	Notify    notify.Notifier
	AlertAt   rules.Severity
	PublicURL string

	MinSeverity rules.Severity
	Settle      time.Duration
	MaxAge      time.Duration
	PerDay      int
	Every       time.Duration
	Timeout     time.Duration
	Now         func() time.Time
}

func (w *Worker) defaults() {
	if w.Now == nil {
		w.Now = time.Now
	}
	if w.Zone == nil {
		w.Zone = time.UTC
	}
	if w.Settle == 0 {
		w.Settle = 10 * time.Minute
	}
	if w.MaxAge == 0 {
		w.MaxAge = 24 * time.Hour
	}
	if w.Every == 0 {
		w.Every = 2 * time.Minute
	}
	if w.Timeout == 0 {
		w.Timeout = 2 * time.Minute
	}
}

func (w *Worker) Run(ctx context.Context) error {
	w.defaults()
	t := time.NewTicker(w.Every)
	defer t.Stop()
	for {
		if _, err := w.Tick(ctx); err != nil && ctx.Err() == nil {
			w.Log.Warn("triage round", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (w *Worker) Tick(ctx context.Context) (int, error) {
	w.defaults()
	now := w.Now()
	spent, err := w.Store.TriageSpend(ctx, now.Add(-24*time.Hour))
	if err != nil {
		return 0, err
	}
	left := w.PerDay - spent.Calls
	if left <= 0 {
		capped.Inc()
		return 0, nil
	}
	ids, err := w.Store.TriageDue(ctx, store.TriageQuery{
		Now: now, MinSev: w.MinSeverity, Settle: w.Settle, MaxAge: w.MaxAge, RetryErr: time.Hour, Limit: left,
	})
	if err != nil {
		return 0, err
	}
	done := 0
	for _, id := range ids {
		if ctx.Err() != nil {
			return done, ctx.Err()
		}
		if err := w.one(ctx, id); err != nil {
			w.Log.Warn("triage", "incident", id, "err", err)
		}
		done++
	}
	return done, nil
}

func (w *Worker) one(ctx context.Context, id int64) error {
	inc, dets, ok, err := w.Store.Incident(ctx, id)
	if err != nil || !ok || inc.Private {
		return err
	}
	in := Build(inc, dets, w.Rules, w.Mask, w.MaskIP, w.Zone)
	cctx, cancel := context.WithTimeout(ctx, w.Timeout)
	res, use, callErr := w.Model.Triage(cctx, in)
	cancel()

	row := store.Triage{IncidentID: id, At: w.Now(), Upto: inc.Last, Model: use.Model,
		InputTokens: use.InputTokens, OutputTokens: use.OutputTokens}
	if row.Model == "" {
		row.Model = "unknown"
	}
	if c, known := use.CostMicros(); known {
		row.CostMicros = c
	}
	switch {
	case callErr == nil:
		b, _ := json.Marshal(res)
		row.Status, row.Result = store.TriageOK, string(b)
	case errors.Is(callErr, ErrDeclined):
		row.Status = store.TriageDeclined
	default:
		row.Status, row.Result = store.TriageError, callErr.Error()
	}
	calls.WithLabelValues(row.Status).Inc()
	tokens.WithLabelValues("input").Add(float64(use.InputTokens + use.CacheReadTokens + use.CacheWriteTokens))
	tokens.WithLabelValues("output").Add(float64(use.OutputTokens))
	cost.Add(float64(row.CostMicros) / 1e6)
	if err := w.Store.SaveTriage(ctx, row); err != nil {
		return err
	}
	if row.Status != store.TriageOK {
		return callErr
	}
	if w.Notify == nil || inc.Severity < w.AlertAt {
		return nil
	}
	if err := w.Notify.Send(ctx, w.message(inc, res)); err != nil {
		return fmt.Errorf("send summary: %w", err)
	}
	return w.Store.MarkTriageSent(ctx, id)
}

func (w *Worker) message(inc store.Incident, r Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<b>Incident %d: %s</b>\n%s\n", inc.ID, html.EscapeString(GoalNames[r.Goal]), html.EscapeString(r.Summary))
	for _, s := range r.NextSteps {
		fmt.Fprintf(&b, "• %s\n", html.EscapeString(s))
	}
	if w.PublicURL != "" {
		fmt.Fprintf(&b, "%s/incidents/%d", w.PublicURL, inc.ID)
	}
	return strings.TrimSpace(b.String())
}

func Build(inc store.Incident, dets []store.DetectionRow, byID map[string]*rules.Rule, mask, maskIP func(string) string, zone *time.Location) Incident {
	when := func(t time.Time) string { return t.In(zone).Format("2 Jan 15:04") }
	src := inc.Key
	if inc.IP != "" {
		src = maskIP(inc.IP)
	} else {
		src = mask(src)
	}
	out := Incident{
		Severity: inc.Severity.String(), Country: inc.Country, Source: src,
		First: when(inc.First), Last: when(inc.Last), Events: inc.Events,
	}
	for _, d := range dets {
		det := Detection{Rule: d.RuleID, Title: d.RuleID, Window: when(d.First) + " – " + when(d.Last), Hits: d.Hits, Events: d.Events}
		if r := byID[d.RuleID]; r != nil {
			det.Title, det.Severity, det.Technique, det.Tactic = r.Title, r.Severity.String(), r.Attack.Technique, r.Attack.Tactic
		}
		for _, l := range d.Samples {
			det.Evidence = append(det.Evidence, mask(l))
		}
		out.Detections = append(out.Detections, det)
	}
	return out
}
