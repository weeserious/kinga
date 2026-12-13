// Package web serves the public dashboard: what is attacking the server,
// which rules caught it, and the evidence, with addresses masked.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/store"
	"github.com/weeserious/kinga/internal/triage"
)

//go:embed templates/*.html
var templateFS embed.FS

type Server struct {
	Store    *store.Store
	Rules    []*rules.Rule
	Log      *slog.Logger
	Zone     *time.Location // times are shown in this zone
	Repo     string         // link to the source code
	Now      func() time.Time
	Blocking bool

	byID map[string]*rules.Rule
	tmpl map[string]*template.Template
}

func (s *Server) Handler() (http.Handler, error) {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Zone == nil {
		s.Zone = time.UTC
	}
	s.byID = map[string]*rules.Rule{}
	for _, r := range s.Rules {
		s.byID[r.ID] = r
	}
	funcs := template.FuncMap{
		"maskIP":   MaskIP,
		"maskLine": MaskLine,
		"evidence": Evidence,
		"rule":     func(id string) *rules.Rule { return s.byID[id] },
		"when":     func(t time.Time) string { return t.In(s.Zone).Format("2 Jan 15:04") },
		"ago":      ago(s.Now),
		"sevClass": sevClass,
		"num":      num,
		"bars":     bars,
		"sum": func(m map[string]int) int {
			n := 0
			for _, v := range m {
				n += v
			}
			return n
		},
		"zone": func() string { return s.Zone.String() },
	}
	s.tmpl = map[string]*template.Template{}
	for _, page := range []string{"index", "incident", "rules"} {
		t, err := template.New("").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+page+".html")
		if err != nil {
			return nil, err
		}
		s.tmpl[page] = t
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /incidents/{id}", s.incident)
	mux.HandleFunc("GET /rules", s.rulesPage)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.Store.Ping(ctx); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ready\n"))
	})
	mux.Handle("GET /metrics", promhttp.Handler())
	return securityHeaders(mux), nil
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) render(w http.ResponseWriter, page string, data any) {
	var b strings.Builder
	if err := s.tmpl[page].ExecuteTemplate(&b, "layout", data); err != nil {
		s.Log.Error("render", "page", page, "err", err)
		http.Error(w, "something went wrong", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write([]byte(b.String()))
}

type ruleCount struct {
	Rule *rules.Rule
	N    int
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	ctx, now := r.Context(), s.Now()
	day, week := now.Add(-24*time.Hour), now.Add(-7*24*time.Hour)

	sum, err := s.Store.Summary(ctx, day)
	if err != nil {
		s.fail(w, err)
		return
	}
	incidents, err := s.Store.Incidents(ctx, 60)
	if err != nil {
		s.fail(w, err)
		return
	}
	events, opened, err := s.Store.Hourly(ctx, now, 48)
	if err != nil {
		s.fail(w, err)
		return
	}
	hits, err := s.Store.RuleHits(ctx, week)
	if err != nil {
		s.fail(w, err)
		return
	}
	countries, err := s.Store.TopCountries(ctx, week, 8)
	if err != nil {
		s.fail(w, err)
		return
	}
	ids := make([]int64, 0, len(incidents))
	for _, i := range incidents {
		ids = append(ids, i.ID)
	}
	blocked, err := s.Store.BlockedIncidents(ctx, ids, now)
	if err != nil {
		s.fail(w, err)
		return
	}
	activeBlocks, err := s.Store.ActiveBlockCount(ctx, now)
	if err != nil {
		s.fail(w, err)
		return
	}
	var top []ruleCount
	for id, n := range hits {
		if rl := s.byID[id]; rl != nil {
			top = append(top, ruleCount{rl, n})
		}
	}
	sort.Slice(top, func(i, j int) bool { return top[i].N > top[j].N })
	if len(top) > 8 {
		top = top[:8]
	}
	s.render(w, "index", map[string]any{
		"Title": "", "Repo": s.Repo, "Summary": sum, "Incidents": incidents,
		"Events": events, "Opened": opened, "TopRules": top, "Countries": countries,
		"RuleCount": len(s.Rules), "Blocking": s.Blocking, "Blocked": blocked, "ActiveBlocks": activeBlocks,
	})
}

func (s *Server) incident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	inc, dets, ok, err := s.Store.Incident(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{
		"Title": fmt.Sprintf("Incident %d", inc.ID), "Repo": s.Repo, "Incident": inc, "Detections": dets,
	}
	if blk, ok, err := s.Store.IncidentBlock(r.Context(), inc.ID); err != nil {
		s.fail(w, err)
		return
	} else if ok && !inc.Private {
		state := "expired"
		switch {
		case !blk.Lifted.IsZero():
			state = "lifted"
		case blk.Active(s.Now()):
			state = "active"
		}
		data["Block"] = blk
		data["BlockState"] = state
	}
	if !inc.Private {
		t, ok, err := s.Store.Triage(r.Context(), inc.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		var res triage.Result
		if ok && t.Status == store.TriageOK && json.Unmarshal([]byte(t.Result), &res) == nil {
			data["Triage"] = t
			data["Summary"] = res
			data["Goal"] = triage.GoalNames[res.Goal]
		}
	}
	s.render(w, "incident", data)
}

func (s *Server) rulesPage(w http.ResponseWriter, r *http.Request) {
	hits, err := s.Store.RuleHits(r.Context(), s.Now().Add(-7*24*time.Hour))
	if err != nil {
		s.fail(w, err)
		return
	}
	tactics := map[string]int{}
	for _, rl := range s.Rules {
		tactics[rl.Attack.Tactic]++
	}
	var tacticList []store.Count
	for t, n := range tactics {
		tacticList = append(tacticList, store.Count{Name: t, N: n})
	}
	sort.Slice(tacticList, func(i, j int) bool { return tacticList[i].N > tacticList[j].N })
	s.render(w, "rules", map[string]any{
		"Title": "Rules", "Repo": s.Repo, "Rules": s.Rules, "Hits": hits, "Tactics": tacticList,
	})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	s.Log.Error("page", "err", err)
	http.Error(w, "something went wrong", http.StatusInternalServerError)
}

// --- template helpers -------------------------------------------------------------

func ago(now func() time.Time) func(time.Time) string {
	return func(t time.Time) string {
		d := now().Sub(t)
		switch {
		case d < time.Minute:
			return "just now"
		case d < time.Hour:
			return fmt.Sprintf("%d min ago", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("%d h ago", int(d.Hours()))
		}
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
}

func sevClass(s rules.Severity) string {
	switch s {
	case rules.Critical:
		return "bg-red-700 text-white"
	case rules.High:
		return "bg-red-100 text-red-800"
	case rules.Medium:
		return "bg-amber-100 text-amber-800"
	case rules.Low:
		return "bg-sky-100 text-sky-800"
	}
	return "bg-slate-100 text-slate-600"
}

func num(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

type bar struct {
	X, Y, H, W float64
	N          int
}

// bars lays out a small bar chart in a 480x80 SVG.
func bars(vals []int) []bar {
	max := 1
	for _, v := range vals {
		if v > max {
			max = v
		}
	}
	w := 480.0 / float64(len(vals))
	out := make([]bar, len(vals))
	for i, v := range vals {
		h := 76 * float64(v) / float64(max)
		if v > 0 && h < 2 {
			h = 2
		}
		out[i] = bar{X: float64(i) * w, Y: 80 - h, H: h, W: w - 1, N: v}
	}
	return out
}
