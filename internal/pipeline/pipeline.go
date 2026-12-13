// Package pipeline turns lines into events, events into detections, and
// detections into incidents and alerts.
package pipeline

import (
	"context"
	"fmt"
	"html"
	"log/slog"
	"net/netip"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/weeserious/kinga/internal/block"
	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/geo"
	"github.com/weeserious/kinga/internal/notify"
	"github.com/weeserious/kinga/internal/parse"
	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/source"
	"github.com/weeserious/kinga/internal/store"
)

var (
	linesRead = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kinga_lines_total", Help: "Log lines read, by source.",
	}, []string{"source"})
	eventsParsed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kinga_events_total", Help: "Lines understood as events, by source and kind.",
	}, []string{"source", "kind"})
	detections = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kinga_detections_total", Help: "Rules fired, by rule and severity.",
	}, []string{"rule", "severity"})
	alertsSent = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kinga_alerts_total", Help: "Alerts sent, by result.",
	}, []string{"result"})
	lastEvent = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kinga_last_event_timestamp_seconds", Help: "Time of the newest event, by source.",
	}, []string{"source"})
)

func init() {
	prometheus.MustRegister(linesRead, eventsParsed, detections, alertsSent, lastEvent)
}

// Pipeline is fed by the sources and does the rest on one goroutine.
type Pipeline struct {
	Engine   *engine.Engine
	Store    *store.Store
	Geo      *geo.DB
	Notify   notify.Notifier
	Log      *slog.Logger
	Location *time.Location // the server's zone, for fail2ban's local times
	// Alerts go out for incidents at or above this severity.
	AlertAt   rules.Severity
	PublicURL string
	// Lines older than this are processed but never alerted on, so the
	// first run's backfill of last week's log doesn't send a pile of alerts.
	Quiet time.Duration
	Self  map[netip.Addr]bool
	Block *block.Blocker
	Zone  *time.Location
}

func (p *Pipeline) zone() *time.Location {
	if p.Zone != nil {
		return p.Zone
	}
	return time.UTC
}

func (p *Pipeline) Run(ctx context.Context, in <-chan source.Line) error {
	parsers := map[string]parse.Parser{}
	volume := map[time.Time]map[string]int{}
	flush := time.NewTicker(15 * time.Second)
	defer flush.Stop()
	prune := time.NewTicker(6 * time.Hour)
	defer prune.Stop()

	saveVolume := func() {
		if len(volume) == 0 {
			return
		}
		if err := p.Store.AddVolume(context.WithoutCancel(ctx), volume); err != nil {
			p.Log.Warn("save volume", "err", err)
			return
		}
		volume = map[time.Time]map[string]int{}
	}
	defer saveVolume()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-flush.C:
			saveVolume()
		case <-prune.C:
			if err := p.Store.Prune(ctx, time.Now(), 90*24*time.Hour); err != nil {
				p.Log.Warn("prune", "err", err)
			}
		case l := <-in:
			linesRead.WithLabelValues(l.Source).Inc()
			parser := parsers[l.Source]
			if parser == nil {
				parser = parse.For(l.Source, p.Location)
				parsers[l.Source] = parser
			}
			ev, ok := parser(l.Text)
			if !ok {
				continue
			}
			eventsParsed.WithLabelValues(ev.Source, ev.Kind).Inc()
			lastEvent.WithLabelValues(ev.Source).Set(float64(ev.Time.Unix()))
			hour := ev.Time.Truncate(time.Hour)
			if volume[hour] == nil {
				volume[hour] = map[string]int{}
			}
			volume[hour][ev.Source]++
			if ev.IP.IsValid() && p.Self[ev.IP.Unmap()] {
				continue
			}

			for _, d := range p.Engine.Process(ev) {
				p.handle(ctx, d)
			}
		}
	}
}

func (p *Pipeline) handle(ctx context.Context, d engine.Detection) {
	detections.WithLabelValues(d.Rule.ID, d.Rule.Severity.String()).Inc()
	out, err := p.Store.Record(ctx, d, p.Geo.Country(d.IP))
	if err != nil {
		p.Log.Error("record detection", "rule", d.Rule.ID, "err", err)
		return
	}
	inc := out.Incident
	var dec block.Decision
	if p.Block != nil {
		if dec, err = p.Block.Consider(ctx, d, inc); err != nil {
			p.Log.Warn("block", "incident", inc.ID, "err", err)
		}
	}
	if inc.Severity < p.AlertAt || !out.Escalated {
		return
	}
	if p.Quiet > 0 && time.Since(d.Time) > p.Quiet {
		// Old news from the backfill: mark it so it isn't sent later either.
		_ = p.Store.MarkAlerted(ctx, inc.ID, inc.Severity)
		return
	}
	if err := p.Notify.Send(ctx, p.message(d, inc, dec)); err != nil {
		alertsSent.WithLabelValues("failed").Inc()
		p.Log.Warn("alert not sent", "incident", inc.ID, "err", err)
		return
	}
	alertsSent.WithLabelValues("sent").Inc()
	_ = p.Store.MarkAlerted(ctx, inc.ID, inc.Severity)
}

// message is the Telegram text. It goes only to the owner, so unlike the
// public page it shows the full address.
func (p *Pipeline) message(d engine.Detection, inc store.Incident, dec block.Decision) string {
	who := inc.Key
	if inc.Country != "" {
		who += " (" + inc.Country + ")"
	}
	msg := fmt.Sprintf("<b>[%s] %s</b>\n%s · %s\nfrom %s",
		html.EscapeString(inc.Severity.String()), html.EscapeString(d.Rule.Title),
		html.EscapeString(d.Rule.Attack.Technique), html.EscapeString(d.Rule.Attack.Tactic),
		html.EscapeString(who))
	if dec.Blocked {
		msg += "\nblocked until " + html.EscapeString(dec.Block.Until.In(p.zone()).Format("2 Jan 15:04"))
	}
	if p.PublicURL != "" {
		msg += fmt.Sprintf("\n%s/incidents/%d", p.PublicURL, inc.ID)
	}
	return msg
}
