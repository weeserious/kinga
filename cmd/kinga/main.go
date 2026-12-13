// Kinga watches a Linux server's logs for attacks.
//
//	kinga                         run: read the logs, serve the dashboard
//	kinga replay -source auth F   run the rules over a saved log and print what fires
//	kinga blocks                  list blocks
//	kinga unblock ADDRESS         lift the blocks on an address
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/weeserious/kinga/internal/block"
	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/event"
	"github.com/weeserious/kinga/internal/geo"
	"github.com/weeserious/kinga/internal/notify"
	"github.com/weeserious/kinga/internal/pipeline"
	"github.com/weeserious/kinga/internal/replay"
	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/source"
	"github.com/weeserious/kinga/internal/store"
	"github.com/weeserious/kinga/internal/triage"
	"github.com/weeserious/kinga/internal/web"
	rulepack "github.com/weeserious/kinga/rules"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "triage-eval" {
		if err := triageEvalCmd(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "kinga triage-eval:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "blocks" || os.Args[1] == "unblock") {
		if err := blocksCmd(os.Args[1], os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "kinga "+os.Args[1]+":", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "replay" {
		if err := replayCmd(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "kinga replay:", err)
			os.Exit(1)
		}
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("stopped", "err", err)
		os.Exit(1)
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func run(log *slog.Logger) error {
	var (
		addr      = flag.String("addr", env("ADDR", ":8080"), "listen address")
		dbPath    = flag.String("db", env("KINGA_DB", "kinga.db"), "SQLite file")
		authLog   = flag.String("auth", env("KINGA_AUTH_LOG", ""), "auth.log path (empty: off)")
		ufwLog    = flag.String("ufw", env("KINGA_UFW_LOG", ""), "ufw.log path (empty: off)")
		f2bLog    = flag.String("fail2ban", env("KINGA_FAIL2BAN_LOG", ""), "fail2ban.log path (empty: off)")
		traefik   = flag.String("traefik", env("KINGA_TRAEFIK", ""), "namespace/label-selector of Traefik pods to read access logs from (empty: off)")
		geoPath   = flag.String("geoip", env("KINGA_GEOIP", ""), "DB-IP country .mmdb (empty: no countries)")
		serverTZ  = flag.String("server-tz", env("KINGA_SERVER_TZ", "UTC"), "server time zone, for fail2ban's local times")
		showTZ    = flag.String("display-tz", env("KINGA_DISPLAY_TZ", "Africa/Nairobi"), "time zone for the dashboard")
		alertAt   = flag.String("alert-at", env("KINGA_ALERT_AT", "high"), "lowest severity that sends an alert")
		publicURL = flag.String("public-url", env("KINGA_PUBLIC_URL", ""), "dashboard address, for links in alerts")
		repo      = flag.String("repo", env("KINGA_REPO", "https://github.com/weeserious/kinga"), "link to the code")
		triageOn  = flag.Bool("triage", env("KINGA_TRIAGE", "") == "on", "write AI summaries of settled incidents (needs ANTHROPIC_API_KEY)")
		triageMod = flag.String("triage-model", env("KINGA_TRIAGE_MODEL", triage.DefaultModel), "model for summaries")
		triageEff = flag.String("triage-effort", env("KINGA_TRIAGE_EFFORT", "medium"), "effort for summaries: low, medium, high")
		triageMin = flag.String("triage-min", env("KINGA_TRIAGE_MIN", "medium"), "lowest severity that gets a summary")
		triageDay = flag.Int("triage-per-day", envInt("KINGA_TRIAGE_PER_DAY", 40), "most summaries in any 24 hours")
		selfList  = flag.String("self", env("KINGA_SELF_IPS", ""), "the server's own addresses, comma separated; their traffic is ignored")
		blockOn   = flag.Bool("block", env("KINGA_BLOCK", "") == "on", "block the source of serious incidents")
		blockAt   = flag.String("block-at", env("KINGA_BLOCK_AT", "high"), "lowest incident severity that is blocked")
		blockFor  = flag.Duration("block-for", envDuration("KINGA_BLOCK_FOR", 24*time.Hour), "how long a first block lasts")
		blockRep  = flag.Duration("block-repeat", envDuration("KINGA_BLOCK_REPEAT", 7*24*time.Hour), "how long a block lasts for an address blocked in the last 30 days")
		blockMax  = flag.Int("block-max", envInt("KINGA_BLOCK_MAX", 2000), "most addresses blocked at once")
		blockFile = flag.String("block-file", env("KINGA_BLOCK_FILE", ""), "file the host reads blocked addresses from (empty: off)")
		blockOK   = flag.String("block-allow", env("KINGA_BLOCK_ALLOW", ""), "addresses and ranges never blocked, comma separated")
	)
	flag.Parse()
	self, err := parseSelf(*selfList)
	if err != nil {
		return err
	}

	srvLoc, err := time.LoadLocation(*serverTZ)
	if err != nil {
		return err
	}
	showLoc, err := time.LoadLocation(*showTZ)
	if err != nil {
		return err
	}
	minSev, err := rules.ParseSeverity(*alertAt)
	if err != nil {
		return err
	}
	rs, err := rules.Load(rulepack.FS)
	if err != nil {
		return err
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	for ip := range self {
		n, err := st.ForgetSource(context.Background(), ip.String())
		if err != nil {
			return err
		}
		if n > 0 {
			log.Info("removed incidents from the server's own address", "count", n)
		}
	}
	countries, err := geo.Open(*geoPath)
	if err != nil {
		log.Warn("no country lookups", "err", err)
	}

	var notifier notify.Notifier = notify.Log{Logger: log}
	if tok, chat := os.Getenv("TELEGRAM_TOKEN"), os.Getenv("TELEGRAM_CHAT_ID"); tok != "" && chat != "" {
		notifier = notify.NewTelegram(tok, chat)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	lines := make(chan source.Line, 4096)
	start := func(name string, run func(context.Context, chan<- source.Line) error) {
		go func() {
			for ctx.Err() == nil {
				if err := run(ctx, lines); err != nil && ctx.Err() == nil {
					log.Warn("source stopped, restarting", "source", name, "err", err)
					time.Sleep(5 * time.Second)
				}
			}
		}()
	}
	for _, f := range []struct{ src, path string }{
		{event.SourceAuth, *authLog}, {event.SourceFirewall, *ufwLog}, {event.SourceFail2ban, *f2bLog},
	} {
		if f.path == "" {
			continue
		}
		fs := &source.File{Source: f.src, Path: f.path, Log: log, Marks: st}
		start(f.src, fs.Run)
	}
	if *traefik != "" {
		ns, sel, ok := strings.Cut(*traefik, "/")
		if !ok {
			return fmt.Errorf("-traefik wants namespace/selector, got %q", *traefik)
		}
		pl := &source.PodLogs{Source: event.SourceWeb, Namespace: ns, Selector: sel, Log: log, Marks: st}
		start(event.SourceWeb, pl.Run)
	}

	p := &pipeline.Pipeline{
		Engine: engine.New(rs, store.Seen{S: st}), Store: st, Geo: countries, Notify: notifier,
		Log: log, Location: srvLoc, AlertAt: minSev, PublicURL: strings.TrimRight(*publicURL, "/"),
		Quiet: 15 * time.Minute, Self: self, Zone: showLoc,
	}
	if *blockOn {
		bl, err := newBlocker(st, log, self, *blockAt, *blockFor, *blockRep, *blockMax, *blockFile, *blockOK)
		if err != nil {
			return err
		}
		p.Block = bl
		go func() {
			if err := bl.Run(ctx, 30*time.Second); err != nil && !errors.Is(err, context.Canceled) {
				log.Error("blocking stopped", "err", err)
			}
		}()
	}
	go func() {
		if err := p.Run(ctx, lines); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("pipeline stopped", "err", err)
			stop()
		}
	}()

	if *triageOn && os.Getenv("ANTHROPIC_API_KEY") == "" {
		log.Warn("triage asked for but ANTHROPIC_API_KEY is not set; summaries are off")
	} else if *triageOn {
		minTriage, err := rules.ParseSeverity(*triageMin)
		if err != nil {
			return err
		}
		byID := map[string]*rules.Rule{}
		for _, r := range rs {
			byID[r.ID] = r
		}
		tw := &triage.Worker{
			Store: st, Model: triage.NewClaude(*triageMod, *triageEff), Rules: byID,
			Mask: web.Evidence, MaskIP: web.MaskIP, Zone: showLoc, Log: log,
			Notify: notifier, AlertAt: minSev, PublicURL: strings.TrimRight(*publicURL, "/"),
			MinSeverity: minTriage, PerDay: *triageDay,
		}
		go func() {
			if err := tw.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				log.Error("triage stopped", "err", err)
			}
		}()
		log.Info("triage on", "model", *triageMod, "effort", *triageEff, "min", *triageMin, "per_day", *triageDay)
	}

	site := &web.Server{Store: st, Rules: rs, Log: log, Zone: showLoc, Repo: *repo, Blocking: *blockOn}
	h, err := site.Handler()
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("kinga running", "addr", *addr, "rules", len(rs))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return ctx.Err()
}

func parseSelf(list string) (map[netip.Addr]bool, error) {
	out := map[netip.Addr]bool{}
	for _, s := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("-self: %w", err)
		}
		out[a.Unmap()] = true
	}
	return out, nil
}

func newBlocker(st *store.Store, log *slog.Logger, self map[netip.Addr]bool, at string, first, repeat time.Duration,
	max int, file, allowList string) (*block.Blocker, error) {
	sev, err := rules.ParseSeverity(at)
	if err != nil {
		return nil, err
	}
	if sev < rules.Medium {
		return nil, fmt.Errorf("-block-at %s would block too much; use medium or above", at)
	}
	allow, err := block.ParseAllow(allowList)
	if err != nil {
		return nil, err
	}
	allow = append(allow, block.DefaultAllow()...)
	for a := range self {
		allow = append(allow, netip.PrefixFrom(a, a.BitLen()))
	}
	b := &block.Blocker{
		Store: st, File: file, At: sev, First: first, Repeat: repeat, Memory: 30 * 24 * time.Hour,
		Max: max, Allow: allow, Quiet: 15 * time.Minute, Log: log,
	}
	tok, zone := os.Getenv("CLOUDFLARE_API_TOKEN"), os.Getenv("CLOUDFLARE_ZONE_ID")
	if tok != "" && zone != "" {
		b.Edge = block.NewCloudflare(tok, zone)
	}
	log.Info("blocking on", "at", sev.String(), "for", first.String(), "repeat", repeat.String(),
		"cloudflare", b.Edge != nil, "host_file", file != "", "allow_entries", len(allow))
	if b.Edge == nil && file == "" {
		log.Warn("blocking has nowhere to send blocks: set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID, or -block-file; blocks are only recorded")
	}
	return b, nil
}

func blocksCmd(name string, args []string, out io.Writer) error {
	fl := flag.NewFlagSet(name, flag.ContinueOnError)
	dbPath := fl.String("db", env("KINGA_DB", "kinga.db"), "SQLite file")
	if err := fl.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx, now := context.Background(), time.Now()
	if name == "unblock" {
		if fl.NArg() != 1 {
			return fmt.Errorf("give one address")
		}
		a, err := netip.ParseAddr(fl.Arg(0))
		if err != nil {
			return err
		}
		n, err := st.LiftBlocks(ctx, a.Unmap().String(), now)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "lifted %d block(s) on %s; the server applies it within a minute\n", n, a.Unmap())
		return nil
	}
	bs, err := st.RecentBlocks(ctx, 200)
	if err != nil {
		return err
	}
	for _, b := range bs {
		state := "active"
		switch {
		case !b.Lifted.IsZero():
			state = "lifted"
		case !b.Until.After(now):
			state = "expired"
		}
		edge := "-"
		if b.EdgeID != "" {
			edge = "cloudflare"
		} else if b.EdgeErr != "" {
			edge = "error: " + b.EdgeErr
		}
		fmt.Fprintf(out, "%-40s %-8s until %s  incident %-6d %-28s %s\n", b.IP, state,
			b.Until.UTC().Format("2006-01-02 15:04"), b.IncidentID, b.RuleID, edge)
	}
	return nil
}

func envDuration(k string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func triageEvalCmd(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("triage-eval", flag.ContinueOnError)
	dir := fl.String("cases", "internal/triage/testdata/cases", "folder of case files")
	model := fl.String("model", triage.DefaultModel, "model to test")
	effort := fl.String("effort", "medium", "effort: low, medium, high")
	only := fl.String("only", "", "run only cases whose name contains this")
	min := fl.Float64("min", 0.9, "lowest pass rate that counts as passing")
	verbose := fl.Bool("v", false, "print every summary, not only failures")
	if err := fl.Parse(args); err != nil {
		return err
	}
	cases, err := triage.LoadCases(os.DirFS(*dir))
	if err != nil {
		return err
	}
	if *only != "" {
		cases = slices.DeleteFunc(cases, func(c triage.Case) bool { return !strings.Contains(c.Name, *only) })
	}
	if len(cases) == 0 {
		return fmt.Errorf("no cases in %s", *dir)
	}
	fmt.Fprintf(out, "%d cases, %s at %s effort\n\n", len(cases), *model, *effort)
	rep := triage.RunEval(context.Background(), triage.NewClaude(*model, *effort), cases, out, *verbose)
	if rep.PassRate() < *min {
		return fmt.Errorf("pass rate %.0f%% is below %.0f%%", 100*rep.PassRate(), 100**min)
	}
	return nil
}

func replayCmd(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("replay", flag.ContinueOnError)
	src := fl.String("source", "", "auth, firewall, fail2ban or web (default: the file's # source: line)")
	tz := fl.String("server-tz", "UTC", "server time zone, for fail2ban")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() == 0 {
		return fmt.Errorf("give one or more log files")
	}
	loc, err := time.LoadLocation(*tz)
	if err != nil {
		return err
	}
	rs, err := rules.Load(rulepack.FS)
	if err != nil {
		return err
	}
	for _, path := range fl.Args() {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		res, err := replay.Run(f, *src, rs, loc)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintf(out, "%s: %d lines, %d understood, %d detections\n", path, res.Lines, res.Parsed, len(res.Detections))
		byRule := map[string]int{}
		for _, d := range res.Detections {
			byRule[d.Rule.ID]++
		}
		for _, r := range rs {
			if n := byRule[r.ID]; n > 0 {
				fmt.Fprintf(out, "  %-28s %-9s %-10s %d\n", r.ID, r.Severity, r.Attack.Technique, n)
			}
		}
	}
	return nil
}
