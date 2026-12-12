// Kinga watches a Linux server's logs for attacks.
//
//	kinga                         run: read the logs, serve the dashboard
//	kinga replay -source auth F   run the rules over a saved log and print what fires
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/event"
	"github.com/weeserious/kinga/internal/geo"
	"github.com/weeserious/kinga/internal/notify"
	"github.com/weeserious/kinga/internal/pipeline"
	"github.com/weeserious/kinga/internal/replay"
	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/source"
	"github.com/weeserious/kinga/internal/store"
	"github.com/weeserious/kinga/internal/web"
	rulepack "github.com/weeserious/kinga/rules"
)

func main() {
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
	)
	flag.Parse()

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
		Quiet: 15 * time.Minute,
	}
	go func() {
		if err := p.Run(ctx, lines); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("pipeline stopped", "err", err)
			stop()
		}
	}()

	site := &web.Server{Store: st, Rules: rs, Log: log, Zone: showLoc, Repo: *repo}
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
