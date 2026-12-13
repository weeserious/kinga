package pipeline

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weeserious/kinga/internal/block"
	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/notify"
	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/source"
	"github.com/weeserious/kinga/internal/store"
	rulepack "github.com/weeserious/kinga/rules"
)

func webLine(from string) string {
	return `{"ClientHost":"172.70.1.10","request_Cf-Connecting-Ip":"` + from + `","RequestHost":"app.example.org",` +
		`"RequestMethod":"GET","RequestPath":"/.env","DownstreamStatus":404,"StartUTC":"` +
		time.Now().UTC().Format(time.RFC3339Nano) + `","request_User-Agent":"x"}`
}

func TestOwnAddressIsIgnored(t *testing.T) {
	rs, err := rules.Load(rulepack.FS)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := &Pipeline{Engine: engine.New(rs, store.Seen{S: st}), Store: st, Notify: notify.Log{Logger: log}, Log: log,
		Location: time.UTC, AlertAt: rules.Critical, Self: map[netip.Addr]bool{netip.MustParseAddr("192.0.2.1"): true}}

	in := make(chan source.Line, 2)
	in <- source.Line{Source: "web", Text: webLine("192.0.2.1")}
	in <- source.Line{Source: "web", Text: webLine("203.0.113.7")}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- p.Run(ctx, in) }()
	deadline := time.Now().Add(5 * time.Second)
	var rows []store.IncidentRow
	for time.Now().Before(deadline) {
		rows, _ = st.Incidents(context.Background(), 10)
		if len(rows) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	rows, _ = st.Incidents(context.Background(), 10)
	if len(rows) != 1 || rows[0].IP != "203.0.113.7" {
		t.Fatalf("want one incident from 203.0.113.7, got %+v", rows)
	}

	record := func(ip string) {
		a := netip.MustParseAddr(ip)
		if _, err := st.Record(context.Background(), engine.Detection{Rule: rs[0], Time: time.Now(), IP: a, Key: ip, Count: 1}, ""); err != nil {
			t.Fatal(err)
		}
	}
	record("192.0.2.1")
	if n, err := st.ForgetSource(context.Background(), "192.0.2.1"); err != nil || n != 1 {
		t.Fatalf("forget: %d %v", n, err)
	}
	if rows, _ = st.Incidents(context.Background(), 10); len(rows) != 1 {
		t.Fatalf("forget removed the wrong incidents: %+v", rows)
	}
}

type capture struct {
	mu   sync.Mutex
	sent []string
}

func (c *capture) Send(_ context.Context, text string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, text)
	return nil
}

func (c *capture) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string{}, c.sent...)
}

func TestSeriousAttackIsBlocked(t *testing.T) {
	rs, err := rules.Load(rulepack.FS)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	bl := &block.Blocker{Store: st, File: filepath.Join(dir, "blocklist"), At: rules.High, First: 24 * time.Hour,
		Allow: block.DefaultAllow(), Quiet: 15 * time.Minute, Log: log}
	out := &capture{}
	p := &Pipeline{Engine: engine.New(rs, store.Seen{S: st}), Store: st, Notify: out, Log: log,
		Location: time.UTC, AlertAt: rules.High, Quiet: 15 * time.Minute, Block: bl}

	sqli := `{"ClientHost":"172.70.1.10","request_Cf-Connecting-Ip":"203.0.113.50","RequestHost":"app.example.org",` +
		`"RequestMethod":"GET","RequestPath":"/products?id=1 UNION SELECT username,password FROM users","DownstreamStatus":500,` +
		`"StartUTC":"` + time.Now().UTC().Format(time.RFC3339Nano) + `","request_User-Agent":"x"}`
	in := make(chan source.Line, 2)
	in <- source.Line{Source: "web", Text: sqli}
	in <- source.Line{Source: "web", Text: webLine("203.0.113.60")}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- p.Run(ctx, in) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(out.all()) == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	sent := out.all()
	if len(sent) != 1 || !strings.Contains(sent[0], "blocked until") || !strings.Contains(sent[0], "203.0.113.50") {
		t.Fatalf("want one alert that says the address was blocked, got %q", sent)
	}
	if err := bl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(bl.File)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "203.0.113.50\n" {
		t.Fatalf("only the SQL injection source should be blocked, file has %q", b)
	}
}
