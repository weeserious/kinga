package block

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/store"
)

type fakeEdge struct {
	added   map[string]string
	removed []string
	fail    bool
	n       int
}

func (f *fakeEdge) Add(_ context.Context, ip netip.Addr, _ string) (string, error) {
	if f.fail {
		return "", errors.New("down")
	}
	f.n++
	id := "cf" + ip.String()
	f.added[id] = ip.String()
	return id, nil
}

func (f *fakeEdge) Remove(_ context.Context, id string) error {
	if f.fail {
		return errors.New("down")
	}
	delete(f.added, id)
	f.removed = append(f.removed, id)
	return nil
}

type fixture struct {
	t    *testing.T
	st   *store.Store
	b    *Blocker
	edge *fakeEdge
	now  time.Time
	high *rules.Rule
	low  *rules.Rule
	priv *rules.Rule
}

func newFixture(t *testing.T) *fixture {
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fixture{
		t: t, st: st, edge: &fakeEdge{added: map[string]string{}},
		now:  time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		high: &rules.Rule{ID: "web-sql-injection", Title: "SQL injection", Severity: rules.High},
		low:  &rules.Rule{ID: "port-scan", Title: "Port scan", Severity: rules.Low},
		priv: &rules.Rule{ID: "ssh-login-new-address", Title: "Login", Severity: rules.High, Private: true},
	}
	allow, _ := ParseAllow("198.51.100.0/24, 192.0.2.9")
	f.b = &Blocker{
		Store: st, Edge: f.edge, File: filepath.Join(t.TempDir(), "blocklist"), At: rules.High,
		First: 24 * time.Hour, Repeat: 7 * 24 * time.Hour, Memory: 30 * 24 * time.Hour, Max: 3,
		Allow: append(DefaultAllow(), allow...), Quiet: 15 * time.Minute,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return f.now },
	}
	return f
}

func (f *fixture) hit(r *rules.Rule, ip string) (Decision, store.Incident) {
	f.t.Helper()
	a := netip.MustParseAddr(ip)
	d := engine.Detection{Rule: r, Time: f.now, IP: a, Key: ip, Count: 1}
	out, err := f.st.Record(context.Background(), d, "")
	if err != nil {
		f.t.Fatal(err)
	}
	dec, err := f.b.Consider(context.Background(), d, out.Incident)
	if err != nil {
		f.t.Fatal(err)
	}
	return dec, out.Incident
}

func (f *fixture) sync() {
	f.t.Helper()
	if err := f.b.Sync(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) file() string {
	b, err := os.ReadFile(f.b.File)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func TestBlocksHighIncidents(t *testing.T) {
	f := newFixture(t)
	dec, inc := f.hit(f.high, "203.0.113.7")
	if !dec.Blocked {
		t.Fatal("a high incident should be blocked")
	}
	if dec.Block.IncidentID != inc.ID || !dec.Block.Until.Equal(f.now.Add(24*time.Hour)) {
		t.Fatalf("wrong block: %+v", dec.Block)
	}
	if dec, _ := f.hit(f.high, "203.0.113.7"); dec.Blocked {
		t.Fatal("an address already blocked should not get a second block")
	}
	f.sync()
	if f.edge.added["cf203.0.113.7"] != "203.0.113.7" {
		t.Fatalf("not sent to the edge: %+v", f.edge.added)
	}
	if got := f.file(); got != "203.0.113.7\n" {
		t.Fatalf("block file: %q", got)
	}
	f.sync()
	if f.edge.n != 1 {
		t.Fatalf("sent to the edge %d times, want 1", f.edge.n)
	}
}

func TestDoesNotBlock(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		rule *rules.Rule
		ip   string
	}{
		{"low severity", f.low, "203.0.113.20"},
		{"owner's own activity", f.priv, "203.0.113.21"},
		{"allow list range", f.high, "198.51.100.40"},
		{"allow list address", f.high, "192.0.2.9"},
		{"Cloudflare", f.high, "172.70.1.10"},
		{"Cloudflare v6", f.high, "2606:4700::1111"},
		{"private network", f.high, "10.42.0.15"},
		{"loopback", f.high, "127.0.0.1"},
	}
	for _, c := range cases {
		if dec, _ := f.hit(c.rule, c.ip); dec.Blocked {
			t.Errorf("%s: %s was blocked", c.name, c.ip)
		}
	}
	f.sync()
	if got := f.file(); got != "" {
		t.Fatalf("block file should be empty, got %q", got)
	}
}

func TestOldDetectionsAreNotBlocked(t *testing.T) {
	f := newFixture(t)
	a := netip.MustParseAddr("203.0.113.30")
	d := engine.Detection{Rule: f.high, Time: f.now.Add(-time.Hour), IP: a, Key: a.String(), Count: 1}
	out, err := f.st.Record(context.Background(), d, "")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := f.b.Consider(context.Background(), d, out.Incident)
	if err != nil || dec.Blocked {
		t.Fatalf("an hour-old detection from the backfill was blocked: %+v %v", dec, err)
	}
}

func TestExpiryAndRepeat(t *testing.T) {
	f := newFixture(t)
	f.hit(f.high, "203.0.113.7")
	f.sync()
	f.now = f.now.Add(25 * time.Hour)
	f.sync()
	if len(f.edge.removed) != 1 || len(f.edge.added) != 0 {
		t.Fatalf("expired block not removed from the edge: added %v removed %v", f.edge.added, f.edge.removed)
	}
	if got := f.file(); got != "" {
		t.Fatalf("expired address still in the file: %q", got)
	}
	f.now = f.now.Add(2 * time.Hour)
	dec, _ := f.hit(f.high, "203.0.113.7")
	if !dec.Blocked || !dec.Block.Until.Equal(f.now.Add(7*24*time.Hour)) {
		t.Fatalf("a repeat offender should get the long block: %+v", dec.Block)
	}
}

func TestLift(t *testing.T) {
	f := newFixture(t)
	f.hit(f.high, "203.0.113.7")
	f.hit(f.high, "203.0.113.8")
	f.sync()
	n, err := f.st.LiftBlocks(context.Background(), "203.0.113.7", f.now)
	if err != nil || n != 1 {
		t.Fatalf("lift: %d %v", n, err)
	}
	f.sync()
	if _, ok := f.edge.added["cf203.0.113.7"]; ok {
		t.Fatal("lifted block still at the edge")
	}
	if got := f.file(); got != "203.0.113.8\n" {
		t.Fatalf("block file after lift: %q", got)
	}
}

func TestLimit(t *testing.T) {
	f := newFixture(t)
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		if dec, _ := f.hit(f.high, ip); !dec.Blocked {
			t.Fatalf("%s not blocked", ip)
		}
	}
	if dec, _ := f.hit(f.high, "203.0.113.4"); dec.Blocked {
		t.Fatal("blocked past the limit")
	}
}

func TestEdgeFailureIsRetried(t *testing.T) {
	f := newFixture(t)
	f.edge.fail = true
	f.hit(f.high, "203.0.113.7")
	f.sync()
	if got := f.file(); got != "203.0.113.7\n" {
		t.Fatalf("the host block should not wait for the edge: %q", got)
	}
	blocks, _ := f.st.RecentBlocks(context.Background(), 5)
	if len(blocks) != 1 || blocks[0].EdgeErr == "" {
		t.Fatalf("edge error not recorded: %+v", blocks)
	}
	f.edge.fail = false
	f.sync()
	if f.edge.added["cf203.0.113.7"] == "" {
		t.Fatal("not retried after the edge came back")
	}
}

func TestParseAllow(t *testing.T) {
	got, err := ParseAllow("203.0.113.5, 2001:db8::/32 198.51.100.7/24")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"203.0.113.5/32", "2001:db8::/32", "198.51.100.0/24"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("%d: got %s want %s", i, got[i], want[i])
		}
	}
	if _, err := ParseAllow("not-an-ip"); err == nil {
		t.Fatal("bad entry accepted")
	}
}
