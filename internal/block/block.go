package block

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/rules"
	"github.com/weeserious/kinga/internal/store"
)

var (
	activeBlocks = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kinga_blocks_active", Help: "Addresses blocked right now.",
	})
	blockActions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "kinga_block_actions_total", Help: "Block changes, by action and result.",
	}, []string{"action", "result"})
)

func init() {
	prometheus.MustRegister(activeBlocks, blockActions)
}

var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

var reservedRanges = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

func DefaultAllow() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range append(append([]string{}, reservedRanges...), cloudflareRanges...) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func ParseAllow(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		if !strings.Contains(s, "/") {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("allow list: %w", err)
			}
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("allow list: %w", err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

type Blocker struct {
	Store  *store.Store
	Edge   Edge
	File   string
	At     rules.Severity
	First  time.Duration
	Repeat time.Duration
	Memory time.Duration
	Max    int
	Allow  []netip.Prefix
	Quiet  time.Duration
	Log    *slog.Logger
	Now    func() time.Time

	lastFile string
}

func (b *Blocker) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *Blocker) Allowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range b.Allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

type Decision struct {
	Blocked bool
	Block   store.Block
}

func (b *Blocker) Consider(ctx context.Context, d engine.Detection, inc store.Incident) (Decision, error) {
	if inc.Severity < b.At || inc.Private || d.Rule.Private || !d.IP.IsValid() {
		return Decision{}, nil
	}
	now := b.now()
	if b.Quiet > 0 && now.Sub(d.Time) > b.Quiet {
		return Decision{}, nil
	}
	ip := d.IP.Unmap()
	if b.Allowed(ip) {
		return Decision{}, nil
	}
	if _, ok, err := b.Store.ActiveBlock(ctx, ip.String(), now); err != nil || ok {
		return Decision{}, err
	}
	if b.Max > 0 {
		n, err := b.Store.ActiveBlockCount(ctx, now)
		if err != nil {
			return Decision{}, err
		}
		if n >= b.Max {
			blockActions.WithLabelValues("add", "over_limit").Inc()
			b.Log.Warn("block limit reached, not blocking", "limit", b.Max, "incident", inc.ID)
			return Decision{}, nil
		}
	}
	dur := b.First
	if b.Repeat > 0 {
		before, err := b.Store.BlockedBefore(ctx, ip.String(), now.Add(-b.Memory))
		if err != nil {
			return Decision{}, err
		}
		if before > 0 {
			dur = b.Repeat
		}
	}
	blk := store.Block{IP: ip.String(), IncidentID: inc.ID, RuleID: d.Rule.ID, At: now, Until: now.Add(dur)}
	id, err := b.Store.AddBlock(ctx, blk)
	if err != nil {
		return Decision{}, err
	}
	blk.ID = id
	blockActions.WithLabelValues("add", "recorded").Inc()
	b.Log.Info("blocked", "incident", inc.ID, "rule", d.Rule.ID, "for", dur.String())
	return Decision{Blocked: true, Block: blk}, nil
}

func (b *Blocker) Run(ctx context.Context, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := b.Sync(ctx); err != nil {
			b.Log.Warn("block sync", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (b *Blocker) Sync(ctx context.Context) error {
	now := b.now()
	if b.Edge != nil {
		gone, err := b.Store.BlocksToWithdraw(ctx, now, 50)
		if err != nil {
			return err
		}
		for _, blk := range gone {
			if err := b.Edge.Remove(ctx, blk.EdgeID); err != nil {
				blockActions.WithLabelValues("edge_remove", "failed").Inc()
				_ = b.Store.SetEdge(ctx, blk.ID, blk.EdgeID, err.Error())
				continue
			}
			blockActions.WithLabelValues("edge_remove", "ok").Inc()
			_ = b.Store.SetEdge(ctx, blk.ID, "", "")
		}
		fresh, err := b.Store.BlocksToPush(ctx, now, 50)
		if err != nil {
			return err
		}
		for _, blk := range fresh {
			ip, err := netip.ParseAddr(blk.IP)
			if err != nil {
				continue
			}
			note := fmt.Sprintf("kinga incident %d, %s, until %s", blk.IncidentID, blk.RuleID, blk.Until.UTC().Format(time.RFC3339))
			id, err := b.Edge.Add(ctx, ip, note)
			if err != nil {
				blockActions.WithLabelValues("edge_add", "failed").Inc()
				_ = b.Store.SetEdge(ctx, blk.ID, "", err.Error())
				continue
			}
			blockActions.WithLabelValues("edge_add", "ok").Inc()
			_ = b.Store.SetEdge(ctx, blk.ID, id, "")
		}
	}
	ips, err := b.Store.ActiveBlockedIPs(ctx, now)
	if err != nil {
		return err
	}
	activeBlocks.Set(float64(len(ips)))
	if b.File != "" {
		return b.writeFile(ips)
	}
	return nil
}

func (b *Blocker) writeFile(ips []string) error {
	var sb strings.Builder
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip); err == nil && !b.Allowed(a) {
			sb.WriteString(a.Unmap().String())
			sb.WriteByte('\n')
		}
	}
	content := sb.String()
	if content == b.lastFile {
		if _, err := os.Stat(b.File); err == nil {
			return nil
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(b.File), ".blocklist-*")
	if err != nil {
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), b.File); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	b.lastFile = content
	return nil
}
