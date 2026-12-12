package source

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// PodLogs follows the logs of every pod matching a label, through the
// Kubernetes API, using the pod's own service account. That needs only
// "list pods" and "get pods/log" in one namespace, not a node-wide log
// mount. New pods (Traefik restarting) are picked up within a few seconds.
//
// The checkpoint is the time of the last line read, so a restart carries on
// from there rather than re-reading the pod's whole log.
type PodLogs struct {
	Source    string
	Namespace string
	Selector  string // app.kubernetes.io/name=traefik
	Container string
	Log       *slog.Logger
	Marks     Checkpoints

	// Set in tests; in a pod they come from the environment.
	APIServer string
	Client    *http.Client
	Token     func() (string, error)
}

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

func (p *PodLogs) setup() error {
	if p.APIServer == "" {
		host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if host == "" {
			return fmt.Errorf("not running in Kubernetes")
		}
		p.APIServer = "https://" + net.JoinHostPort(host, port)
	}
	if p.Client == nil {
		ca, err := os.ReadFile(saDir + "/ca.crt")
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(ca)
		p.Client = &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		}}
	}
	if p.Token == nil {
		// Read on every request: the projected token is rotated about hourly.
		p.Token = func() (string, error) {
			b, err := os.ReadFile(saDir + "/token")
			return strings.TrimSpace(string(b)), err
		}
	}
	return nil
}

func (p *PodLogs) get(ctx context.Context, path string) (*http.Response, error) {
	tok, err := p.Token()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.APIServer+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", path, resp.Status)
	}
	return resp, nil
}

func (p *PodLogs) Run(ctx context.Context, out chan<- Line) error {
	if err := p.setup(); err != nil {
		return err
	}
	var (
		mu      sync.Mutex
		running = map[string]bool{}
		newest  time.Time
	)
	if _, ns, ok := p.Marks.Checkpoint(p.Source); ok {
		newest = time.Unix(0, ns)
	}
	note := func(t time.Time) {
		mu.Lock()
		if t.After(newest) {
			newest = t
		}
		mu.Unlock()
	}

	saveTicker := time.NewTicker(5 * time.Second)
	defer saveTicker.Stop()
	listTicker := time.NewTicker(5 * time.Second)
	defer listTicker.Stop()

	for {
		pods, err := p.pods(ctx)
		if err != nil {
			p.Log.Warn("list pods", "source", p.Source, "err", err)
		}
		for _, pod := range pods {
			mu.Lock()
			busy := running[pod]
			if !busy {
				running[pod] = true
			}
			since := newest
			mu.Unlock()
			if busy {
				continue
			}
			go func(pod string, since time.Time) {
				defer func() { mu.Lock(); delete(running, pod); mu.Unlock() }()
				if err := p.follow(ctx, pod, since, out, note); err != nil && ctx.Err() == nil {
					p.Log.Warn("follow", "source", p.Source, "pod", pod, "err", err)
				}
			}(pod, since)
		}

		select {
		case <-ctx.Done():
			mu.Lock()
			_ = p.Marks.SaveCheckpoint(p.Source, 0, newest.UnixNano())
			mu.Unlock()
			return ctx.Err()
		case <-saveTicker.C:
			mu.Lock()
			if !newest.IsZero() {
				_ = p.Marks.SaveCheckpoint(p.Source, 0, newest.UnixNano())
			}
			mu.Unlock()
		case <-listTicker.C:
		}
	}
}

func (p *PodLogs) pods(ctx context.Context) ([]string, error) {
	q := url.Values{"labelSelector": {p.Selector}, "fieldSelector": {"status.phase=Running"}}
	resp, err := p.get(ctx, "/api/v1/namespaces/"+p.Namespace+"/pods?"+q.Encode())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, err
	}
	var names []string
	for _, it := range list.Items {
		names = append(names, it.Metadata.Name)
	}
	return names, nil
}

// follow streams one pod's log until it ends. Lines come with the
// kubelet's timestamp prefix, which is how the checkpoint is kept.
func (p *PodLogs) follow(ctx context.Context, pod string, since time.Time, out chan<- Line, note func(time.Time)) error {
	q := url.Values{"follow": {"true"}, "timestamps": {"true"}}
	if p.Container != "" {
		q.Set("container", p.Container)
	}
	if since.IsZero() {
		q.Set("sinceSeconds", "3600") // first run: the last hour
	} else {
		q.Set("sinceTime", since.Add(time.Second).UTC().Format(time.RFC3339))
	}
	resp, err := p.get(ctx, "/api/v1/namespaces/"+p.Namespace+"/pods/"+pod+"/log?"+q.Encode())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		stamp, text, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			note(t)
		}
		select {
		case out <- Line{Source: p.Source, Text: text}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return sc.Err()
}
