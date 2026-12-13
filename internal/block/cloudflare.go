package block

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

type Edge interface {
	Add(ctx context.Context, ip netip.Addr, note string) (string, error)
	Remove(ctx context.Context, id string) error
}

type Cloudflare struct {
	Token   string
	Zone    string
	Client  *http.Client
	BaseURL string
}

func NewCloudflare(token, zone string) *Cloudflare {
	return &Cloudflare{
		Token:   token,
		Zone:    zone,
		Client:  &http.Client{Timeout: 15 * time.Second},
		BaseURL: "https://api.cloudflare.com/client/v4",
	}
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfRule struct {
	ID string `json:"id"`
}

type cfReply struct {
	Success bool            `json:"success"`
	Errors  []cfError       `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

var errNotFound = errors.New("cloudflare: not found")

func target(ip netip.Addr) string {
	if ip.Unmap().Is4() {
		return "ip"
	}
	return "ip6"
}

func (c *Cloudflare) rulesURL() string {
	return fmt.Sprintf("%s/zones/%s/firewall/access_rules/rules", c.BaseURL, url.PathEscape(c.Zone))
}

func (c *Cloudflare) Add(ctx context.Context, ip netip.Addr, note string) (string, error) {
	ip = ip.Unmap()
	body, _ := json.Marshal(map[string]any{
		"mode":          "block",
		"configuration": map[string]string{"target": target(ip), "value": ip.String()},
		"notes":         note,
	})
	var r cfRule
	err := c.do(ctx, http.MethodPost, c.rulesURL(), body, &r)
	if err == nil && r.ID != "" {
		return r.ID, nil
	}
	if id, ferr := c.find(ctx, ip); ferr == nil && id != "" {
		return id, nil
	}
	if err == nil {
		err = errors.New("cloudflare: no rule id in reply")
	}
	return "", err
}

func (c *Cloudflare) find(ctx context.Context, ip netip.Addr) (string, error) {
	q := url.Values{
		"configuration.target": {target(ip)},
		"configuration.value":  {ip.String()},
		"mode":                 {"block"},
	}
	var rs []cfRule
	if err := c.do(ctx, http.MethodGet, c.rulesURL()+"?"+q.Encode(), nil, &rs); err != nil {
		return "", err
	}
	if len(rs) == 0 {
		return "", errNotFound
	}
	return rs[0].ID, nil
}

func (c *Cloudflare) Remove(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, c.rulesURL()+"/"+url.PathEscape(id), nil, nil)
	if errors.Is(err, errNotFound) {
		return nil
	}
	return err
}

func (c *Cloudflare) do(ctx context.Context, method, u string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare: request failed")
	}
	defer resp.Body.Close()
	var rep cfReply
	_ = json.NewDecoder(resp.Body).Decode(&rep)
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if !rep.Success {
		msg := http.StatusText(resp.StatusCode)
		if len(rep.Errors) > 0 {
			msg = fmt.Sprintf("%d %s", rep.Errors[0].Code, rep.Errors[0].Message)
		}
		return fmt.Errorf("cloudflare: %d %s", resp.StatusCode, msg)
	}
	if out != nil && len(rep.Result) > 0 {
		return json.Unmarshal(rep.Result, out)
	}
	return nil
}
