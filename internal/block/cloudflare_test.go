package block

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestCloudflare(t *testing.T) {
	var got []string
	rules := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
			return
		}
		got = append(got, r.Method+" "+r.URL.Path)
		base := "/zones/zone1/firewall/access_rules/rules"
		switch {
		case r.Method == http.MethodPost && r.URL.Path == base:
			var body struct {
				Mode          string            `json:"mode"`
				Configuration map[string]string `json:"configuration"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			if body.Mode != "block" {
				t.Errorf("mode %q", body.Mode)
			}
			v := body.Configuration["value"]
			if _, ok := rules[v]; ok {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"success":false,"errors":[{"code":10009,"message":"duplicate"}]}`))
				return
			}
			want := "ip"
			if strings.Contains(v, ":") {
				want = "ip6"
			}
			if body.Configuration["target"] != want {
				t.Errorf("target %q for %s", body.Configuration["target"], v)
			}
			rules[v] = "id-" + v
			w.Write([]byte(`{"success":true,"result":{"id":"id-` + v + `"}}`))
		case r.Method == http.MethodGet && r.URL.Path == base:
			v := r.URL.Query().Get("configuration.value")
			if id, ok := rules[v]; ok {
				w.Write([]byte(`{"success":true,"result":[{"id":"` + id + `"}]}`))
				return
			}
			w.Write([]byte(`{"success":true,"result":[]}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, base+"/"):
			id := strings.TrimPrefix(r.URL.Path, base+"/")
			for v, have := range rules {
				if have == id {
					delete(rules, v)
					w.Write([]byte(`{"success":true,"result":{"id":"` + id + `"}}`))
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"success":false,"errors":[{"code":10001,"message":"not found"}]}`))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	cf := NewCloudflare("tok", "zone1")
	cf.BaseURL = srv.URL
	ctx := context.Background()

	id, err := cf.Add(ctx, netip.MustParseAddr("203.0.113.7"), "kinga")
	if err != nil || id != "id-203.0.113.7" {
		t.Fatalf("add: %q %v", id, err)
	}
	id, err = cf.Add(ctx, netip.MustParseAddr("203.0.113.7"), "kinga")
	if err != nil || id != "id-203.0.113.7" {
		t.Fatalf("a duplicate should return the rule that is already there: %q %v", id, err)
	}
	if id, err := cf.Add(ctx, netip.MustParseAddr("2001:db8::5"), "kinga"); err != nil || id != "id-2001:db8::5" {
		t.Fatalf("add v6: %q %v", id, err)
	}
	if err := cf.Remove(ctx, "id-203.0.113.7"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := cf.Remove(ctx, "id-203.0.113.7"); err != nil {
		t.Fatalf("removing a rule that is gone should be fine: %v", err)
	}

	bad := NewCloudflare("wrong", "zone1")
	bad.BaseURL = srv.URL
	_, err = bad.Add(ctx, netip.MustParseAddr("203.0.113.9"), "kinga")
	if err == nil || !strings.Contains(err.Error(), "Authentication error") {
		t.Fatalf("want the auth error, got %v", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Fatal("the token leaked into the error")
	}
}
