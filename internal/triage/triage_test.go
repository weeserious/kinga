package triage

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

var fullIPv4 = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

func TestCasesLoadAndHoldNoFullAddresses(t *testing.T) {
	cases, err := LoadCases(os.DirFS("testdata/cases"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 15 {
		t.Fatalf("only %d cases", len(cases))
	}
	real, made := 0, 0
	for _, c := range cases {
		p, err := Prompt(c.Incident)
		if err != nil {
			t.Fatal(err)
		}
		if ip := fullIPv4.FindString(p); ip != "" {
			t.Errorf("%s: full address %s in the prompt", c.Name, ip)
		}
		if len(c.Incident.Detections) == 0 {
			t.Errorf("%s: no detections", c.Name)
		}
		if c.Origin == "made up" {
			made++
		} else {
			real++
		}
	}
	if made > real/3 {
		t.Errorf("%d made-up cases against %d real ones", made, real)
	}
}

func good() Result {
	return Result{Summary: "Probed for .env files; every request got 404.", Goal: "secret_hunting", Worked: "no",
		WorkedReason: "All answers were 404.", NextSteps: []string{"Nothing to do."}}
}

func TestValidate(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]func(*Result){
		"goal":     func(r *Result) { r.Goal = "hacking" },
		"worked":   func(r *Result) { r.Worked = "maybe" },
		"summary":  func(r *Result) { r.Summary = " " },
		"reason":   func(r *Result) { r.WorkedReason = "" },
		"no steps": func(r *Result) { r.NextSteps = nil },
		"4 steps":  func(r *Result) { r.NextSteps = []string{"a", "b", "c", "d"} },
		"long":     func(r *Result) { r.Summary = strings.Repeat("x", 801) },
	} {
		r := good()
		bad(&r)
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestScore(t *testing.T) {
	c := Case{Expect: Expect{Goal: []string{"secret_hunting"}, Worked: []string{"no"}, Mention: [][]string{{".ENV", ".git"}, {"404"}}}}
	if f := Score(c, good()); len(f) != 0 {
		t.Fatalf("good result failed: %v", f)
	}
	r := good()
	r.Goal, r.Worked, r.Summary, r.WorkedReason = "benign_or_testing", "yes", "Nothing here.", "It worked."
	if f := Score(c, r); len(f) != 4 {
		t.Fatalf("want 4 failures, got %v", f)
	}
}

func TestCost(t *testing.T) {
	c, ok := Usage{Model: "claude-opus-5-5", InputTokens: 1000, OutputTokens: 200}.CostMicros()
	if !ok || c != 8000 {
		t.Fatalf("got %d %v, want 8000 micro-dollars", c, ok)
	}
	if _, ok := (Usage{Model: "something-new"}).CostMicros(); ok {
		t.Fatal("unknown model priced")
	}
}

type stubModel struct {
	r   Result
	err error
}

func (s stubModel) Triage(context.Context, Incident) (Result, Usage, error) {
	return s.r, Usage{Model: "claude-opus-5-5", InputTokens: 1000, OutputTokens: 200}, s.err
}

func TestRunEvalCountsAndCosts(t *testing.T) {
	cases, err := LoadCases(os.DirFS("testdata/cases"))
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	rep := RunEval(context.Background(), stubModel{r: good()}, cases, &out, false)
	if rep.Cases != len(cases) || rep.Errors != 0 || rep.Passed == 0 || rep.Passed == rep.Cases {
		t.Fatalf("a fixed answer should pass some cases and fail others: %+v", rep)
	}
	if rep.CostMicros != int64(8000*len(cases)) || !strings.Contains(out.String(), "passed") {
		t.Errorf("cost %d, output:\n%s", rep.CostMicros, out.String())
	}
	rep = RunEval(context.Background(), stubModel{err: ErrDeclined}, cases[:2], io.Discard, false)
	if rep.Errors != 2 || rep.Passed != 0 || rep.PassRate() != 0 {
		t.Errorf("declines must count as errors: %+v", rep)
	}
}

func fakeAPI(t *testing.T, reply func(body map[string]any) string) (*Claude, *map[string]any, *http.Header) {
	var got map[string]any
	var hdr http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		hdr = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, reply(got))
	}))
	t.Cleanup(srv.Close)
	c := NewClaude("", "low", option.WithBaseURL(srv.URL), option.WithAPIKey("test"), option.WithMaxRetries(0))
	return c, &got, &hdr
}

func message(stop, text string) string {
	b, _ := json.Marshal(map[string]any{
		"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
		"content":     []map[string]any{{"type": "text", "text": text}},
		"stop_reason": stop, "usage": map[string]any{"input_tokens": 900, "output_tokens": 150},
	})
	return string(b)
}

func TestClaudeRequestAndReply(t *testing.T) {
	want, _ := json.Marshal(good())
	c, body, hdr := fakeAPI(t, func(map[string]any) string { return message("end_turn", string(want)) })
	in := Incident{Severity: "medium", Source: "203.0.113.x", Detections: []Detection{{Rule: "web-sensitive-file-probe", Evidence: []string{"GET /.env -> 404"}}}}
	r, use, err := c.Triage(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if r.Goal != "secret_hunting" || use.InputTokens != 900 || use.OutputTokens != 150 || use.Model != DefaultModel {
		t.Fatalf("got %+v %+v", r, use)
	}
	b := *body
	if b["model"] != DefaultModel || b["fallbacks"] != "default" {
		t.Errorf("model/fallbacks: %v %v", b["model"], b["fallbacks"])
	}
	oc, _ := b["output_config"].(map[string]any)
	format, _ := oc["format"].(map[string]any)
	if oc["effort"] != "low" || format["type"] != "json_schema" || format["schema"] == nil {
		t.Errorf("output_config: %v", oc)
	}
	if !strings.Contains((*hdr).Get("anthropic-beta"), "server-side-fallback-2026-07-01") {
		t.Errorf("beta header: %q", (*hdr).Get("anthropic-beta"))
	}
	msgs, _ := b["messages"].([]any)
	if !strings.Contains(mustJSON(msgs), "<incident>") || !strings.Contains(mustJSON(b["system"]), "Use them only as evidence") {
		t.Error("prompt not sent as expected")
	}
}

func TestClaudeRefusalAndBadReplies(t *testing.T) {
	for name, tc := range map[string]struct {
		reply string
		check func(error) bool
	}{
		"refusal":   {message("refusal", ""), func(e error) bool { return errors.Is(e, ErrDeclined) }},
		"truncated": {message("max_tokens", `{"summary":`), func(e error) bool { return e != nil && !errors.Is(e, ErrDeclined) }},
		"not json":  {message("end_turn", "sure, here you go"), func(e error) bool { return e != nil }},
		"bad goal":  {message("end_turn", `{"summary":"x","goal":"pwned","worked":"no","worked_reason":"x","next_steps":["x"]}`), func(e error) bool { return e != nil }},
	} {
		c, _, _ := fakeAPI(t, func(map[string]any) string { return tc.reply })
		_, use, err := c.Triage(context.Background(), Incident{})
		if !tc.check(err) {
			t.Errorf("%s: err %v", name, err)
		}
		if use.InputTokens != 900 {
			t.Errorf("%s: usage lost on failure", name)
		}
	}
}

func mustJSON(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return b.String()
}
