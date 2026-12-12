package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTelegramSends(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/botTOKEN/sendMessage" {
			t.Errorf("path = %s", r.URL.Path)
		}
		r.ParseForm()
		got = r.PostForm.Get("chat_id") + "|" + r.PostForm.Get("text")
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	tg := NewTelegram("TOKEN", "42")
	tg.BaseURL = srv.URL
	if err := tg.Send(context.Background(), "hello"); err != nil {
		t.Fatal(err)
	}
	if got != "42|hello" {
		t.Fatalf("sent %q", got)
	}
}

func TestTelegramBadTokenDoesNotRetryOrLeak(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(401)
		w.Write([]byte(`{"ok":false,"description":"Unauthorized"}`))
	}))
	defer srv.Close()

	tg := NewTelegram("SECRET", "42")
	tg.BaseURL = srv.URL
	err := tg.Send(context.Background(), "x")
	if err == nil || calls != 1 {
		t.Fatalf("err=%v calls=%d, want an error after one call", err, calls)
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Fatal("error message leaks the bot token")
	}
}
