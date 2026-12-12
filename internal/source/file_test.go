package source

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type memMarks map[string][2]int64

func (m memMarks) Checkpoint(s string) (int64, int64, bool)  { v, ok := m[s]; return v[0], v[1], ok }
func (m memMarks) SaveCheckpoint(s string, i, p int64) error { m[s] = [2]int64{i, p}; return nil }

func collect(t *testing.T, out <-chan Line, n int) []string {
	t.Helper()
	var got []string
	deadline := time.After(5 * time.Second)
	for len(got) < n {
		select {
		case l := <-out:
			got = append(got, l.Text)
		case <-deadline:
			t.Fatalf("got %d lines %q, want %d", len(got), got, n)
		}
	}
	return got
}

func TestFileFollowsRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	os.WriteFile(path, []byte("one\ntwo\n"), 0o644)

	marks := memMarks{}
	f := &File{Source: "auth", Path: path, Poll: 20 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Marks: marks}
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan Line, 100)
	done := make(chan struct{})
	go func() { f.Run(ctx, out); close(done) }()

	if got := collect(t, out, 2); got[0] != "one" || got[1] != "two" {
		t.Fatalf("got %q", got)
	}

	// A line written in two halves comes out whole.
	fh, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	fh.WriteString("thr")
	time.Sleep(60 * time.Millisecond)
	fh.WriteString("ee\nlast-before-rotate\n")
	fh.Close()
	if got := collect(t, out, 2); got[0] != "three" || got[1] != "last-before-rotate" {
		t.Fatalf("got %q", got)
	}

	// logrotate: move the file away, start a new one.
	os.Rename(path, path+".1")
	os.WriteFile(path, []byte("after-rotate\n"), 0o644)
	if got := collect(t, out, 1); got[0] != "after-rotate" {
		t.Fatalf("got %q", got)
	}

	cancel()
	<-done

	// A restart picks up where it left off instead of starting again.
	fh, _ = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	fh.WriteString("new-after-restart\n")
	fh.Close()
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	out = make(chan Line, 100)
	go f.Run(ctx, out)
	if got := collect(t, out, 1); got[0] != "new-after-restart" {
		t.Fatalf("after restart got %q, want only the new line", got)
	}
}
