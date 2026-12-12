// Package source reads log lines as they are written.
package source

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"syscall"
	"time"
)

// Line is one line read from a source.
type Line struct {
	Source string
	Text   string
}

// Checkpoints remembers where each source had read up to.
type Checkpoints interface {
	Checkpoint(source string) (inode, pos int64, ok bool)
	SaveCheckpoint(source string, inode, pos int64) error
}

// File follows a log file the way tail -F does: it keeps reading as lines
// are added, and when logrotate moves the file away it finishes the old one
// and starts on the new one from the top.
//
// It resumes from the saved position after a restart. On the very first
// run it reads the whole current file, so detections start with history.
type File struct {
	Source string // name used for checkpoints and events
	Path   string
	Poll   time.Duration
	Log    *slog.Logger
	Marks  Checkpoints
}

func (f *File) Run(ctx context.Context, out chan<- Line) error {
	if f.Poll == 0 {
		f.Poll = time.Second
	}
	var (
		fh    *os.File
		r     *bufio.Reader
		inode int64
		pos   int64
	)
	defer func() {
		if fh != nil {
			fh.Close()
		}
	}()

	open := func(resume bool) error {
		h, err := os.Open(f.Path)
		if err != nil {
			return err
		}
		st, err := h.Stat()
		if err != nil {
			h.Close()
			return err
		}
		ino := inodeOf(st)
		var start int64
		if resume {
			if savedIno, savedPos, ok := f.Marks.Checkpoint(f.Source); ok && savedIno == ino && savedPos <= st.Size() {
				start = savedPos
			}
		}
		if _, err := h.Seek(start, io.SeekStart); err != nil {
			h.Close()
			return err
		}
		if fh != nil {
			fh.Close()
		}
		fh, r, inode, pos = h, bufio.NewReaderSize(h, 64<<10), ino, start
		f.Log.Info("reading", "source", f.Source, "path", f.Path, "from", start)
		return nil
	}

	lastSave := time.Now()
	save := func() {
		if err := f.Marks.SaveCheckpoint(f.Source, inode, pos); err != nil {
			f.Log.Warn("checkpoint", "source", f.Source, "err", err)
		}
		lastSave = time.Now()
	}
	defer func() {
		if fh != nil {
			save()
		}
	}()

	var partial []byte
	for {
		if fh == nil {
			if err := open(true); err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					f.Log.Warn("open", "source", f.Source, "err", err)
				}
				if !sleep(ctx, 5*time.Second) {
					return ctx.Err()
				}
				continue
			}
		}

		// Read everything available.
		for {
			chunk, err := r.ReadBytes('\n')
			if len(chunk) > 0 {
				if chunk[len(chunk)-1] != '\n' {
					// Half-written line: keep it until the rest arrives.
					partial = append(partial, chunk...)
					pos += int64(len(chunk))
					break
				}
				pos += int64(len(chunk))
				text := string(append(partial, chunk[:len(chunk)-1]...))
				partial = partial[:0]
				select {
				case out <- Line{Source: f.Source, Text: text}:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			if err != nil {
				break
			}
		}
		if time.Since(lastSave) > 5*time.Second {
			save()
		}

		if !sleep(ctx, f.Poll) {
			return ctx.Err()
		}

		// Rotated or truncated?
		st, err := os.Stat(f.Path)
		switch {
		case err != nil:
			// Moved away and not recreated yet: keep the old handle.
		case inodeOf(st) != inode:
			// Drain what's left of the old file first; the loop above does
			// that on the next pass, then this reopens.
			if rest, _ := io.ReadAll(r); len(rest) > 0 {
				for _, l := range splitLines(append(partial, rest...)) {
					select {
					case out <- Line{Source: f.Source, Text: l}:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
			}
			partial = partial[:0]
			if err := open(false); err != nil {
				f.Log.Warn("reopen", "source", f.Source, "err", err)
				fh = nil
			}
			save()
		case st.Size() < pos:
			f.Log.Info("truncated, starting over", "source", f.Source)
			if _, err := fh.Seek(0, io.SeekStart); err == nil {
				r.Reset(fh)
				pos, partial = 0, partial[:0]
			}
		}
	}
}

func splitLines(b []byte) []string {
	var out []string
	start := 0
	for i, c := range b {
		if c == '\n' {
			out = append(out, string(b[start:i]))
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, string(b[start:]))
	}
	return out
}

func inodeOf(st os.FileInfo) int64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int64(s.Ino)
	}
	return 0
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
