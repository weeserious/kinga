// Package store keeps incidents, detections and reading positions in SQLite.
//
// Raw events are never stored: only detections, each with a few log lines
// as evidence, and hourly event counts per source.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	_ "modernc.org/sqlite" // pure Go, so the binary builds with CGO off
	_ "time/tzdata"        // the image has no zoneinfo

	"github.com/weeserious/kinga/internal/engine"
	"github.com/weeserious/kinga/internal/rules"
)

// IncidentGap is how long a source can go quiet before its next detection
// starts a new incident instead of joining the open one.
const IncidentGap = time.Hour

const schema = `
CREATE TABLE IF NOT EXISTS incidents (
	id         INTEGER PRIMARY KEY,
	key        TEXT    NOT NULL,          -- source IP, or what the rule grouped by
	ip         TEXT    NOT NULL DEFAULT '',
	country    TEXT    NOT NULL DEFAULT '',
	first      INTEGER NOT NULL,          -- unix seconds
	last       INTEGER NOT NULL,
	severity   INTEGER NOT NULL,
	events     INTEGER NOT NULL DEFAULT 0,
	private    INTEGER NOT NULL DEFAULT 0,
	alerted    INTEGER NOT NULL DEFAULT 0 -- highest severity already sent
);
CREATE INDEX IF NOT EXISTS incidents_key_last ON incidents (key, last);
CREATE INDEX IF NOT EXISTS incidents_last ON incidents (last);

CREATE TABLE IF NOT EXISTS detections (
	id          INTEGER PRIMARY KEY,
	incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
	rule_id     TEXT    NOT NULL,
	first       INTEGER NOT NULL,
	last        INTEGER NOT NULL,
	hits        INTEGER NOT NULL,  -- times the rule fired
	events      INTEGER NOT NULL,  -- log lines behind it
	samples     TEXT    NOT NULL   -- JSON list of log lines
);
CREATE INDEX IF NOT EXISTS detections_incident ON detections (incident_id);
CREATE INDEX IF NOT EXISTS detections_rule_last ON detections (rule_id, last);

CREATE TABLE IF NOT EXISTS seen (
	rule  TEXT    NOT NULL,
	value TEXT    NOT NULL,
	last  INTEGER NOT NULL,
	PRIMARY KEY (rule, value)
);

CREATE TABLE IF NOT EXISTS checkpoints (
	source TEXT PRIMARY KEY,
	inode  INTEGER NOT NULL,
	pos    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hourly (
	hour   INTEGER NOT NULL, -- unix seconds, start of the hour
	source TEXT    NOT NULL,
	events INTEGER NOT NULL,
	PRIMARY KEY (hour, source)
);
`

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	// WAL lets the web pages read while the pipeline writes.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer; queueing here beats "database is locked"
	if _, err := db.Exec(schema + triageSchema + blockSchema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error                   { return s.db.Close() }
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Incident as stored.
type Incident struct {
	ID       int64
	Key      string
	IP       string
	Country  string
	First    time.Time
	Last     time.Time
	Severity rules.Severity
	Events   int
	Private  bool
	Alerted  rules.Severity // -1 if nothing sent yet
}

// Outcome says what Record did, so the caller can decide whether to alert.
type Outcome struct {
	Incident Incident
	New      bool
	// Escalated is true when the incident has reached a severity no alert
	// has been sent for yet.
	Escalated bool
}

// Record files a detection under its incident, opening one if the source
// has been quiet for longer than IncidentGap.
func (s *Store) Record(ctx context.Context, d engine.Detection, country string) (Outcome, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Outcome{}, err
	}
	defer tx.Rollback()

	key := d.Key
	if d.IP.IsValid() {
		key = d.IP.String() // one incident per attacker, whatever rules it trips
	}
	at := d.Time.Unix()
	var out Outcome
	inc := &out.Incident
	err = tx.QueryRowContext(ctx, `
		SELECT id, key, ip, country, first, last, severity, events, private, alerted
		FROM incidents WHERE key = ? AND last >= ? ORDER BY last DESC LIMIT 1`,
		key, at-int64(IncidentGap.Seconds())).Scan(scanIncident(inc)...)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		out.New = true
		ip := ""
		if d.IP.IsValid() {
			ip = d.IP.String()
		}
		*inc = Incident{Key: key, IP: ip, Country: country, First: d.Time, Last: d.Time,
			Severity: d.Rule.Severity, Private: d.Rule.Private, Alerted: -1}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO incidents (key, ip, country, first, last, severity, events, private, alerted)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?, -1)`,
			key, ip, country, at, at, int(d.Rule.Severity), boolInt(d.Rule.Private))
		if err != nil {
			return Outcome{}, err
		}
		inc.ID, _ = res.LastInsertId()
	case err != nil:
		return Outcome{}, err
	}

	if d.Time.After(inc.Last) {
		inc.Last = d.Time
	}
	if d.Time.Before(inc.First) {
		inc.First = d.Time
	}
	if d.Rule.Severity > inc.Severity {
		inc.Severity = d.Rule.Severity
	}
	inc.Private = inc.Private || d.Rule.Private
	inc.Events += d.Count
	out.Escalated = inc.Severity > inc.Alerted

	if _, err := tx.ExecContext(ctx, `
		UPDATE incidents SET first = ?, last = ?, severity = ?, events = ?, private = ? WHERE id = ?`,
		inc.First.Unix(), inc.Last.Unix(), int(inc.Severity), inc.Events, boolInt(inc.Private), inc.ID); err != nil {
		return Outcome{}, err
	}

	// The same rule firing again in the same incident adds to its row
	// rather than adding rows: a scanner trying 300 paths is one line.
	var detID int64
	var samplesJSON string
	err = tx.QueryRowContext(ctx, `SELECT id, samples FROM detections WHERE incident_id = ? AND rule_id = ?`,
		inc.ID, d.Rule.ID).Scan(&detID, &samplesJSON)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		b, _ := json.Marshal(lines(d))
		_, err = tx.ExecContext(ctx, `
			INSERT INTO detections (incident_id, rule_id, first, last, hits, events, samples)
			VALUES (?, ?, ?, ?, 1, ?, ?)`, inc.ID, d.Rule.ID, at, at, d.Count, string(b))
	case err == nil:
		var have []string
		_ = json.Unmarshal([]byte(samplesJSON), &have)
		for _, l := range lines(d) {
			if len(have) >= engine.MaxSamples {
				break
			}
			have = append(have, l)
		}
		b, _ := json.Marshal(have)
		_, err = tx.ExecContext(ctx, `
			UPDATE detections SET first = MIN(first, ?), last = MAX(last, ?), hits = hits + 1,
			       events = events + ?, samples = ? WHERE id = ?`, at, at, d.Count, string(b), detID)
	}
	if err != nil {
		return Outcome{}, err
	}
	return out, tx.Commit()
}

// MarkAlerted records that an alert went out at this severity.
func (s *Store) MarkAlerted(ctx context.Context, id int64, sev rules.Severity) error {
	_, err := s.db.ExecContext(ctx, `UPDATE incidents SET alerted = MAX(alerted, ?) WHERE id = ?`, int(sev), id)
	return err
}

func lines(d engine.Detection) []string {
	out := make([]string, 0, len(d.Samples))
	for _, e := range d.Samples {
		out = append(out, e.Raw)
	}
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func scanIncident(i *Incident) []any {
	return []any{&i.ID, &i.Key, &i.IP, &i.Country, (*unixTime)(&i.First), (*unixTime)(&i.Last),
		(*severity)(&i.Severity), &i.Events, &i.Private, (*severity)(&i.Alerted)}
}

type unixTime time.Time

func (t *unixTime) Scan(v any) error {
	n, ok := v.(int64)
	if !ok {
		return errors.New("store: time is not an integer")
	}
	*t = unixTime(time.Unix(n, 0).UTC())
	return nil
}

type severity rules.Severity

func (s *severity) Scan(v any) error {
	n, ok := v.(int64)
	if !ok {
		return errors.New("store: severity is not an integer")
	}
	*s = severity(n)
	return nil
}

// --- first_seen memory --------------------------------------------------------

// Seen implements engine.Seen on the seen table, so "never seen before"
// survives restarts.
type Seen struct{ S *Store }

func (s Seen) Touch(rule, value string, t time.Time) (time.Time, bool) {
	var last int64
	err := s.S.db.QueryRow(`SELECT last FROM seen WHERE rule = ? AND value = ?`, rule, value).Scan(&last)
	ok := err == nil
	_, _ = s.S.db.Exec(`
		INSERT INTO seen (rule, value, last) VALUES (?, ?, ?)
		ON CONFLICT (rule, value) DO UPDATE SET last = MAX(last, excluded.last)`, rule, value, t.Unix())
	return time.Unix(last, 0), ok
}

// --- reading positions ----------------------------------------------------------

// Checkpoint is where a source had read up to: a file's inode and offset,
// or for a stream the time of the last line.
func (s *Store) Checkpoint(source string) (inode, pos int64, ok bool) {
	err := s.db.QueryRow(`SELECT inode, pos FROM checkpoints WHERE source = ?`, source).Scan(&inode, &pos)
	return inode, pos, err == nil
}

func (s *Store) SaveCheckpoint(source string, inode, pos int64) error {
	_, err := s.db.Exec(`
		INSERT INTO checkpoints (source, inode, pos) VALUES (?, ?, ?)
		ON CONFLICT (source) DO UPDATE SET inode = excluded.inode, pos = excluded.pos`, source, inode, pos)
	return err
}

// --- volume ---------------------------------------------------------------------

// AddVolume adds to the hourly event counts.
func (s *Store) AddVolume(ctx context.Context, counts map[time.Time]map[string]int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for hour, bySource := range counts {
		for src, n := range bySource {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO hourly (hour, source, events) VALUES (?, ?, ?)
				ON CONFLICT (hour, source) DO UPDATE SET events = events + excluded.events`,
				hour.Unix(), src, n); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// Prune drops incidents and counts older than keep.
func (s *Store) Prune(ctx context.Context, now time.Time, keep time.Duration) error {
	cut := now.Add(-keep).Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM incidents WHERE last < ?`, cut); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM triage_log WHERE at < ?`, cut); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM blocks WHERE until < ? AND edge_id = ''`, cut); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM hourly WHERE hour < ?`, cut)
	return err
}
