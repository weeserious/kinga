package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/weeserious/kinga/internal/rules"
)

const triageSchema = `
CREATE TABLE IF NOT EXISTS triage (
	incident_id   INTEGER PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
	at            INTEGER NOT NULL,
	upto          INTEGER NOT NULL,
	status        TEXT    NOT NULL,
	model         TEXT    NOT NULL,
	result        TEXT    NOT NULL,
	input_tokens  INTEGER NOT NULL,
	output_tokens INTEGER NOT NULL,
	cost_micros   INTEGER NOT NULL,
	sent          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS triage_log (
	id            INTEGER PRIMARY KEY,
	at            INTEGER NOT NULL,
	incident_id   INTEGER NOT NULL,
	status        TEXT    NOT NULL,
	model         TEXT    NOT NULL,
	input_tokens  INTEGER NOT NULL,
	output_tokens INTEGER NOT NULL,
	cost_micros   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS triage_log_at ON triage_log (at);
`

const (
	TriageOK       = "ok"
	TriageDeclined = "declined"
	TriageError    = "error"
)

type Triage struct {
	IncidentID   int64
	At           time.Time
	Upto         time.Time
	Status       string
	Model        string
	Result       string
	InputTokens  int64
	OutputTokens int64
	CostMicros   int64
	Sent         bool
}

type TriageQuery struct {
	Now      time.Time
	MinSev   rules.Severity
	Settle   time.Duration
	MaxAge   time.Duration
	RetryErr time.Duration
	Limit    int
}

func (s *Store) TriageDue(ctx context.Context, q TriageQuery) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT i.id FROM incidents i LEFT JOIN triage t ON t.incident_id = i.id
		WHERE i.private = 0 AND i.severity >= ? AND i.last <= ? AND i.last >= ?
		  AND (t.incident_id IS NULL
		       OR (t.status != 'error' AND t.upto < i.last)
		       OR (t.status = 'error' AND t.at <= ?))
		ORDER BY i.severity DESC, i.last DESC LIMIT ?`,
		int(q.MinSev), q.Now.Add(-q.Settle).Unix(), q.Now.Add(-q.MaxAge).Unix(), q.Now.Add(-q.RetryErr).Unix(), q.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) SaveTriage(ctx context.Context, t Triage) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO triage (incident_id, at, upto, status, model, result, input_tokens, output_tokens, cost_micros, sent)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT (incident_id) DO UPDATE SET at = excluded.at, upto = excluded.upto, status = excluded.status,
			model = excluded.model, result = excluded.result, input_tokens = excluded.input_tokens,
			output_tokens = excluded.output_tokens, cost_micros = excluded.cost_micros, sent = 0`,
		t.IncidentID, t.At.Unix(), t.Upto.Unix(), t.Status, t.Model, t.Result, t.InputTokens, t.OutputTokens, t.CostMicros); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO triage_log (at, incident_id, status, model, input_tokens, output_tokens, cost_micros)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		t.At.Unix(), t.IncidentID, t.Status, t.Model, t.InputTokens, t.OutputTokens, t.CostMicros); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) MarkTriageSent(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE triage SET sent = 1 WHERE incident_id = ?`, id)
	return err
}

func (s *Store) Triage(ctx context.Context, id int64) (Triage, bool, error) {
	t := Triage{IncidentID: id}
	err := s.db.QueryRowContext(ctx, `
		SELECT at, upto, status, model, result, input_tokens, output_tokens, cost_micros, sent
		FROM triage WHERE incident_id = ?`, id).Scan((*unixTime)(&t.At), (*unixTime)(&t.Upto), &t.Status, &t.Model,
		&t.Result, &t.InputTokens, &t.OutputTokens, &t.CostMicros, &t.Sent)
	if errors.Is(err, sql.ErrNoRows) {
		return Triage{}, false, nil
	}
	return t, err == nil, err
}

func (s *Store) ForgetSource(ctx context.Context, ip string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM incidents WHERE ip = ? OR key = ?`, ip, ip)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type Spend struct {
	Calls        int
	InputTokens  int64
	OutputTokens int64
	CostMicros   int64
}

func (s *Store) TriageSpend(ctx context.Context, since time.Time) (Spend, error) {
	var sp Spend
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), COALESCE(SUM(cost_micros), 0)
		FROM triage_log WHERE at >= ?`, since.Unix()).Scan(&sp.Calls, &sp.InputTokens, &sp.OutputTokens, &sp.CostMicros)
	return sp, err
}
