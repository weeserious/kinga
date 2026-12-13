package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const blockSchema = `
CREATE TABLE IF NOT EXISTS blocks (
	id          INTEGER PRIMARY KEY,
	ip          TEXT    NOT NULL,
	incident_id INTEGER NOT NULL DEFAULT 0,
	rule_id     TEXT    NOT NULL DEFAULT '',
	at          INTEGER NOT NULL,
	until       INTEGER NOT NULL,
	lifted      INTEGER NOT NULL DEFAULT 0,
	edge_id     TEXT    NOT NULL DEFAULT '',
	edge_err    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS blocks_ip_until ON blocks (ip, until);
CREATE INDEX IF NOT EXISTS blocks_incident ON blocks (incident_id);
`

type Block struct {
	ID         int64
	IP         string
	IncidentID int64
	RuleID     string
	At         time.Time
	Until      time.Time
	Lifted     time.Time
	EdgeID     string
	EdgeErr    string
}

func (b Block) Active(now time.Time) bool {
	return b.Lifted.IsZero() && b.Until.After(now)
}

const blockCols = `id, ip, incident_id, rule_id, at, until, lifted, edge_id, edge_err`

func scanBlock(b *Block) []any {
	return []any{&b.ID, &b.IP, &b.IncidentID, &b.RuleID, (*unixTime)(&b.At), (*unixTime)(&b.Until),
		(*maybeTime)(&b.Lifted), &b.EdgeID, &b.EdgeErr}
}

type maybeTime time.Time

func (t *maybeTime) Scan(v any) error {
	n, ok := v.(int64)
	if !ok {
		return errors.New("store: time is not an integer")
	}
	if n == 0 {
		*t = maybeTime(time.Time{})
		return nil
	}
	*t = maybeTime(time.Unix(n, 0).UTC())
	return nil
}

func (s *Store) AddBlock(ctx context.Context, b Block) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO blocks (ip, incident_id, rule_id, at, until) VALUES (?, ?, ?, ?, ?)`,
		b.IP, b.IncidentID, b.RuleID, b.At.Unix(), b.Until.Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ActiveBlock(ctx context.Context, ip string, now time.Time) (Block, bool, error) {
	var b Block
	err := s.db.QueryRowContext(ctx, `SELECT `+blockCols+` FROM blocks
		WHERE ip = ? AND lifted = 0 AND until > ? ORDER BY until DESC LIMIT 1`, ip, now.Unix()).Scan(scanBlock(&b)...)
	if errors.Is(err, sql.ErrNoRows) {
		return Block{}, false, nil
	}
	return b, err == nil, err
}

func (s *Store) BlockedBefore(ctx context.Context, ip string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blocks WHERE ip = ? AND at >= ?`, ip, since.Unix()).Scan(&n)
	return n, err
}

func (s *Store) ActiveBlockCount(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blocks WHERE lifted = 0 AND until > ?`, now.Unix()).Scan(&n)
	return n, err
}

func (s *Store) ActiveBlockedIPs(ctx context.Context, now time.Time) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT ip FROM blocks WHERE lifted = 0 AND until > ? ORDER BY ip`, now.Unix())
}

func (s *Store) BlocksToPush(ctx context.Context, now time.Time, limit int) ([]Block, error) {
	return s.blocks(ctx, `SELECT `+blockCols+` FROM blocks
		WHERE lifted = 0 AND until > ? AND edge_id = '' ORDER BY at LIMIT ?`, now.Unix(), limit)
}

func (s *Store) BlocksToWithdraw(ctx context.Context, now time.Time, limit int) ([]Block, error) {
	return s.blocks(ctx, `SELECT `+blockCols+` FROM blocks
		WHERE (lifted > 0 OR until <= ?) AND edge_id != '' ORDER BY until LIMIT ?`, now.Unix(), limit)
}

func (s *Store) SetEdge(ctx context.Context, id int64, edgeID, edgeErr string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE blocks SET edge_id = ?, edge_err = ? WHERE id = ?`, edgeID, edgeErr, id)
	return err
}

func (s *Store) LiftBlocks(ctx context.Context, ip string, now time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE blocks SET lifted = ? WHERE ip = ? AND lifted = 0 AND until > ?`,
		now.Unix(), ip, now.Unix())
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

func (s *Store) RecentBlocks(ctx context.Context, limit int) ([]Block, error) {
	return s.blocks(ctx, `SELECT `+blockCols+` FROM blocks ORDER BY at DESC LIMIT ?`, limit)
}

func (s *Store) IncidentBlock(ctx context.Context, incidentID int64) (Block, bool, error) {
	var b Block
	err := s.db.QueryRowContext(ctx, `SELECT `+blockCols+` FROM blocks
		WHERE incident_id = ? ORDER BY at DESC LIMIT 1`, incidentID).Scan(scanBlock(&b)...)
	if errors.Is(err, sql.ErrNoRows) {
		return Block{}, false, nil
	}
	return b, err == nil, err
}

func (s *Store) BlockedIncidents(ctx context.Context, ids []int64, now time.Time) (map[int64]bool, error) {
	out := map[int64]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT incident_id FROM blocks WHERE lifted = 0 AND until > ?`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	want := map[int64]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if want[id] {
			out[id] = true
		}
	}
	return out, rows.Err()
}

func (s *Store) blocks(ctx context.Context, q string, args ...any) ([]Block, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Block
	for rows.Next() {
		var b Block
		if err := rows.Scan(scanBlock(&b)...); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) strings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
