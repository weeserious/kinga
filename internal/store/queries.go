package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// IncidentRow is an incident with the rules it tripped, for lists.
type IncidentRow struct {
	Incident
	Rules []string
}

// Incidents returns the latest incidents, newest activity first.
func (s *Store) Incidents(ctx context.Context, limit int) ([]IncidentRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT i.id, i.key, i.ip, i.country, i.first, i.last, i.severity, i.events, i.private, i.alerted,
		       COALESCE((SELECT GROUP_CONCAT(rule_id, ',') FROM detections d WHERE d.incident_id = i.id), '')
		FROM incidents i ORDER BY i.last DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IncidentRow
	for rows.Next() {
		var r IncidentRow
		var ruleList string
		if err := rows.Scan(append(scanIncident(&r.Incident), &ruleList)...); err != nil {
			return nil, err
		}
		if ruleList != "" {
			r.Rules = strings.Split(ruleList, ",")
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DetectionRow is one rule's part in an incident.
type DetectionRow struct {
	RuleID  string
	First   time.Time
	Last    time.Time
	Hits    int
	Events  int
	Samples []string
}

// Incident returns one incident and its detections in time order.
func (s *Store) Incident(ctx context.Context, id int64) (Incident, []DetectionRow, bool, error) {
	var inc Incident
	err := s.db.QueryRowContext(ctx, `
		SELECT id, key, ip, country, first, last, severity, events, private, alerted
		FROM incidents WHERE id = ?`, id).Scan(scanIncident(&inc)...)
	if err != nil {
		return Incident{}, nil, false, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT rule_id, first, last, hits, events, samples FROM detections
		WHERE incident_id = ? ORDER BY first`, id)
	if err != nil {
		return Incident{}, nil, false, err
	}
	defer rows.Close()
	var dets []DetectionRow
	for rows.Next() {
		var d DetectionRow
		var samples string
		if err := rows.Scan(&d.RuleID, (*unixTime)(&d.First), (*unixTime)(&d.Last), &d.Hits, &d.Events, &samples); err != nil {
			return Incident{}, nil, false, err
		}
		_ = json.Unmarshal([]byte(samples), &d.Samples)
		dets = append(dets, d)
	}
	return inc, dets, true, rows.Err()
}

// Summary is the headline numbers for a period.
type Summary struct {
	Events     map[string]int // by source
	Detections int
	Incidents  int
	Sources    int // distinct IPs behind incidents
	High       int // incidents at high or above
}

func (s *Store) Summary(ctx context.Context, since time.Time) (Summary, error) {
	out := Summary{Events: map[string]int{}}
	rows, err := s.db.QueryContext(ctx, `SELECT source, SUM(events) FROM hourly WHERE hour >= ? GROUP BY source`,
		since.Truncate(time.Hour).Unix())
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var src string
		var n int
		if err := rows.Scan(&src, &n); err != nil {
			rows.Close()
			return out, err
		}
		out.Events[src] = n
	}
	rows.Close()
	err = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COUNT(DISTINCT NULLIF(ip, '')), COALESCE(SUM(severity >= 3), 0)
		FROM incidents WHERE last >= ?`, since.Unix()).Scan(&out.Incidents, &out.Sources, &out.High)
	if err != nil {
		return out, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(hits), 0) FROM detections WHERE last >= ?`,
		since.Unix()).Scan(&out.Detections)
	return out, err
}

// Count is a name and a number, for top-N lists.
type Count struct {
	Name string
	N    int
}

// RuleHits counts how often each rule fired since a time.
func (s *Store) RuleHits(ctx context.Context, since time.Time) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT rule_id, SUM(hits) FROM detections WHERE last >= ? GROUP BY rule_id`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// TopCountries counts attacking sources by country since a time. Private
// incidents (the owner's own logins) are left out.
func (s *Store) TopCountries(ctx context.Context, since time.Time, limit int) ([]Count, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT country, COUNT(DISTINCT ip) n FROM incidents
		WHERE last >= ? AND private = 0 AND country != '' GROUP BY country ORDER BY n DESC LIMIT ?`,
		since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Count
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Name, &c.N); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Hourly returns events per hour (all sources) and incidents started per
// hour, oldest first, for the last n hours up to now.
func (s *Store) Hourly(ctx context.Context, now time.Time, n int) (events, incidents []int, err error) {
	start := now.Truncate(time.Hour).Add(-time.Duration(n-1) * time.Hour)
	events, incidents = make([]int, n), make([]int, n)
	fill := func(q string, into []int) error {
		rows, err := s.db.QueryContext(ctx, q, start.Unix())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h int64
			var c int
			if err := rows.Scan(&h, &c); err != nil {
				return err
			}
			if i := int((h - start.Unix()) / 3600); i >= 0 && i < n {
				into[i] += c
			}
		}
		return rows.Err()
	}
	if err = fill(`SELECT hour, SUM(events) FROM hourly WHERE hour >= ? GROUP BY hour`, events); err != nil {
		return
	}
	err = fill(`SELECT first - first % 3600, COUNT(*) FROM incidents WHERE first >= ? GROUP BY 1`, incidents)
	return
}
