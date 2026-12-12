// Package geo finds the country of an IP address, offline, from DB-IP's
// free country database (https://db-ip.com, CC BY 4.0). No address ever
// leaves the server to be looked up.
package geo

import (
	"net/netip"

	"github.com/oschwald/maxminddb-golang/v2"
)

// DB looks up countries. The zero value (no database) answers "".
type DB struct{ r *maxminddb.Reader }

// Open loads a .mmdb file. A missing file is not an error: countries are a
// nice-to-have, so Kinga runs without them.
func Open(path string) (*DB, error) {
	if path == "" {
		return &DB{}, nil
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		return &DB{}, err
	}
	return &DB{r: r}, nil
}

// Country returns the two-letter ISO code, or "".
func (d *DB) Country(a netip.Addr) string {
	if d == nil || d.r == nil || !a.IsValid() || a.IsPrivate() || a.IsLoopback() {
		return ""
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := d.r.Lookup(a).Decode(&rec); err != nil {
		return ""
	}
	return rec.Country.ISOCode
}
