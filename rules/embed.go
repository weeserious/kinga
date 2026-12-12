// Package rulepack is Kinga's detection rules, built into the binary.
// Each rule is one YAML file here; rules/testdata has logs that must set it
// off (<id>.hit.log) and logs that must not (<id>.miss.log).
package rulepack

import "embed"

//go:embed *.yaml
var FS embed.FS
