// Package python is a heuristic static-analysis pass over Python transformer source text.
// It uses regular expressions rather than a Python AST, so it is intended to catch common
// unsafe constructs rather than prove that arbitrary code is safe.
package python

import (
	"regexp"
	"strings"

	"github.com/Ingestdata/orion/src/scan"
)

type rule struct {
	name     string
	pattern  *regexp.Regexp
	severity scan.Severity
	message  string
}

var lineRules = []rule{
	{
		name:     "network-request",
		pattern:  regexp.MustCompile(`\b(?:requests\.(?:get|post|put|patch|delete|request|head|options)|httpx\.(?:get|post|put|patch|delete|request)|urlopen|create_connection|socket|urlretrieve)\s*\(`),
		severity: scan.SeverityCritical,
		message:  "Transformer code may not make network requests.",
	},
	{
		name:     "network-module",
		pattern:  regexp.MustCompile(`(?m)^\s*(?:import\s+(?:requests|httpx|urllib|http|socket|aiohttp|websocket)\b|from\s+(?:requests|httpx|urllib|http|socket|aiohttp|websocket)\b)`),
		severity: scan.SeverityCritical,
		message:  "Transformer code may not import networking modules.",
	},
	{
		name:     "dynamic-exec",
		pattern:  regexp.MustCompile(`\b(?:eval|exec|compile)\s*\(|\b__import__\s*\(`),
		severity: scan.SeverityCritical,
		message:  "Transformer code may not dynamically execute or import code.",
	},
	{
		name:     "unbounded-loop",
		pattern:  regexp.MustCompile(`\bwhile\s+True\s*:`),
		severity: scan.SeverityCritical,
		message:  "Unbounded loop construct could hang the transformer runtime.",
	},
	{
		name:     "system-access",
		pattern:  regexp.MustCompile(`(?m)^\s*(?:import\s+(?:os|sys|subprocess|pathlib|shutil|multiprocessing)\b|from\s+(?:os|sys|subprocess|pathlib|shutil|multiprocessing)\b)|\b(?:open|exit|quit)\s*\(|\b(?:os\.environ|sys\.exit|subprocess\.)`),
		severity: scan.SeverityCritical,
		message:  "Transformer code may not access the filesystem, spawn processes, or read the host environment.",
	},
	{
		name:     "prototype-pollution",
		pattern:  regexp.MustCompile(`\b__class__\s*=|\b__bases__\s*=|\b__mro__\s*\[`),
		severity: scan.SeverityCritical,
		message:  "Direct Python class hierarchy manipulation is not allowed.",
	},
	{
		name:     "hardcoded-secret",
		pattern:  regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]`),
		severity: scan.SeverityWarning,
		message:  "Possible hardcoded credential literal - use a project secret instead.",
	},
}

const maxTransformerLength = 20_000

var sensitiveFieldPattern = regexp.MustCompile(`(?i)\b(email|ssn|social_security|phone|credit_?card|password)\b`)
var sanitizationPattern = regexp.MustCompile(`(?i)\.replace\s*\(|\bmask\w*\s*\(|\bredact\w*\s*\(|\bhash\w*\s*\(`)

type Scanner struct{}

func New() Scanner {
	return Scanner{}
}

// Scan applies the Python rules and returns all findings.
func (Scanner) Scan(code string) []scan.Finding {
	findings := []scan.Finding{}
	if len(code) > maxTransformerLength {
		findings = append(findings, scan.Finding{
			Rule:     "size-limit",
			Severity: scan.SeverityWarning,
			Message:  "Transformer is unusually large - consider splitting logic or simplifying it.",
			Line:     0,
		})
	}

	lines := strings.Split(code, "\n")
	activeLines := stripComments(lines)
	for i, line := range lines {
		for _, r := range lineRules {
			target := activeLines[i]
			if r.severity == scan.SeverityWarning {
				target = line
			}
			if r.pattern.MatchString(target) {
				findings = append(findings, scan.Finding{
					Rule:     r.name,
					Severity: r.severity,
					Message:  r.message,
					Line:     i + 1,
				})
			}
		}
	}

	if sensitiveFieldPattern.MatchString(code) && !sanitizationPattern.MatchString(code) {
		findings = append(findings, scan.Finding{
			Rule:     "unsanitized-sensitive-field",
			Severity: scan.SeverityWarning,
			Message:  "Code references a sensitive-looking field (email/ssn/phone/password) but no masking, redaction, or hashing call was found anywhere in the transformer.",
			Line:     0,
		})
	}
	return findings
}

// stripComments masks comments and string contents for critical rules while preserving lines.
func stripComments(lines []string) []string {
	activeLines := make([]string, len(lines))
	var quote byte
	triple := false
	escaped := false
	for lineIndex, line := range lines {
		var active strings.Builder
		for i := 0; i < len(line); i++ {
			ch := line[i]
			if quote != 0 {
				active.WriteByte(' ')
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if triple && ch == quote && i+2 < len(line) && line[i+1] == quote && line[i+2] == quote {
					active.WriteString("  ")
					i += 2
					quote = 0
					triple = false
				} else if !triple && ch == quote {
					quote = 0
				}
				continue
			}

			if ch == '#' {
				break
			}
			if (ch == '\'' || ch == '"') && i+2 < len(line) && line[i+1] == ch && line[i+2] == ch {
				quote = ch
				triple = true
				active.WriteString("   ")
				i += 2
				continue
			}
			if ch == '\'' || ch == '"' {
				quote = ch
				active.WriteByte(' ')
				continue
			}
			active.WriteByte(ch)
		}
		activeLines[lineIndex] = active.String()
		if !triple {
			quote = 0
			escaped = false
		}
	}
	return activeLines
}
