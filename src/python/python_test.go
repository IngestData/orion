package python

import (
	"strings"
	"testing"

	"github.com/Ingestdata/orion/src/scan"
)

func hasRule(findings []scan.Finding, rule string) bool {
	for _, finding := range findings {
		if finding.Rule == rule {
			return true
		}
	}
	return false
}

func TestRules_Hit(t *testing.T) {
	cases := []struct {
		rule string
		code string
	}{
		{"network-request", `requests.get("https://example.invalid")`},
		{"network-module", "import requests"},
		{"dynamic-exec", `eval("2 + 2")`},
		{"unbounded-loop", "while True:\n    work()"},
		{"system-access", "import subprocess"},
		{"prototype-pollution", "record.__class__ = Other"},
		{"hardcoded-secret", `api_key = "sk_live_abcdefghijklmnop"`},
	}
	for _, testCase := range cases {
		t.Run(testCase.rule, func(t *testing.T) {
			if findings := New().Scan(testCase.code); !hasRule(findings, testCase.rule) {
				t.Errorf("expected rule %q to fire on %q, got findings: %+v", testCase.rule, testCase.code, findings)
			}
		})
	}
}

func TestCriticalRules_SkippedInComments(t *testing.T) {
	code := `# eval("commented out")
value = 1  # while True:`
	findings := New().Scan(code)
	if hasRule(findings, "dynamic-exec") || hasRule(findings, "unbounded-loop") {
		t.Errorf("expected critical rules to ignore comments, got: %+v", findings)
	}
}

func TestCriticalRules_SkippedInTripleQuotedString(t *testing.T) {
	code := `"""
eval("documentation example")
""" 
def transform(record):
    return record`
	if findings := New().Scan(code); hasRule(findings, "dynamic-exec") {
		t.Errorf("expected critical rules to ignore triple-quoted strings, got: %+v", findings)
	}
}

func TestWarningRule_StillFiresInComment(t *testing.T) {
	if findings := New().Scan(`# password = "hardcoded1234567890"`); !hasRule(findings, "hardcoded-secret") {
		t.Errorf("expected hardcoded-secret to fire in a comment, got: %+v", findings)
	}
}

func TestSensitiveFieldSanitization(t *testing.T) {
	if findings := New().Scan(`return record.email`); !hasRule(findings, "unsanitized-sensitive-field") {
		t.Errorf("expected unsanitized-sensitive-field, got: %+v", findings)
	}
	if findings := New().Scan(`return mask(record.email)`); hasRule(findings, "unsanitized-sensitive-field") {
		t.Errorf("did not expect unsanitized-sensitive-field after masking, got: %+v", findings)
	}
}

func TestSizeLimit(t *testing.T) {
	if findings := New().Scan(strings.Repeat("a", maxTransformerLength+1)); !hasRule(findings, "size-limit") {
		t.Errorf("expected size-limit finding, got: %+v", findings)
	}
}

func TestPassed(t *testing.T) {
	if !scan.Passed(nil) || !scan.Passed([]scan.Finding{{Severity: scan.SeverityWarning}}) {
		t.Fatal("expected nil and warning-only findings to pass")
	}
	if scan.Passed([]scan.Finding{{Severity: scan.SeverityCritical}}) {
		t.Fatal("expected critical findings to block")
	}
}
