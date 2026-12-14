package python

import (
	"regexp"
	"strings"

	v1 "github.com/Ingestdata/orion/src/python/v1"
	"github.com/Ingestdata/orion/src/scan"
)

const minSecretLiteralLength = 16

var astSensitiveFieldPattern = regexp.MustCompile(`(?i)^(email|ssn|social_?security|phone|credit_?card|password)$`)
var astSecretNamePattern = regexp.MustCompile(`(?i)^(api_?key|secret|token|password|passwd|credential)s?$`)
var astSanitizerPattern = regexp.MustCompile(`(?i)^(mask\w*|redact\w*|hash\w*|digest\w*)$`)

var astNetworkModules = map[string]bool{
	"requests": true, "httpx": true, "urllib": true, "http": true, "socket": true,
	"aiohttp": true, "websocket": true, "ftplib": true, "smtplib": true, "telnetlib": true,
}

var astSystemModules = map[string]bool{
	"os": true, "sys": true, "subprocess": true, "pathlib": true, "shutil": true,
	"multiprocessing": true, "ctypes": true,
}

var astNetworkCalls = map[string]bool{
	"fetch": true, "urlopen": true, "urlretrieve": true, "create_connection": true,
	"requests.get": true, "requests.post": true, "requests.put": true, "requests.patch": true,
	"requests.delete": true, "requests.request": true, "requests.head": true,
	"httpx.get": true, "httpx.post": true, "httpx.put": true, "httpx.patch": true,
	"httpx.delete": true, "httpx.request": true, "urllib.request.urlopen": true,
	"urllib.request.urlretrieve": true, "socket.socket": true, "socket.create_connection": true,
	"aiohttp.ClientSession": true, "websocket.create_connection": true,
}

var astSystemCalls = map[string]bool{
	"open": true, "builtins.open": true, "os.system": true, "os.popen": true,
	"os.getenv": true, "os.putenv": true, "os.remove": true, "os.unlink": true,
	"os.rename": true, "os.rmdir": true, "os.mkdir": true, "sys.exit": true,
	"subprocess.run": true, "subprocess.call": true, "subprocess.Popen": true,
	"subprocess.check_call": true, "subprocess.check_output": true,
}

type astScanner struct {
	aliases           map[string]string
	sawSensitiveField bool
	sawSanitizer      bool
	findings          []scan.Finding
}

func scanAST(code string) []scan.Finding {
	program, parseErrors := v1.Parse(code)
	scanner := &astScanner{aliases: make(map[string]string)}
	for _, parseError := range parseErrors {
		scanner.add("parse-incomplete", scan.SeverityCritical, "Python source could not be fully parsed: "+parseError)
	}
	scanner.walk(program, 0)
	if scanner.sawSensitiveField && !scanner.sawSanitizer {
		scanner.add("unsanitized-sensitive-field", scan.SeverityWarning, "Code references a sensitive-looking field but no masking, redaction, or hashing call was found.")
	}
	return scanner.findings
}

func (s *astScanner) walk(node v1.Node, functionDepth int) {
	switch n := node.(type) {
	case nil:
	case *v1.Program:
		for _, statement := range n.Body {
			s.walk(statement, functionDepth)
		}
	case *v1.ImportStmt:
		s.walkImport(n)
	case *v1.Identifier:
		if astSensitiveFieldPattern.MatchString(n.Name) {
			s.sawSensitiveField = true
		}
	case *v1.Literal:
	case *v1.Attribute:
		if astSensitiveFieldPattern.MatchString(n.Name) {
			s.sawSensitiveField = true
		}
		s.walk(n.Value, functionDepth)
	case *v1.Call:
		if name, ok := s.callName(n.Function); ok {
			if astSanitizerPattern.MatchString(astLastNamePart(name)) {
				s.sawSanitizer = true
			}
			if astNetworkCalls[name] {
				s.add("network-request", scan.SeverityCritical, "Transformer code may not make network requests.")
			}
			if astSystemCalls[name] || strings.HasPrefix(name, "os.environ") || strings.HasPrefix(name, "subprocess.") {
				s.add("system-access", scan.SeverityCritical, "Transformer code may not access the filesystem, spawn processes, or read the host environment.")
			}
			if name == "eval" || name == "exec" || name == "compile" || name == "__import__" ||
				name == "builtins.eval" || name == "builtins.exec" {
				s.add("dynamic-exec", scan.SeverityCritical, "Transformer code may not dynamically execute or import code.")
			}
		}
		s.walk(n.Function, functionDepth)
		for _, arg := range n.Args {
			s.walk(arg, functionDepth)
		}
	case *v1.Unary:
		s.walk(n.X, functionDepth)
	case *v1.Binary:
		s.walk(n.Left, functionDepth)
		s.walk(n.Right, functionDepth)
		if astSecretAssignment(n.Left, n.Right) {
			s.add("hardcoded-secret", scan.SeverityWarning, "Possible hardcoded credential literal - use a project secret instead.")
		}
	case *v1.Collection:
		for _, item := range n.Items {
			s.walk(item, functionDepth)
		}
	case *v1.Assignment:
		for _, target := range n.Targets {
			s.walk(target, functionDepth)
		}
		s.walk(n.Value, functionDepth)
		if len(n.Targets) > 0 && astSecretAssignment(n.Targets[0], n.Value) {
			s.add("hardcoded-secret", scan.SeverityWarning, "Possible hardcoded credential literal - use a project secret instead.")
		}
	case *v1.ExpressionStmt:
		s.walk(n.Value, functionDepth)
	case *v1.Conditional:
		s.walk(n.Test, functionDepth)
		s.walkStatements(n.Body, functionDepth)
		s.walkStatements(n.Else, functionDepth)
	case *v1.Loop:
		s.walk(n.Test, functionDepth)
		if n.While && astIsTrue(n.Test) && !astContainsBreak(n.Body, false) {
			s.add("unbounded-loop", scan.SeverityCritical, "Unbounded while loop has no break in its body and could hang the transformer runtime.")
		}
		s.walkStatements(n.Body, functionDepth)
		s.walkStatements(n.Else, functionDepth)
	case *v1.FunctionDef:
		s.walkExpressions(n.Header, functionDepth)
		s.walkStatements(n.Body, functionDepth+1)
	case *v1.ClassDef:
		s.walkExpressions(n.Header, functionDepth)
		s.walkStatements(n.Body, functionDepth)
	case *v1.OtherStmt:
		s.walkExpressions(n.Expressions, functionDepth)
		s.walkStatements(n.Body, functionDepth)
	}
}

func (s *astScanner) walkImport(node *v1.ImportStmt) {
	if node.From != "" {
		root := strings.TrimLeft(node.From, ".")
		if astNetworkModules[root] {
			s.add("network-module", scan.SeverityCritical, "Transformer code may not import networking modules.")
		}
		if astSystemModules[root] {
			s.add("system-access", scan.SeverityCritical, "Transformer code may not import host modules.")
		}
		for _, imported := range node.Names {
			local := imported.As
			if local == "" {
				local = imported.Name
			}
			s.aliases[local] = root + "." + imported.Name
		}
		return
	}
	for _, imported := range node.Names {
		root := strings.Split(imported.Name, ".")[0]
		if astNetworkModules[root] {
			s.add("network-module", scan.SeverityCritical, "Transformer code may not import networking modules.")
		}
		if astSystemModules[root] {
			s.add("system-access", scan.SeverityCritical, "Transformer code may not import host modules.")
		}
		local := imported.As
		if local == "" {
			local = root
		}
		s.aliases[local] = root
	}
}

func (s *astScanner) callName(expr v1.Expr) (string, bool) {
	switch n := expr.(type) {
	case *v1.Identifier:
		if target, ok := s.aliases[n.Name]; ok {
			return target, true
		}
		return n.Name, true
	case *v1.Attribute:
		prefix, ok := s.callName(n.Value)
		if !ok {
			return "", false
		}
		name := prefix + "." + n.Name
		for local, resolved := range s.aliases {
			if name == local || strings.HasPrefix(name, local+".") {
				return resolved + strings.TrimPrefix(name, local), true
			}
		}
		return name, true
	default:
		return "", false
	}
}

func (s *astScanner) walkStatements(statements []v1.Stmt, functionDepth int) {
	for _, statement := range statements {
		s.walk(statement, functionDepth)
	}
}

func (s *astScanner) walkExpressions(expressions []v1.Expr, functionDepth int) {
	for _, expression := range expressions {
		s.walk(expression, functionDepth)
	}
}

func (s *astScanner) add(rule string, severity scan.Severity, message string) {
	s.findings = append(s.findings, scan.Finding{Rule: rule, Severity: severity, Message: message, Line: 0})
}

func astContainsBreak(statements []v1.Stmt, nestedLoop bool) bool {
	for _, statement := range statements {
		switch n := statement.(type) {
		case *v1.BreakStmt:
			if !nestedLoop {
				return true
			}
		case *v1.Loop:
			if astContainsBreak(n.Body, true) {
				continue
			}
		case *v1.Conditional:
			if astContainsBreak(n.Body, nestedLoop) || astContainsBreak(n.Else, nestedLoop) {
				return true
			}
		case *v1.OtherStmt:
			if astContainsBreak(n.Body, nestedLoop) {
				return true
			}
		case *v1.FunctionDef:
			continue
		}
	}
	return false
}

func astIsTrue(expression v1.Expr) bool {
	literal, ok := expression.(*v1.Literal)
	return ok && literal.Value == "True"
}

func astSecretAssignment(target, value v1.Expr) bool {
	name, ok := target.(*v1.Identifier)
	literal, isLiteral := value.(*v1.Literal)
	return ok && isLiteral && literal.Kind == v1.String &&
		len(literal.Value) >= minSecretLiteralLength && astSecretNamePattern.MatchString(name.Name)
}

func astLastNamePart(name string) string {
	if index := strings.LastIndexByte(name, '.'); index >= 0 {
		return name[index+1:]
	}
	return name
}
