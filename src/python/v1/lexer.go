package v1

import (
	"fmt"
	"strings"
	"unicode"
)

type Lexer struct {
	input        []rune
	pos          int
	line         int
	column       int
	bracketDepth int
	indents      []int
	tokens       []Token
}

func Lex(source string) ([]Token, error) {
	l := &Lexer{input: []rune(source), line: 1, indents: []int{0}}
	for l.pos < len(l.input) {
		if l.column == 0 && l.bracketDepth == 0 {
			l.scanIndent()
			if l.pos >= len(l.input) {
				break
			}
		}
		ch := l.current()
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r':
			l.advance()
		case ch == '#':
			l.skipComment()
		case ch == '\n':
			line, column := l.line, l.column
			l.advance()
			if l.bracketDepth == 0 {
				l.emit(Newline, "\n", line, column)
			}
		case ch == '\\' && l.peek(1) == '\n':
			l.advance()
			l.advance()
		case isIdentifierStart(ch):
			l.scanNameOrString()
		case ch == '\'' || ch == '"':
			l.scanString("", l.line, l.column)
		case unicode.IsDigit(ch) || ch == '.' && unicode.IsDigit(l.peek(1)):
			l.scanNumber()
		default:
			l.scanOperator()
		}
	}

	for len(l.indents) > 1 {
		l.indents = l.indents[:len(l.indents)-1]
		l.emit(Dedent, "", l.line, l.column)
	}
	l.emit(EOF, "", l.line, l.column)
	if len(l.tokens) == 0 {
		return l.tokens, nil
	}
	return l.tokens, nil
}

func (l *Lexer) scanIndent() {
	startLine := l.line
	width := 0
	for l.current() == ' ' || l.current() == '\t' {
		if l.current() == '\t' {
			width = (width/8 + 1) * 8
		} else {
			width++
		}
		l.advance()
	}
	if l.current() == '#' || l.current() == '\n' {
		if l.current() == '#' {
			l.skipComment()
		}
		if l.current() == '\n' {
			l.advance()
		}
		return
	}
	if l.current() == 0 {
		return
	}
	top := l.indents[len(l.indents)-1]
	if width > top {
		l.indents = append(l.indents, width)
		l.emit(Indent, "", startLine, 0)
		return
	}
	for width < top && len(l.indents) > 1 {
		l.indents = l.indents[:len(l.indents)-1]
		top = l.indents[len(l.indents)-1]
		l.emit(Dedent, "", startLine, 0)
	}
	if width != top {
		l.emit(Illegal, "inconsistent indentation", startLine, 0)
	}
}

func (l *Lexer) scanNameOrString() {
	start, line, column := l.pos, l.line, l.column
	for isIdentifierPart(l.current()) {
		l.advance()
	}
	prefix := string(l.input[start:l.pos])
	if isStringPrefix(prefix) && (l.current() == '\'' || l.current() == '"') {
		l.scanString(prefix, line, column)
		return
	}
	l.emit(Name, prefix, line, column)
}

func (l *Lexer) scanString(prefix string, line, column int) {
	quote := l.current()
	triple := l.peek(1) == quote && l.peek(2) == quote
	l.advance()
	if triple {
		l.advance()
		l.advance()
	}
	var value strings.Builder
	terminated := false
	for l.current() != 0 {
		ch := l.current()
		if ch == '\\' {
			value.WriteRune(ch)
			l.advance()
			if l.current() != 0 {
				value.WriteRune(l.current())
				l.advance()
			}
			continue
		}
		if ch == quote {
			if !triple {
				l.advance()
				terminated = true
				break
			}
			if l.peek(1) == quote && l.peek(2) == quote {
				l.advance()
				l.advance()
				l.advance()
				terminated = true
				break
			}
		}
		if ch == '\n' && !triple {
			break
		}
		value.WriteRune(ch)
		l.advance()
	}
	kind := String
	if strings.Contains(strings.ToLower(prefix), "f") {
		kind = FString
	}
	text := value.String()
	if !terminated {
		text = "unterminated string"
		kind = Illegal
	}
	l.emit(kind, text, line, column)
}

func (l *Lexer) scanNumber() {
	start, line, column := l.pos, l.line, l.column
	for {
		ch := l.current()
		if unicode.IsLetter(ch) || unicode.IsDigit(ch) || ch == '.' || ch == '_' {
			l.advance()
			continue
		}
		if (ch == '+' || ch == '-') && l.pos > start &&
			(l.input[l.pos-1] == 'e' || l.input[l.pos-1] == 'E') {
			l.advance()
			continue
		}
		break
	}
	l.emit(Number, string(l.input[start:l.pos]), line, column)
}

func (l *Lexer) scanOperator() {
	line, column := l.line, l.column
	ch := l.current()
	if strings.ContainsRune("()[]{}.,:;", ch) {
		l.advance()
		switch ch {
		case '(', '[', '{':
			l.bracketDepth++
		case ')', ']', '}':
			if l.bracketDepth > 0 {
				l.bracketDepth--
			}
		}
		l.emit(Punctuation, string(ch), line, column)
		return
	}
	for _, op := range []string{
		"**=", "//=", ">>=", "<<=", "...", ":=", "->", "==", "!=", "<=", ">=",
		"+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**", "//", "<<", ">>",
	} {
		if l.hasPrefix(op) {
			for range op {
				l.advance()
			}
			l.emit(Operator, op, line, column)
			return
		}
	}
	if strings.ContainsRune("+-*/%@&|^~<>=!", ch) {
		l.advance()
		l.emit(Operator, string(ch), line, column)
		return
	}
	l.advance()
	l.emit(Illegal, string(ch), line, column)
}

func (l *Lexer) skipComment() {
	for l.current() != 0 && l.current() != '\n' {
		l.advance()
	}
}

func (l *Lexer) current() rune {
	if l.pos >= len(l.input) {
		return 0
	}
	return l.input[l.pos]
}

func (l *Lexer) peek(offset int) rune {
	index := l.pos + offset
	if index < 0 || index >= len(l.input) {
		return 0
	}
	return l.input[index]
}

func (l *Lexer) advance() {
	if l.pos >= len(l.input) {
		return
	}
	if l.input[l.pos] == '\n' {
		l.line++
		l.column = 0
	} else {
		l.column++
	}
	l.pos++
}

func (l *Lexer) emit(kind TokenKind, text string, line, column int) {
	l.tokens = append(l.tokens, Token{Kind: kind, Text: text, Line: line, Column: column})
}

func (l *Lexer) hasPrefix(value string) bool {
	if l.pos+len([]rune(value)) > len(l.input) {
		return false
	}
	for i, ch := range value {
		if l.input[l.pos+i] != ch {
			return false
		}
	}
	return true
}

func isIdentifierStart(ch rune) bool {
	return ch == '_' || unicode.IsLetter(ch)
}

func isIdentifierPart(ch rune) bool {
	return isIdentifierStart(ch) || unicode.IsDigit(ch)
}

func isStringPrefix(prefix string) bool {
	prefix = strings.ToLower(prefix)
	switch prefix {
	case "r", "u", "b", "f", "br", "rb", "fr", "rf":
		return true
	default:
		return false
	}
}

func (t Token) String() string {
	return fmt.Sprintf("%d:%d %d %q", t.Line, t.Column, t.Kind, t.Text)
}
