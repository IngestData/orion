package v1

import "fmt"

type Parser struct {
	tokens []Token
	pos    int
	errors []string
}

func Parse(source string) (*Program, []string) {
	tokens, _ := Lex(source)
	p := &Parser{tokens: tokens}
	return p.parseProgram(), p.errors
}

func (p *Parser) parseProgram() *Program {
	program := &Program{}
	for !p.at(EOF) {
		if p.at(Newline) || p.at(Dedent) {
			p.advance()
			continue
		}
		before := p.pos
		program.Body = append(program.Body, p.parseStatement()...)
		if p.pos == before {
			p.errorf("parser made no progress")
			p.advance()
		}
	}
	return program
}

func (p *Parser) parseStatement() []Stmt {
	if p.at(Illegal) {
		p.errorf("%s", p.current().Text)
		p.advance()
		return nil
	}
	if p.atName("async") && (p.peekName("def") || p.peekName("for") || p.peekName("with")) {
		p.advance()
	}
	switch {
	case p.atName("if"):
		return []Stmt{p.parseConditional()}
	case p.atName("while"):
		return []Stmt{p.parseLoop(true)}
	case p.atName("for"):
		return []Stmt{p.parseLoop(false)}
	case p.atName("def"):
		return []Stmt{p.parseFunction()}
	case p.atName("class"):
		return []Stmt{p.parseClass()}
	case p.atName("try"):
		return []Stmt{p.parseTry()}
	case p.atName("with"), p.atName("match"):
		return []Stmt{p.parseOtherCompound()}
	case p.atName("import"), p.atName("from"):
		return []Stmt{p.parseImport()}
	case p.atName("break"):
		p.advance()
		p.consumeLineEnd()
		return []Stmt{&BreakStmt{}}
	case p.atName("elif"), p.atName("else"), p.atName("except"), p.atName("finally"), p.atName("case"):
		p.errorf("unexpected clause %q", p.current().Text)
		p.skipLine()
		return nil
	case p.at(Operator) && p.current().Text == "@":
		return p.parseDecorator()
	default:
		return p.parseSimpleLine()
	}
}

func (p *Parser) parseConditional() Stmt {
	p.advance()
	test := p.parseHeader()
	body := p.parseSuite()
	result := &Conditional{Test: first(test), Body: body}
	if p.atName("elif") {
		result.Else = []Stmt{p.parseConditionalClause()}
	} else if p.atName("else") {
		p.advance()
		result.Else = p.parseSuite()
	}
	return result
}

func (p *Parser) parseConditionalClause() Stmt {
	p.advance()
	test := p.parseHeader()
	body := p.parseSuite()
	result := &Conditional{Test: first(test), Body: body}
	if p.atName("elif") {
		result.Else = []Stmt{p.parseConditionalClause()}
	} else if p.atName("else") {
		p.advance()
		result.Else = p.parseSuite()
	}
	return result
}

func (p *Parser) parseLoop(while bool) Stmt {
	p.advance()
	header := p.parseHeader()
	loop := &Loop{While: while, Test: first(header), Body: p.parseSuite()}
	if p.atName("else") {
		p.advance()
		loop.Else = p.parseSuite()
	}
	return loop
}

func (p *Parser) parseFunction() Stmt {
	p.advance()
	header := p.parseHeader()
	return &FunctionDef{Header: header, Body: p.parseSuite()}
}

func (p *Parser) parseClass() Stmt {
	p.advance()
	header := p.parseHeader()
	return &ClassDef{Header: header, Body: p.parseSuite()}
}

func (p *Parser) parseTry() Stmt {
	p.advance()
	result := &OtherStmt{Body: p.parseSuite()}
	for p.atName("except") || p.atName("else") || p.atName("finally") {
		result.Expressions = append(result.Expressions, p.parseHeader()...)
		result.Body = append(result.Body, p.parseSuite()...)
	}
	return result
}

func (p *Parser) parseOtherCompound() Stmt {
	p.advance()
	header := p.parseHeader()
	return &OtherStmt{Expressions: header, Body: p.parseSuite()}
}

func (p *Parser) parseDecorator() []Stmt {
	p.advance()
	expression := p.parseExpression(0)
	p.consumeLineEnd()
	next := p.parseStatement()
	if expression != nil {
		next = append([]Stmt{&ExpressionStmt{Value: expression}}, next...)
	}
	return next
}

func (p *Parser) parseImport() Stmt {
	importStmt := &ImportStmt{}
	if p.atName("from") {
		p.advance()
		importStmt.From = p.readDottedName()
		if p.atName("import") {
			p.advance()
		} else {
			p.errorf("expected import after from clause")
		}
	} else {
		p.advance()
	}
	for !p.at(Newline) && !p.at(EOF) && !p.at(Dedent) {
		if p.at(Punctuation) && p.current().Text == "(" {
			p.advance()
			continue
		}
		if p.at(Punctuation) && (p.current().Text == ")" || p.current().Text == ",") {
			p.advance()
			continue
		}
		if p.at(Operator) && p.current().Text == "*" {
			importStmt.Names = append(importStmt.Names, ImportAlias{Name: "*"})
			p.advance()
			continue
		}
		name := p.readDottedName()
		if name == "" {
			p.advance()
			continue
		}
		alias := ImportAlias{Name: name}
		if p.atName("as") {
			p.advance()
			if p.at(Name) {
				alias.As = p.current().Text
				p.advance()
			}
		}
		if importStmt.From == "" {
			importStmt.Module = name
			importStmt.Names = append(importStmt.Names, ImportAlias{Name: name, As: alias.As})
		} else {
			importStmt.Names = append(importStmt.Names, alias)
		}
	}
	p.consumeLineEnd()
	return importStmt
}

func (p *Parser) readDottedName() string {
	var name string
	if p.at(Punctuation) && p.current().Text == "." {
		name = "."
		p.advance()
	}
	for p.at(Name) {
		if name != "" && name != "." {
			name += "."
		}
		name += p.current().Text
		p.advance()
		if p.at(Punctuation) && p.current().Text == "." {
			p.advance()
			continue
		}
		break
	}
	return name
}

func (p *Parser) parseHeader() []Expr {
	var expressions []Expr
	for !p.at(EOF) && !p.at(Newline) && !p.at(Dedent) && !(p.at(Punctuation) && p.current().Text == ":") {
		before := p.pos
		if expression := p.parseExpression(0); expression != nil {
			expressions = append(expressions, expression)
		}
		if p.pos == before {
			p.advance()
		}
	}
	if p.at(Punctuation) && p.current().Text == ":" {
		p.advance()
	} else {
		p.errorf("expected colon after compound statement header")
	}
	return expressions
}

func (p *Parser) parseSuite() []Stmt {
	if p.at(Newline) {
		p.advance()
		for p.at(Newline) {
			p.advance()
		}
		if !p.at(Indent) {
			p.errorf("expected indented block")
			return nil
		}
		p.advance()
		var body []Stmt
		for !p.at(Dedent) && !p.at(EOF) {
			if p.at(Newline) {
				p.advance()
				continue
			}
			before := p.pos
			body = append(body, p.parseStatement()...)
			if p.pos == before {
				p.errorf("parser made no progress in suite")
				p.advance()
			}
		}
		if p.at(Dedent) {
			p.advance()
		}
		return body
	}
	return p.parseSimpleLine()
}

func (p *Parser) parseSimpleLine() []Stmt {
	var statements []Stmt
	for !p.at(EOF) && !p.at(Newline) && !p.at(Dedent) {
		before := p.pos
		expression := p.parseExpression(0)
		if expression != nil {
			if assignment, ok := expression.(*Binary); ok && isAssignmentOperator(assignment.Op) {
				statements = append(statements, &Assignment{
					Targets: []Expr{assignment.Left},
					Value:   assignment.Right,
				})
			} else {
				statements = append(statements, &ExpressionStmt{Value: expression})
			}
		}
		if p.at(Punctuation) && p.current().Text == ";" {
			p.advance()
			continue
		}
		if p.pos == before {
			p.advance()
		}
		if !p.at(Newline) && !p.at(Dedent) && !p.at(EOF) {
			p.errorf("unexpected token %q at end of statement", p.current().Text)
			p.skipLine()
		}
	}
	p.consumeLineEnd()
	return statements
}

func (p *Parser) parseExpression(minPrecedence int) Expr {
	left := p.parsePrefix()
	if left == nil {
		return nil
	}
	for {
		if p.at(Punctuation) {
			switch p.current().Text {
			case ".":
				p.advance()
				if !p.at(Name) {
					p.errorf("expected attribute name")
					return left
				}
				left = &Attribute{Value: left, Name: p.current().Text}
				p.advance()
				continue
			case "(":
				left = p.parseCall(left)
				continue
			case "[", "{":
				left = p.parseCollection(left)
				continue
			}
		}
		op, precedence := p.binaryOperator()
		if precedence < minPrecedence || precedence < 0 {
			break
		}
		p.advance()
		right := p.parseExpression(precedence + 1)
		left = &Binary{Op: op, Left: left, Right: right}
	}
	return left
}

func (p *Parser) parsePrefix() Expr {
	token := p.current()
	switch token.Kind {
	case Name:
		p.advance()
		switch token.Text {
		case "True", "False", "None":
			return &Literal{Kind: Name, Value: token.Text}
		case "not", "await", "yield":
			return &Unary{Op: token.Text, X: p.parseExpression(3)}
		default:
			return &Identifier{Name: token.Text}
		}
	case String, FString, Number:
		p.advance()
		return &Literal{Kind: token.Kind, Value: token.Text}
	case Operator:
		if token.Text == "+" || token.Text == "-" || token.Text == "~" || token.Text == "*" || token.Text == "**" {
			p.advance()
			return &Unary{Op: token.Text, X: p.parseExpression(11)}
		}
	case Punctuation:
		if token.Text == "(" || token.Text == "[" || token.Text == "{" {
			return p.parseGroupOrCollection()
		}
	}
	return nil
}

func (p *Parser) parseGroupOrCollection() Expr {
	open := p.current().Text
	p.advance()
	close := map[string]string{"(": ")", "[": "]", "{": "}"}[open]
	collection := &Collection{}
	for !p.at(EOF) && !(p.at(Punctuation) && p.current().Text == close) {
		before := p.pos
		expression := p.parseExpression(0)
		if expression != nil {
			collection.Items = append(collection.Items, expression)
		}
		if p.at(Punctuation) && p.current().Text == "," {
			p.advance()
		} else if p.pos == before {
			p.advance()
		} else if !(p.at(Punctuation) && p.current().Text == close) {
			break
		}
	}
	if p.at(Punctuation) && p.current().Text == close {
		p.advance()
	} else {
		p.errorf("expected %s", close)
	}
	if open == "(" && len(collection.Items) == 1 {
		return collection.Items[0]
	}
	return collection
}

func (p *Parser) parseCall(function Expr) Expr {
	p.advance()
	call := &Call{Function: function}
	for !p.at(EOF) && !(p.at(Punctuation) && p.current().Text == ")") {
		before := p.pos
		if argument := p.parseExpression(0); argument != nil {
			call.Args = append(call.Args, argument)
		}
		if p.at(Punctuation) && p.current().Text == "," {
			p.advance()
		} else if p.pos == before {
			p.advance()
		} else if !(p.at(Punctuation) && p.current().Text == ")") {
			p.errorf("expected comma or closing parenthesis in call")
			break
		}
	}
	if p.at(Punctuation) && p.current().Text == ")" {
		p.advance()
	} else {
		p.errorf("expected closing parenthesis in call")
	}
	return call
}

func (p *Parser) parseCollection(base Expr) Expr {
	open := p.current().Text
	p.advance()
	collection := &Collection{Items: []Expr{base}}
	close := "]"
	if open == "{" {
		close = "}"
	}
	for !p.at(EOF) && !(p.at(Punctuation) && p.current().Text == close) {
		before := p.pos
		if item := p.parseExpression(0); item != nil {
			collection.Items = append(collection.Items, item)
		}
		if p.at(Punctuation) && p.current().Text == "," {
			p.advance()
		} else if p.pos == before {
			p.advance()
		} else if !(p.at(Punctuation) && p.current().Text == close) {
			break
		}
	}
	if p.at(Punctuation) && p.current().Text == close {
		p.advance()
	} else {
		p.errorf("expected %s", close)
	}
	return collection
}

func (p *Parser) binaryOperator() (string, int) {
	token := p.current()
	op := token.Text
	if token.Kind == Name && (op == "and" || op == "or" || op == "is" || op == "in") {
		switch op {
		case "or":
			return op, 1
		case "and":
			return op, 2
		default:
			return op, 4
		}
	}
	if token.Kind != Operator {
		return "", -1
	}
	switch op {
	case "=", ":=", "+=", "-=", "*=", "/=", "//=", "%=", "**=", "&=", "|=", "^=", ">>=", "<<=":
		return op, 0
	case "==", "!=", "<", ">", "<=", ">=", "//":
		return op, 4
	case "|":
		return op, 5
	case "^":
		return op, 6
	case "&":
		return op, 7
	case "<<", ">>":
		return op, 8
	case "+", "-":
		return op, 9
	case "*", "/", "%", "@":
		return op, 10
	case "**":
		return op, 12
	}
	return "", -1
}

func (p *Parser) consumeLineEnd() {
	for !p.at(EOF) && !p.at(Newline) && !p.at(Dedent) {
		p.advance()
	}
	if p.at(Newline) {
		p.advance()
	}
}

func (p *Parser) skipLine() {
	p.consumeLineEnd()
}

func (p *Parser) errorf(format string, args ...any) {
	line := p.current().Line
	p.errors = append(p.errors, fmt.Sprintf("line %d: %s", line, fmt.Sprintf(format, args...)))
}

func (p *Parser) current() Token {
	if p.pos >= len(p.tokens) {
		return Token{Kind: EOF}
	}
	return p.tokens[p.pos]
}

func (p *Parser) advance() {
	if p.pos < len(p.tokens) {
		p.pos++
	}
}

func (p *Parser) at(kind TokenKind) bool { return p.current().Kind == kind }

func (p *Parser) atName(name string) bool {
	return p.at(Name) && p.current().Text == name
}

func (p *Parser) peekName(name string) bool {
	return p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].Kind == Name && p.tokens[p.pos+1].Text == name
}

func first(expressions []Expr) Expr {
	if len(expressions) == 0 {
		return nil
	}
	return expressions[0]
}

func isAssignmentOperator(op string) bool {
	switch op {
	case "=", ":=", "+=", "-=", "*=", "/=", "//=", "%=", "**=", "&=", "|=", "^=", ">>=", "<<=":
		return true
	default:
		return false
	}
}
