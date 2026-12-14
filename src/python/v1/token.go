package v1

type TokenKind uint8

const (
	Illegal TokenKind = iota
	EOF
	Newline
	Indent
	Dedent
	Name
	String
	FString
	Number
	Punctuation
	Operator
)

type Token struct {
	Kind   TokenKind
	Text   string
	Line   int
	Column int
}
