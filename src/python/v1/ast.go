package v1

type Node interface{ node() }
type Expr interface {
	Node
	expr()
}
type Stmt interface {
	Node
	stmt()
}

type Program struct{ Body []Stmt }

type Identifier struct{ Name string }
type Literal struct {
	Kind  TokenKind
	Value string
}
type Attribute struct {
	Value Expr
	Name  string
}
type Call struct {
	Function Expr
	Args     []Expr
}
type Unary struct {
	Op string
	X  Expr
}
type Binary struct {
	Op    string
	Left  Expr
	Right Expr
}
type Collection struct{ Items []Expr }
type Assignment struct {
	Targets []Expr
	Value   Expr
}

type ExpressionStmt struct{ Value Expr }
type ImportAlias struct {
	Name string
	As   string
}
type ImportStmt struct {
	Module string
	From   string
	Names  []ImportAlias
}
type Conditional struct {
	Test Expr
	Body []Stmt
	Else []Stmt
}
type Loop struct {
	While bool
	Test  Expr
	Body  []Stmt
	Else  []Stmt
}
type FunctionDef struct {
	Header []Expr
	Body   []Stmt
}
type ClassDef struct {
	Header []Expr
	Body   []Stmt
}
type OtherStmt struct {
	Expressions []Expr
	Body        []Stmt
}
type BreakStmt struct{}

func (*Program) node()        {}
func (*Identifier) node()     {}
func (*Literal) node()        {}
func (*Attribute) node()      {}
func (*Call) node()           {}
func (*Unary) node()          {}
func (*Binary) node()         {}
func (*Collection) node()     {}
func (*Assignment) node()     {}
func (*ExpressionStmt) node() {}
func (*ImportStmt) node()     {}
func (*Conditional) node()    {}
func (*Loop) node()           {}
func (*FunctionDef) node()    {}
func (*ClassDef) node()       {}
func (*OtherStmt) node()      {}
func (*BreakStmt) node()      {}

func (*Identifier) expr()     {}
func (*Literal) expr()        {}
func (*Attribute) expr()      {}
func (*Call) expr()           {}
func (*Unary) expr()          {}
func (*Binary) expr()         {}
func (*Collection) expr()     {}
func (*Assignment) expr()     {}
func (*Assignment) stmt()     {}
func (*ExpressionStmt) stmt() {}
func (*ImportStmt) stmt()     {}
func (*Conditional) stmt()    {}
func (*Loop) stmt()           {}
func (*FunctionDef) stmt()    {}
func (*ClassDef) stmt()       {}
func (*OtherStmt) stmt()      {}
func (*BreakStmt) stmt()      {}
