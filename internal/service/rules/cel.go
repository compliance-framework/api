// Package rules compiles and evaluates effector rules (docs/effectors/triggers.md): the CEL
// environment of each source, its subject documents, and rule evaluation against them.
package rules

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/api/internal/config"
	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/checker"
	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/ext"
)

// Expression kinds, which decide the type an expression must return.
const (
	ExprWhen   = "when"   // bool
	ExprTarget = "target" // string or list(string)
)

// Size bounds the cost estimator assumes for subject data. Lists and maps in subject
// documents are complete, so these are estimates, not limits.
const (
	estimatedMaxStringSize = 1024
	estimatedMaxListSize   = 64
)

// evidenceSubjectCELType is the CEL type name NativeTypes gives EvidenceSubject.
var evidenceSubjectCELType = "rules.EvidenceSubject"

// Issue is one compile error or warning, with its position in the expression (1-based; 0
// when unknown).
type Issue struct {
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message"`
}

func (i Issue) String() string {
	if i.Line > 0 {
		return fmt.Sprintf("line %d, col %d: %s", i.Line, i.Column, i.Message)
	}
	return i.Message
}

// CompileError is a rejected expression: it doesn't compile, type-check, return the right
// type, or fit the cost limit.
type CompileError struct {
	Expr   string
	Issues []Issue
}

func (e *CompileError) Error() string {
	msgs := make([]string, 0, len(e.Issues))
	for _, i := range e.Issues {
		msgs = append(msgs, i.String())
	}
	return strings.Join(msgs, "; ")
}

// Compiled is a checked, costed expression ready to evaluate.
type Compiled struct {
	Expr    string
	Kind    string
	Program cel.Program
	Cost    checker.CostEstimate
	// UsesNow: the expression references `now`, so its result can change without a write.
	UsesNow bool
	// partial evaluates with `now` unknown (UsesNow only), for DependsOnNow.
	partial cel.Program
	// Warnings are non-fatal findings, such as unguarded map lookups.
	Warnings []Issue
}

// Env is the CEL environment of a source, with a compiled-program cache.
type Env struct {
	env       *cel.Env
	costLimit uint64

	mu    sync.Mutex
	cache map[string]*Compiled
}

const maxCachedPrograms = 1024

// NewEvidenceEnv builds the evidence source's CEL environment: `subject` (EvidenceSubject),
// `now` (timestamp), the standard library and the strings, lists and math extensions.
func NewEvidenceEnv(costLimit uint64) (*Env, error) {
	if costLimit == 0 {
		costLimit = config.DefaultCELCostLimit
	}
	env, err := cel.NewEnv(
		ext.NativeTypes(
			reflect.TypeFor[EvidenceSubject](),
			reflect.TypeFor[EvidenceSubjectRef](),
			reflect.TypeFor[EvidenceProp](),
			reflect.TypeFor[EvidenceLink](),
			reflect.TypeFor[EvidenceComponent](),
			ext.ParseStructTags(true),
		),
		cel.Variable("subject", cel.ObjectType(evidenceSubjectCELType)),
		cel.Variable("now", cel.TimestampType),
		ext.Strings(),
		ext.Lists(),
		ext.Math(),
	)
	if err != nil {
		return nil, fmt.Errorf("evidence CEL environment: %w", err)
	}
	return &Env{env: env, costLimit: costLimit, cache: map[string]*Compiled{}}, nil
}

// CostLimit is the estimated and runtime cost limit.
func (e *Env) CostLimit() uint64 { return e.costLimit }

// Compile compiles, type-checks and costs an expression of the given kind. Results are
// cached by kind and text.
func (e *Env) Compile(kind, expr string) (*Compiled, error) {
	key := kind + "\x00" + expr
	e.mu.Lock()
	if c, ok := e.cache[key]; ok {
		e.mu.Unlock()
		return c, nil
	}
	e.mu.Unlock()

	c, err := e.compile(kind, expr)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	if len(e.cache) >= maxCachedPrograms {
		e.cache = map[string]*Compiled{}
	}
	e.cache[key] = c
	e.mu.Unlock()
	return c, nil
}

func (e *Env) compile(kind, expr string) (*Compiled, error) {
	if strings.TrimSpace(expr) == "" {
		return nil, &CompileError{Expr: expr, Issues: []Issue{{Message: "expression is empty"}}}
	}
	checked, iss := e.env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, &CompileError{Expr: expr, Issues: issuesFrom(iss)}
	}

	out := checked.OutputType()
	switch kind {
	case ExprWhen:
		if !out.IsExactType(types.BoolType) {
			return nil, &CompileError{Expr: expr, Issues: []Issue{{Message: fmt.Sprintf("expression returns %s, expected bool", out)}}}
		}
	case ExprTarget:
		if !out.IsExactType(types.StringType) && !out.IsExactType(types.NewListType(types.StringType)) {
			return nil, &CompileError{Expr: expr, Issues: []Issue{{Message: fmt.Sprintf("expression returns %s, expected string or list(string)", out)}}}
		}
	default:
		return nil, fmt.Errorf("unknown expression kind %q", kind)
	}

	cost, err := e.env.EstimateCost(checked, sizeEstimator{})
	if err != nil {
		return nil, &CompileError{Expr: expr, Issues: []Issue{{Message: "cost estimate: " + err.Error()}}}
	}
	if cost.Max > e.costLimit {
		return nil, &CompileError{Expr: expr, Issues: []Issue{{Message: fmt.Sprintf("estimated cost %d exceeds the limit %d", cost.Max, e.costLimit)}}}
	}

	prg, err := e.env.Program(checked, cel.CostLimit(e.costLimit), cel.EvalOptions(cel.OptOptimize))
	if err != nil {
		return nil, &CompileError{Expr: expr, Issues: []Issue{{Message: err.Error()}}}
	}
	native := checked.NativeRep()
	c := &Compiled{
		Expr:     expr,
		Kind:     kind,
		Program:  prg,
		Cost:     cost,
		UsesNow:  referencesVariable(native, "now"),
		Warnings: unguardedMapLookups(native),
	}
	if c.UsesNow {
		partial, err := e.env.Program(checked, cel.CostLimit(e.costLimit), cel.EvalOptions(cel.OptPartialEval))
		if err != nil {
			return nil, &CompileError{Expr: expr, Issues: []Issue{{Message: err.Error()}}}
		}
		c.partial = partial
	}
	return c, nil
}

// DependsOnNow reports whether the expression's result for this subject depends on `now`:
// evaluated with `now` unknown (partial evaluation), the result is unknown. Such a subject
// can change result without a write and needs re-evaluating as time passes (the LLD's
// rules.sweep); a subject whose result is decided by its data alone doesn't. An evaluation error counts as dependent.
func (c *Compiled) DependsOnNow(subject *EvidenceSubject) bool {
	if !c.UsesNow {
		return false
	}
	if c.partial == nil {
		return true
	}
	if subject == nil {
		subject = &EvidenceSubject{}
	}
	act, err := cel.PartialVars(map[string]any{"subject": subject}, cel.AttributePattern("now"))
	if err != nil {
		return true
	}
	val, _, err := c.partial.Eval(act)
	if err != nil {
		return true
	}
	return types.IsUnknown(val)
}

func issuesFrom(iss *cel.Issues) []Issue {
	var out []Issue
	for _, err := range iss.Errors() {
		loc := err.Location
		issue := Issue{Message: err.Message}
		if loc != nil && loc.Line() > 0 {
			issue.Line = loc.Line()
			issue.Column = loc.Column() + 1
		}
		out = append(out, issue)
	}
	if len(out) == 0 {
		out = append(out, Issue{Message: iss.String()})
	}
	return out
}

// sizeEstimator bounds strings, lists and maps of the subject document for cost estimates.
type sizeEstimator struct{}

func (sizeEstimator) EstimateSize(element checker.AstNode) *checker.SizeEstimate {
	t := element.Type()
	if t == nil {
		return nil
	}
	switch t.Kind() {
	case types.StringKind, types.BytesKind:
		return &checker.SizeEstimate{Min: 0, Max: estimatedMaxStringSize}
	case types.ListKind, types.MapKind:
		return &checker.SizeEstimate{Min: 0, Max: estimatedMaxListSize}
	}
	return nil
}

func (sizeEstimator) EstimateCallCost(string, string, *checker.AstNode, []checker.AstNode) *checker.CallEstimate {
	return nil
}

// Activation is what an expression is evaluated against.
type Activation struct {
	Subject *EvidenceSubject
	Now     time.Time
}

// ErrResultType is an evaluation result of an unexpected type.
var ErrResultType = errors.New("unexpected result type")

// EvalBool evaluates a when expression.
func (c *Compiled) EvalBool(a Activation) (bool, error) {
	val, err := c.eval(a)
	if err != nil {
		return false, err
	}
	b, ok := val.Value().(bool)
	if !ok {
		return false, fmt.Errorf("%w: %s", ErrResultType, val.Type())
	}
	return b, nil
}

// EvalTargets evaluates a target expression into identities (one, or a list).
func (c *Compiled) EvalTargets(a Activation) ([]string, error) {
	val, err := c.eval(a)
	if err != nil {
		return nil, err
	}
	switch v := val.Value().(type) {
	case string:
		return []string{v}, nil
	}
	native, err := val.ConvertToNative(reflect.TypeFor[[]string]())
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrResultType, val.Type())
	}
	return native.([]string), nil
}

func (c *Compiled) eval(a Activation) (ref.Val, error) {
	now := a.Now
	if now.IsZero() {
		now = time.Now()
	}
	subject := a.Subject
	if subject == nil {
		subject = &EvidenceSubject{}
	}
	val, _, err := c.Program.Eval(map[string]any{"subject": subject, "now": now.UTC()})
	if err != nil {
		return nil, err
	}
	return val, nil
}

// referencesVariable reports whether the expression reads a top-level variable.
func referencesVariable(a *ast.AST, name string) bool {
	found := false
	ast.PostOrderVisit(a.Expr(), ast.NewExprVisitor(func(e ast.Expr) {
		if e.Kind() == ast.IdentKind && e.AsIdent() == name {
			found = true
		}
	}))
	return found
}

// unguardedMapLookups warns about map lookups with a literal key, `map["key"]` or the dotted
// `map.key`, that the expression never guards with `key in map` (or has(map.key)): they fail
// on subjects without the key.
func unguardedMapLookups(a *ast.AST) []Issue {
	type lookup struct{ operand, key string }
	type found struct {
		lookup
		text string // the lookup as written: subject.labels["team"] or subject.labels.team
		pos  int64
	}
	var lookups []found
	guards := map[lookup]bool{}

	ast.PostOrderVisit(a.Expr(), ast.NewExprVisitor(func(e ast.Expr) {
		switch e.Kind() {
		case ast.CallKind:
			call := e.AsCall()
			args := call.Args()
			switch call.FunctionName() {
			case "_[_]":
				if len(args) != 2 || args[1].Kind() != ast.LiteralKind {
					return
				}
				key, ok := args[1].AsLiteral().Value().(string)
				if !ok || a.GetType(args[0].ID()).Kind() != types.MapKind {
					return
				}
				operand := renderOperand(args[0])
				lookups = append(lookups, found{lookup{operand, key}, fmt.Sprintf("%s[%q]", operand, key), e.ID()})
			case "@in":
				if len(args) != 2 || args[0].Kind() != ast.LiteralKind {
					return
				}
				if key, ok := args[0].AsLiteral().Value().(string); ok {
					guards[lookup{operand: renderOperand(args[1]), key: key}] = true
				}
			}
		case ast.SelectKind:
			sel := e.AsSelect()
			operand := renderOperand(sel.Operand())
			if sel.IsTestOnly() {
				guards[lookup{operand: operand, key: sel.FieldName()}] = true
				return
			}
			// A field selection on a map reads a key: subject.labels.owner.
			if a.GetType(sel.Operand().ID()).Kind() == types.MapKind {
				lookups = append(lookups, found{lookup{operand, sel.FieldName()}, operand + "." + sel.FieldName(), e.ID()})
			}
		}
	}))

	var out []Issue
	seen := map[lookup]bool{}
	for _, l := range lookups {
		if guards[l.lookup] || seen[l.lookup] || l.operand == "" {
			continue
		}
		seen[l.lookup] = true
		issue := Issue{Message: fmt.Sprintf("%s fails on subjects without the key %q: guard it with %q in %s", l.text, l.key, l.key, l.operand)}
		if loc := a.SourceInfo().GetStartLocation(l.pos); loc.Line() > 0 {
			issue.Line = loc.Line()
			issue.Column = loc.Column() + 1
		}
		out = append(out, issue)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Message < out[j].Message })
	return out
}

// renderOperand renders an identifier or field selection chain (subject.labels, c.labels);
// anything else renders as "".
func renderOperand(e ast.Expr) string {
	switch e.Kind() {
	case ast.IdentKind:
		return e.AsIdent()
	case ast.SelectKind:
		sel := e.AsSelect()
		base := renderOperand(sel.Operand())
		if base == "" {
			return ""
		}
		return base + "." + sel.FieldName()
	}
	return ""
}
