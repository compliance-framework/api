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
	"unicode/utf8"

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
	// UsesSubject: the expression references `subject`. A target expression that uses
	// neither subject nor now is a constant, checked once on save (ConstantTargetErrors).
	UsesSubject bool
	// partial evaluates with `now` unknown (UsesNow only), for DependsOnNow.
	partial cel.Program
	// Warnings are non-fatal findings: the expression's unguarded map lookups.
	Warnings []Issue
	// lookups are the unguarded map lookups behind Warnings, keyed for WarningsGiven.
	lookups []lookupWarning
	// guards are the map keys that are present whenever the expression is true: the guards
	// of its top-level conjunction (conditions only: kinds that return bool).
	guards map[mapKey]bool
}

// WarningsGiven is Warnings for an expression only evaluated for subjects the condition
// holds for, such as a target expression under its rule's condition (`when` for state rules,
// `if` for event rules): a lookup whose key the condition guards at its top level doesn't
// warn. A nil condition gives Warnings.
func (c *Compiled) WarningsGiven(condition *Compiled) []Issue {
	if condition == nil || len(condition.guards) == 0 {
		return c.Warnings
	}
	var out []Issue
	for _, l := range c.lookups {
		if !condition.guards[l.key] {
			out = append(out, l.issue)
		}
	}
	return out
}

// Env is the CEL environment of a source, with a compiled-program cache.
type Env struct {
	env       *cel.Env
	costLimit uint64
	cache     *programCache
	// noStore: Compile uses cached programs but doesn't add any (Uncached).
	noStore bool
}

// MaxExpressionLength bounds an expression, in characters (Unicode code points): compiling
// costs time and memory in proportion to its length (about 3 s and 3.5 MiB at cel-go's
// default limit of 100,000).
const MaxExpressionLength = 8192

// The program cache holds at most maxCachedPrograms programs, of maxCachedBytes of
// expression text in all (a program's memory grows with its expression's length). When
// either would be exceeded it starts over.
const (
	maxCachedPrograms = 1024
	maxCachedBytes    = 1 << 20
)

type programCache struct {
	mu       sync.Mutex
	programs map[string]*Compiled
	bytes    int
}

func (c *programCache) get(key string) *Compiled {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.programs[key]
}

func (c *programCache) put(key string, p *Compiled) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.programs[key]; ok {
		return
	}
	if len(c.programs) >= maxCachedPrograms || c.bytes+len(key) > maxCachedBytes {
		c.programs, c.bytes = map[string]*Compiled{}, 0
	}
	c.programs[key] = p
	c.bytes += len(key)
}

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
		cel.ParserExpressionSizeLimit(MaxExpressionLength),
	)
	if err != nil {
		return nil, fmt.Errorf("evidence CEL environment: %w", err)
	}
	return &Env{env: env, costLimit: costLimit, cache: &programCache{programs: map[string]*Compiled{}}}, nil
}

// CostLimit is the estimated and runtime cost limit.
func (e *Env) CostLimit() uint64 { return e.costLimit }

// Uncached is the environment with its program cache read-only: Compile returns cached
// programs but adds none. Compiles of expressions that are only previewed use it, so they
// never evict the programs of saved rules.
func (e *Env) Uncached() *Env {
	u := *e
	u.noStore = true
	return &u
}

// CacheSize is how many programs the cache holds, and their expressions' total size in
// bytes.
func (e *Env) CacheSize() (programs, bytes int) {
	e.cache.mu.Lock()
	defer e.cache.mu.Unlock()
	return len(e.cache.programs), e.cache.bytes
}

// Compile compiles, type-checks and costs an expression of the given kind. Results are
// cached by kind and text.
func (e *Env) Compile(kind, expr string) (*Compiled, error) {
	key := kind + "\x00" + expr
	if c := e.cache.get(key); c != nil {
		return c, nil
	}
	c, err := e.compile(kind, expr)
	if err != nil {
		return nil, err
	}
	if !e.noStore {
		e.cache.put(key, c)
	}
	return c, nil
}

func (e *Env) compile(kind, expr string) (*Compiled, error) {
	if strings.TrimSpace(expr) == "" {
		return nil, &CompileError{Expr: expr, Issues: []Issue{{Message: "expression is empty"}}}
	}
	if n := utf8.RuneCountInString(expr); n > MaxExpressionLength {
		return nil, &CompileError{Expr: expr, Issues: []Issue{{Message: fmt.Sprintf("the expression is %d characters long; at most %d are allowed", n, MaxExpressionLength)}}}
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
		Expr:        expr,
		Kind:        kind,
		Program:     prg,
		Cost:        cost,
		UsesNow:     referencesVariable(native, "now"),
		UsesSubject: referencesVariable(native, "subject"),
		lookups:     unguardedMapLookups(native),
	}
	for _, l := range c.lookups {
		c.Warnings = append(c.Warnings, l.issue)
	}
	// Every condition kind (one that returns bool) collects its guards, not just when: a
	// later kind for event rules' if gets them without a change here.
	if out.IsExactType(types.BoolType) {
		c.guards = map[mapKey]bool{}
		conjunctGuards(native.Expr(), iterationVariables(native), c.guards)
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

// mapKey is a literal key of a map operand (subject.labels, "owner"). iter: the operand
// starts from a macro's iteration variable, not one of the expression's variables, so
// `subject.labels` inside `subject.components.map(subject, ...)` is another map than the
// real subject's. A guard matches a lookup only on the same kind of variable (an iteration
// variable's guard still covers the same name in a chained macro:
// `filter(c, "k" in c.labels).map(c, c.labels["k"])`), and a condition's guards, always on
// its variables, never cover a lookup on an iteration variable.
type mapKey struct {
	operand, key string
	iter         bool
}

// lookupWarning is an unguarded map lookup and the warning it gives.
type lookupWarning struct {
	key   mapKey
	issue Issue
}

// unguardedMapLookups finds map lookups with a literal key, `map["key"]` or the dotted
// `map.key`, that the expression never guards with `key in map` (or has(map.key)): they fail
// on subjects without the key.
func unguardedMapLookups(a *ast.AST) []lookupWarning {
	type found struct {
		key  mapKey
		text string // the lookup as written: subject.labels["team"] or subject.labels.team
		pos  int64
	}
	var lookups []found
	guards := map[mapKey]bool{}
	iterVars := iterationVariables(a)

	ast.PostOrderVisit(a.Expr(), ast.NewExprVisitor(func(e ast.Expr) {
		if g, ok := guardOf(e, iterVars); ok {
			guards[g] = true
			return
		}
		switch e.Kind() {
		case ast.CallKind:
			if e.AsCall().FunctionName() != "_[_]" {
				return
			}
			args := e.AsCall().Args()
			if len(args) != 2 || args[1].Kind() != ast.LiteralKind {
				return
			}
			key, ok := args[1].AsLiteral().Value().(string)
			if !ok || a.GetType(args[0].ID()).Kind() != types.MapKind {
				return
			}
			operand := renderOperand(args[0])
			lookups = append(lookups, found{mapKey{operand, key, startsFrom(args[0], iterVars)}, fmt.Sprintf("%s[%q]", operand, key), e.ID()})
		case ast.SelectKind:
			// A field selection on a map reads a key: subject.labels.owner. (has(map.key),
			// the test-only form, is a guard and returned above.)
			sel := e.AsSelect()
			if a.GetType(sel.Operand().ID()).Kind() != types.MapKind {
				return
			}
			operand := renderOperand(sel.Operand())
			lookups = append(lookups, found{mapKey{operand, sel.FieldName(), startsFrom(sel.Operand(), iterVars)}, operand + "." + sel.FieldName(), e.ID()})
		}
	}))

	var out []lookupWarning
	seen := map[mapKey]bool{}
	for _, l := range lookups {
		if guards[l.key] || seen[l.key] || l.key.operand == "" {
			continue
		}
		seen[l.key] = true
		issue := Issue{Message: fmt.Sprintf("%s fails on subjects without the key %q: guard it with %q in %s", l.text, l.key.key, l.key.key, l.key.operand)}
		if loc := a.SourceInfo().GetStartLocation(l.pos); loc.Line() > 0 {
			issue.Line = loc.Line()
			issue.Column = loc.Column() + 1
		}
		out = append(out, lookupWarning{key: l.key, issue: issue})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].issue.Message < out[j].issue.Message })
	return out
}

// guardOf reports the map key e checks for: `"key" in map` or has(map.key). iterVars are the
// expression's iterationVariables.
func guardOf(e ast.Expr, iterVars map[int64]bool) (mapKey, bool) {
	switch e.Kind() {
	case ast.CallKind:
		call := e.AsCall()
		args := call.Args()
		if call.FunctionName() != "@in" || len(args) != 2 || args[0].Kind() != ast.LiteralKind {
			return mapKey{}, false
		}
		if key, ok := args[0].AsLiteral().Value().(string); ok {
			return mapKey{operand: renderOperand(args[1]), key: key, iter: startsFrom(args[1], iterVars)}, true
		}
	case ast.SelectKind:
		if sel := e.AsSelect(); sel.IsTestOnly() {
			return mapKey{operand: renderOperand(sel.Operand()), key: sel.FieldName(), iter: startsFrom(sel.Operand(), iterVars)}, true
		}
	}
	return mapKey{}, false
}

// conjunctGuards collects the guards that hold whenever e is true. It is conservative: it
// only descends through `&&`, so `a && "k" in m` counts, while a guard under `||`, `!`, a
// ternary, a macro or any other call doesn't (it may be false while e is true).
func conjunctGuards(e ast.Expr, iterVars map[int64]bool, into map[mapKey]bool) {
	if g, ok := guardOf(e, iterVars); ok {
		into[g] = true
		return
	}
	if e.Kind() != ast.CallKind || e.AsCall().FunctionName() != "_&&_" {
		return
	}
	for _, arg := range e.AsCall().Args() {
		conjunctGuards(arg, iterVars, into)
	}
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

// startsFrom reports whether an operand's root identifier is one of iterVars.
func startsFrom(e ast.Expr, iterVars map[int64]bool) bool {
	for e.Kind() == ast.SelectKind {
		e = e.AsSelect().Operand()
	}
	return e.Kind() == ast.IdentKind && iterVars[e.ID()]
}

// iterationVariables are the identifiers a comprehension binds: a macro's iteration
// variables in its loop, its accumulator in its loop and result. Such an identifier isn't
// the expression's variable of the same name (`subject` in
// `subject.components.map(subject, ...)`).
func iterationVariables(a *ast.AST) map[int64]bool {
	bound := map[int64]bool{}
	for _, ident := range ast.MatchDescendants(ast.NavigateAST(a), ast.KindMatcher(ast.IdentKind)) {
		name := ident.AsIdent()
		child := ident.ID()
		for p, ok := ident.Parent(); ok; p, ok = p.Parent() {
			if p.Kind() == ast.ComprehensionKind {
				c := p.AsComprehension()
				inLoop := child == c.LoopCondition().ID() || child == c.LoopStep().ID()
				iterVar := name == c.IterVar() || (c.HasIterVar2() && name == c.IterVar2())
				if (inLoop && iterVar) || ((inLoop || child == c.Result().ID()) && name == c.AccuVar()) {
					bound[ident.ID()] = true
					break
				}
			}
			child = p.ID()
		}
	}
	return bound
}
