// Package targets implements the effector target grammar shared by the CCF API and agent:
// target identities (`scheme:value`), target patterns (`scheme:glob`) with include/exclude
// allowlists, scheme `value-pattern` checks, and effector base-URL normalisation.
//
// Both sides import this package so the API never accepts a target the agent then refuses.
// The grammar is defined in docs/effectors/effector-interface.md ("Target pattern grammar").
//
// The package does no I/O and has no dependencies outside the standard library.
package targets

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Errors returned (wrapped) by the parsers.
var (
	ErrInvalidIdentity     = errors.New("invalid target identity")
	ErrInvalidScheme       = errors.New("invalid target scheme")
	ErrInvalidPattern      = errors.New("invalid target pattern")
	ErrInvalidValuePattern = errors.New("invalid value-pattern")
)

// schemeRE is the scheme grammar: a lowercase letter, then lowercase letters, digits or '-'.
var schemeRE = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// ValidScheme reports whether s is a well-formed scheme name.
func ValidScheme(s string) bool {
	return schemeRE.MatchString(s)
}

// Identity is a parsed target identity, `scheme:value`.
type Identity struct {
	Scheme string
	Value  string
}

// String returns the identity in its `scheme:value` form.
func (i Identity) String() string {
	return i.Scheme + ":" + i.Value
}

// ParseIdentity parses `scheme:value`. The first ':' separates scheme and value; the value
// may contain further ':'. The scheme must match [a-z][a-z0-9-]* and the value must be a
// non-empty string of printable characters.
func ParseIdentity(s string) (Identity, error) {
	scheme, value, ok := strings.Cut(s, ":")
	if !ok {
		return Identity{}, fmt.Errorf("%w %q: missing ':' between scheme and value", ErrInvalidIdentity, s)
	}
	if !ValidScheme(scheme) {
		return Identity{}, fmt.Errorf("%w %q: %w %q (must match [a-z][a-z0-9-]*)", ErrInvalidIdentity, s, ErrInvalidScheme, scheme)
	}
	if err := checkPrintable(value); err != nil {
		return Identity{}, fmt.Errorf("%w %q: value %w", ErrInvalidIdentity, s, err)
	}
	return Identity{Scheme: scheme, Value: value}, nil
}

// checkPrintable reports an error unless v is non-empty, valid UTF-8 and printable.
func checkPrintable(v string) error {
	if v == "" {
		return errors.New("is empty")
	}
	if !utf8.ValidString(v) {
		return errors.New("is not valid UTF-8")
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("contains non-printable character %U", r)
		}
	}
	return nil
}

// tokenKind is one element of a compiled glob.
type tokenKind uint8

const (
	tokLiteral    tokenKind = iota // one literal rune
	tokStar                        // '*': any run of runes except '/'
	tokDoubleStar                  // '**': any run of runes, including '/'
	tokQuestion                    // '?': one rune except '/'
)

type token struct {
	kind tokenKind
	r    rune
}

// Pattern is a compiled target pattern, `scheme:glob`.
type Pattern struct {
	Scheme string
	Glob   string
	tokens []token
}

// String returns the pattern as written.
func (p Pattern) String() string {
	return p.Scheme + ":" + p.Glob
}

// ParsePattern compiles `scheme:glob`. The scheme is matched exactly (no wildcards). In the
// glob, `*` matches any run of characters except '/', `**` any run including '/', `?` one
// character except '/', and `\` escapes the next character. The glob must be non-empty and
// printable, and must not end with an unescaped `\`.
func ParsePattern(s string) (Pattern, error) {
	scheme, glob, ok := strings.Cut(s, ":")
	if !ok {
		return Pattern{}, fmt.Errorf("%w %q: missing ':' between scheme and glob", ErrInvalidPattern, s)
	}
	if !ValidScheme(scheme) {
		return Pattern{}, fmt.Errorf("%w %q: %w %q (must match [a-z][a-z0-9-]*, no wildcards)", ErrInvalidPattern, s, ErrInvalidScheme, scheme)
	}
	if err := checkPrintable(glob); err != nil {
		return Pattern{}, fmt.Errorf("%w %q: glob %w", ErrInvalidPattern, s, err)
	}
	runes := []rune(glob)
	tokens := make([]token, 0, len(runes))
	for i := 0; i < len(runes); i++ {
		switch r := runes[i]; r {
		case '\\':
			if i+1 >= len(runes) {
				return Pattern{}, fmt.Errorf("%w %q: trailing '\\' escapes nothing", ErrInvalidPattern, s)
			}
			i++
			tokens = append(tokens, token{kind: tokLiteral, r: runes[i]})
		case '*':
			if i+1 < len(runes) && runes[i+1] == '*' {
				i++
				tokens = append(tokens, token{kind: tokDoubleStar})
			} else {
				tokens = append(tokens, token{kind: tokStar})
			}
		case '?':
			tokens = append(tokens, token{kind: tokQuestion})
		default:
			tokens = append(tokens, token{kind: tokLiteral, r: r})
		}
	}
	return Pattern{Scheme: scheme, Glob: glob, tokens: tokens}, nil
}

// MustParsePattern is ParsePattern that panics on error, for tests and constants.
func MustParsePattern(s string) Pattern {
	p, err := ParsePattern(s)
	if err != nil {
		panic(err)
	}
	return p
}

// Match reports whether id is in p's scheme and its whole value matches p's glob,
// case-sensitively.
func (p Pattern) Match(id Identity) bool {
	if id.Scheme != p.Scheme {
		return false
	}
	return matchGlob(p.tokens, []rune(id.Value))
}

// MatchString parses identity and matches it. A malformed identity never matches.
func (p Pattern) MatchString(identity string) bool {
	id, err := ParseIdentity(identity)
	if err != nil {
		return false
	}
	return p.Match(id)
}

// matchGlob matches the whole value against the tokens with an O(len(tokens)*len(value))
// dynamic program, so adversarial patterns cannot cause exponential backtracking.
func matchGlob(tokens []token, value []rune) bool {
	n := len(value)
	// cur[j]: tokens[:i] match value[:j].
	cur := make([]bool, n+1)
	next := make([]bool, n+1)
	cur[0] = true
	for _, t := range tokens {
		clear(next)
		switch t.kind {
		case tokLiteral:
			for j := 0; j < n; j++ {
				if cur[j] && value[j] == t.r {
					next[j+1] = true
				}
			}
		case tokQuestion:
			for j := 0; j < n; j++ {
				if cur[j] && value[j] != '/' {
					next[j+1] = true
				}
			}
		case tokStar:
			for j := 0; j <= n; j++ {
				switch {
				case cur[j]:
					next[j] = true
				case j > 0 && next[j-1] && value[j-1] != '/':
					next[j] = true
				}
			}
		case tokDoubleStar:
			for j := 0; j <= n; j++ {
				if cur[j] || (j > 0 && next[j-1]) {
					next[j] = true
				}
			}
		}
		cur, next = next, cur
	}
	return cur[n]
}

// Matcher is an include/exclude allowlist of patterns.
type Matcher struct {
	Include []Pattern
	Exclude []Pattern
}

// NewMatcher compiles include and exclude patterns. Errors from every malformed pattern are
// joined.
func NewMatcher(include, exclude []string) (*Matcher, error) {
	m := &Matcher{}
	var errs []error
	for _, s := range include {
		p, err := ParsePattern(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("include: %w", err))
			continue
		}
		m.Include = append(m.Include, p)
	}
	for _, s := range exclude {
		p, err := ParsePattern(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("exclude: %w", err))
			continue
		}
		m.Exclude = append(m.Exclude, p)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return m, nil
}

// Allows reports whether id matches at least one include pattern and no exclude pattern.
// A nil Matcher or one without include patterns allows nothing.
func (m *Matcher) Allows(id Identity) bool {
	if m == nil {
		return false
	}
	included := false
	for _, p := range m.Include {
		if p.Match(id) {
			included = true
			break
		}
	}
	if !included {
		return false
	}
	for _, p := range m.Exclude {
		if p.Match(id) {
			return false
		}
	}
	return true
}

// AllowsString parses identity and checks it with Allows. A malformed identity is never
// allowed.
func (m *Matcher) AllowsString(identity string) bool {
	id, err := ParseIdentity(identity)
	if err != nil {
		return false
	}
	return m.Allows(id)
}

// Schemes returns the distinct schemes used by the include and exclude patterns, in first-use
// order. The API uses it to reject patterns whose scheme isn't in an action's target-schemes.
func (m *Matcher) Schemes() []string {
	if m == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, ps := range [][]Pattern{m.Include, m.Exclude} {
		for _, p := range ps {
			if !seen[p.Scheme] {
				seen[p.Scheme] = true
				out = append(out, p.Scheme)
			}
		}
	}
	return out
}

// ValuePattern is a compiled scheme value-pattern: an RE2 expression matched against the
// whole value.
type ValuePattern struct {
	expr string
	re   *regexp.Regexp
}

// CompileValuePattern compiles expr as RE2, anchored at both ends (`^(?:expr)$`), so a
// pattern written without anchors still has to match the whole value. expr must be valid
// RE2 on its own: one that only balances inside the wrapper (`a)|(.*`) would escape the
// anchors.
func CompileValuePattern(expr string) (*ValuePattern, error) {
	if expr == "" {
		return nil, fmt.Errorf("%w: empty", ErrInvalidValuePattern)
	}
	if _, err := regexp.Compile(expr); err != nil {
		return nil, fmt.Errorf("%w %q: %w", ErrInvalidValuePattern, expr, err)
	}
	re, err := regexp.Compile(`^(?:` + expr + `)$`)
	if err != nil {
		return nil, fmt.Errorf("%w %q: %w", ErrInvalidValuePattern, expr, err)
	}
	return &ValuePattern{expr: expr, re: re}, nil
}

// String returns the expression as written.
func (v *ValuePattern) String() string {
	return v.expr
}

// MatchValue reports whether the whole value matches.
func (v *ValuePattern) MatchValue(value string) bool {
	return v.re.MatchString(value)
}
