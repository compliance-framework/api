package params

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"text/template/parse"
)

// mapVariables are template variables that hold a map: a chain that extends one
// (`.Subject.Labels.team`) reads one of its keys, which isn't declared one by one.
var mapVariables = []string{"Subject.Labels"}

// templateName is the name templates are parsed under; parse errors carry it, and
// CheckTemplate strips it.
const templateName = "t"

// parseErrorPrefix matches the location text/template/parse puts before each error.
var parseErrorPrefix = regexp.MustCompile(`^template: ` + templateName + `:(\d+): `)

// CheckTemplate checks a `format: template` value the way a Go plugin will parse it
// (text/template; docs/effectors/action-parameters.md "Templates"). The template must parse;
// functions aren't checked, since each plugin defines its own. When the node declares
// `x-ccf-variables`, every field chain on the template's data (rooted at the top-level dot,
// or at `$` anywhere) must be a declared variable, or extend a declared map variable
// (`.Subject.Labels.team`). Inside `range` and `with` the dot is something else, so chains on
// it there aren't checked. Names compare without their leading dot. Errors have Path "".
func CheckTemplate(node *Schema, value string) []FieldError {
	tree := parse.New(templateName)
	tree.Mode = parse.SkipFuncCheck
	if _, err := tree.Parse(value, "", "", map[string]*parse.Tree{}); err != nil {
		return []FieldError{{Message: templateError(value, err)}}
	}
	if node == nil || len(node.Variables) == 0 || tree.Root == nil {
		return nil
	}
	known := make([]string, 0, len(node.Variables))
	for _, v := range node.Variables {
		known = append(known, strings.TrimPrefix(v.Name, "."))
	}
	c := &templateChecker{known: known, seen: map[string]bool{}}
	c.walk(tree.Root, true)
	return c.errs
}

// templateError is a parse error without the parser's template name: "template: unclosed
// action", or "template: line 2: ..." for a template of several lines.
func templateError(value string, err error) string {
	msg := err.Error()
	m := parseErrorPrefix.FindStringSubmatch(msg)
	if m == nil {
		return "template: " + strings.TrimPrefix(msg, "template: ")
	}
	rest := msg[len(m[0]):]
	if strings.Contains(value, "\n") {
		return fmt.Sprintf("template: line %s: %s", m[1], rest)
	}
	return "template: " + rest
}

type templateChecker struct {
	known []string
	seen  map[string]bool
	errs  []FieldError
}

// walk checks node's chains; dotIsRoot reports whether the dot is the template's data there.
func (c *templateChecker) walk(node parse.Node, dotIsRoot bool) {
	switch n := node.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, child := range n.Nodes {
			c.walk(child, dotIsRoot)
		}
	case *parse.ActionNode:
		c.walk(n.Pipe, dotIsRoot)
	case *parse.IfNode:
		c.branch(&n.BranchNode, dotIsRoot, dotIsRoot)
	case *parse.RangeNode:
		c.branch(&n.BranchNode, dotIsRoot, false)
	case *parse.WithNode:
		c.branch(&n.BranchNode, dotIsRoot, false)
	case *parse.TemplateNode:
		c.walk(n.Pipe, dotIsRoot)
	case *parse.PipeNode:
		if n == nil {
			return
		}
		for _, cmd := range n.Cmds {
			c.walk(cmd, dotIsRoot)
		}
	case *parse.CommandNode:
		for _, arg := range n.Args {
			c.walk(arg, dotIsRoot)
		}
	case *parse.FieldNode:
		if dotIsRoot {
			c.check(n.Ident)
		}
	case *parse.VariableNode:
		// $ is always the template's data; $x is a variable the template declared.
		if len(n.Ident) > 1 && n.Ident[0] == "$" {
			c.check(n.Ident[1:])
		}
	case *parse.ChainNode:
		// (pipeline).Field: the pipeline is checked, the field is on its result.
		c.walk(n.Node, dotIsRoot)
	}
}

// branch walks an if, range or with: its pipeline and else list see the outer dot, its body
// sees bodyDotIsRoot.
func (c *templateChecker) branch(n *parse.BranchNode, dotIsRoot, bodyDotIsRoot bool) {
	c.walk(n.Pipe, dotIsRoot)
	c.walk(n.List, bodyDotIsRoot)
	c.walk(n.ElseList, dotIsRoot)
}

func (c *templateChecker) check(ident []string) {
	name := strings.Join(ident, ".")
	if c.allowed(name) || c.seen[name] {
		return
	}
	c.seen[name] = true
	list := make([]string, len(c.known))
	for i, k := range c.known {
		list[i] = "." + k
	}
	c.errs = append(c.errs, FieldError{Message: fmt.Sprintf("template: unknown variable .%s (known: %s)", name, strings.Join(list, ", "))})
}

func (c *templateChecker) allowed(name string) bool {
	if slices.Contains(c.known, name) {
		return true
	}
	for _, m := range mapVariables {
		if slices.Contains(c.known, m) && strings.HasPrefix(name, m+".") {
			return true
		}
	}
	return false
}
