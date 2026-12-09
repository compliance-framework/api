package params

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func templateNode(vars ...string) *Schema {
	n := &Schema{Type: TypeString, Format: FormatTemplate}
	for _, v := range vars {
		n.Variables = append(n.Variables, Variable{Name: v})
	}
	return n
}

func TestCheckTemplate(t *testing.T) {
	slack := templateNode(".Rule", ".Transition", ".Subject.Title", ".Subject.Labels", "Subject.URL")
	cases := []struct {
		name  string
		node  *Schema
		value string
		want  []string // substrings of each error, in order; none: valid
	}{
		{"plain text", slack, "Failing", nil},
		{"known variable", slack, "{{.Subject.Title}} in {{.Rule}}", nil},
		{"declared without a leading dot", slack, "{{.Subject.URL}}", nil},
		{"unclosed action", slack, "{{.Subject.Title", []string{"template: unclosed action"}},
		{"unclosed action, line", slack, "a\n{{.Subject.Title", []string{"template: line 2: unclosed action"}},
		{"unknown variable", slack, "{{.Nope}}", []string{"template: unknown variable .Nope (known: .Rule, .Transition, .Subject.Title, .Subject.Labels, .Subject.URL)"}},
		{"unknown variable reported once", slack, "{{.Nope}} {{.Nope}} {{.Subject.Nope}}", []string{"unknown variable .Nope ", "unknown variable .Subject.Nope "}},
		{"parent of a variable", slack, "{{.Subject}}", []string{"unknown variable .Subject "}},
		{"labels key as a field", slack, "{{.Subject.Labels.team}}", nil},
		{"labels key with index", slack, `{{index .Subject.Labels "team"}}`, nil},
		{"function calls", slack, `{{upper .Rule}} {{.Subject.Title | lower | trim}} {{join "," "a"}} {{printf "%s" .Rule}} {{default "x" .Rule}}`, nil},
		{"unknown variable in a function call", slack, `{{upper .Nope}}`, []string{"unknown variable .Nope"}},
		{"range over labels", slack, `{{range $k, $v := .Subject.Labels}}{{$k}}={{$v}} {{.Whatever}}{{end}}`, nil},
		{"range else sees the outer dot", slack, `{{range .Subject.Labels}}{{.}}{{else}}{{.Nope}}{{end}}`, []string{"unknown variable .Nope"}},
		{"with changes the dot", slack, `{{with .Subject.Labels}}{{.team}}{{end}}`, nil},
		{"dollar inside range is the root", slack, `{{range .Subject.Labels}}{{$.Nope}}{{end}}`, []string{"unknown variable .Nope"}},
		{"dollar known", slack, `{{range .Subject.Labels}}{{$.Rule}}{{end}}`, nil},
		{"if keeps the dot", slack, `{{if .Subject.Title}}{{.Nope}}{{end}}`, []string{"unknown variable .Nope"}},
		{"declared variable fields aren't checked", slack, `{{$t := .Subject.Title}}{{$t.Foo}}`, nil},
		{"no variables declared: only parsing", templateNode(), "{{.Anything.At.All}}", nil},
		{"no variables declared: parse error", templateNode(), "{{if}}", []string{"template: missing value for if"}},
		{"nil node: only parsing", nil, "{{.Nope}}", nil},
		{"labels not declared", templateNode(".Rule"), "{{.Subject.Labels.team}}", []string{"unknown variable .Subject.Labels.team"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := CheckTemplate(tc.node, tc.value)
			require.Len(t, errs, len(tc.want), "%v", errs)
			for i, want := range tc.want {
				assert.Equal(t, "", errs[i].Path)
				assert.Contains(t, errs[i].Message, want)
			}
		})
	}
}
