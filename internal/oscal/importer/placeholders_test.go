package importer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// marker is the prop export.PlaceholderProp adds.
const marker = `{"name":"placeholder","ns":"https://compliance-framework.github.io/ns/oscal","value":"true"}`

func TestRemovePlaceholders(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"a document with no placeholder is returned as it is": {
			in:   `{"catalog":{"uuid":"c","groups":[],"props":[{"name":"placeholder","value":"x"}]}}`,
			want: `{"catalog":{"uuid":"c","groups":[],"props":[{"name":"placeholder","value":"x"}]}}`,
		},
		"a placeholder in a list goes, and the list with it when it was the only item": {
			in:   `{"plan-of-action-and-milestones":{"uuid":"p","poam-items":[{"uuid":"i","title":"No items recorded","props":[` + marker + `]}]}}`,
			want: `{"plan-of-action-and-milestones":{"uuid":"p"}}`,
		},
		"other items of the list stay, in order": {
			in:   `{"x":{"users":[{"uuid":"a"},{"uuid":"b","props":[` + marker + `]},{"uuid":"c","props":[{"name":"type","value":"admin"}]}]}}`,
			want: `{"x":{"users":[{"uuid":"a"},{"uuid":"c","props":[{"name":"type","value":"admin"}]}]}}`,
		},
		"a profile import of a placeholder resource goes with the resource": {
			in: `{"profile":{"uuid":"p","imports":[{"href":"#r1","include-all":{}},{"href":"#r2","include-all":{}}],
				"back-matter":{"resources":[{"uuid":"r1","props":[` + marker + `]},{"uuid":"r2"}]}}}`,
			want: `{"profile":{"uuid":"p","imports":[{"href":"#r2","include-all":{}}],"back-matter":{"resources":[{"uuid":"r2"}]}}}`,
		},
		"an import-profile of a placeholder resource keeps an empty href": {
			in: `{"system-security-plan":{"uuid":"s","import-profile":{"href":"#r"},
				"back-matter":{"resources":[{"uuid":"r","props":[` + marker + `]}]}}}`,
			want: `{"system-security-plan":{"uuid":"s","import-profile":{"href":""},"back-matter":{}}}`,
		},
		"a placeholder object that is a member's value goes": {
			in:   `{"x":{"uuid":"a","status":{"state":"other","props":[` + marker + `]}}}`,
			want: `{"x":{"uuid":"a"}}`,
		},
		"nested placeholders and links to them go": {
			in: `{"x":{"results":[{"uuid":"r","reviewed-controls":{"control-selections":[{"include-all":{},"props":[` + marker + `]}]},
				"links":[{"href":"#t","rel":"reference"},{"href":"https://example.com"}],"tasks":[{"uuid":"t","props":[` + marker + `]}]}]}}`,
			want: `{"x":{"results":[{"uuid":"r","reviewed-controls":{},"links":[{"href":"https://example.com"}]}]}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := removePlaceholders([]byte(tc.in))
			require.NoError(t, err)
			require.JSONEq(t, tc.want, string(got))
		})
	}
}
