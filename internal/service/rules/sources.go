package rules

import (
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/compliance-framework/api/internal/authz"
	"github.com/compliance-framework/api/internal/service/relational/effectors"
)

// Source describes one source to rule authors: its subject type, the variables and
// functions its expressions can use, and the rule kinds it supports. It is the one
// definition the rule editor and rule validation share (docs/effectors/lld/api.md, CEL
// environment).
type Source struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Kinds are the rule kinds the source supports (state, event).
	Kinds []string `json:"kinds"`
	// AuthzResource is the resource a user needs type-level read on to save a rule over it.
	AuthzResource string     `json:"authz-resource"`
	Subject       string     `json:"subject"`
	Variables     []Field    `json:"variables"`
	Types         []TypeDecl `json:"types"`
	Events        []TypeDecl `json:"events"`
	Functions     []Function `json:"functions"`
	Extensions    []string   `json:"extensions"`
}

// TypeDecl is a declared object type and its fields.
type TypeDecl struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Fields      []Field `json:"fields"`
}

// Field is a variable or a field, with its CEL type.
type Field struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Optional    bool   `json:"optional,omitempty"`
	Description string `json:"description"`
}

// Function is a source-specific function (none in phase 1).
type Function struct {
	Name        string `json:"name"`
	Signature   string `json:"signature"`
	Description string `json:"description"`
}

// evidenceTypeNames are the names shown for the evidence source's Go types.
var evidenceTypeNames = map[reflect.Type]string{
	reflect.TypeFor[EvidenceSubject]():    "Subject",
	reflect.TypeFor[EvidenceSubjectRef](): "SubjectRef",
	reflect.TypeFor[EvidenceProp]():       "Prop",
	reflect.TypeFor[EvidenceLink]():       "Link",
	reflect.TypeFor[EvidenceComponent]():  "Component",
}

var evidenceTypeDescriptions = map[string]string{
	"Subject":    "An evidence stream (all evidence sharing a stream UUID), as of its latest evidence.",
	"SubjectRef": "A subject the evidence is about: a component, party, user or other OSCAL subject.",
	"Prop":       "An OSCAL property.",
	"Link":       "An OSCAL link.",
	"Component":  "A component the evidence is about. A component's identity in CCF is its identity labels.",
}

// evidenceFieldDescriptions describe every field, keyed "Type.field".
var evidenceFieldDescriptions = map[string]string{
	"Subject.id":              "The stream UUID.",
	"Subject.title":           "Title of the latest evidence.",
	"Subject.status":          "OSCAL objective status of the latest evidence: satisfied, not-satisfied, or another state the plugin reports. expired once the latest evidence has expired (now is at or past expires), until new evidence arrives.",
	"Subject.reported_status": "OSCAL objective status the latest evidence reported, even after it expired.",
	"Subject.labels":          "Labels of the latest evidence.",
	"Subject.start":           "When collection of the latest evidence started.",
	"Subject.end":             "When collection of the latest evidence ended. Every collection run changes it.",
	"Subject.expires":         "When the latest evidence expires; from then on the stream is expired. Check has(subject.expires) first.",
	"Subject.subjects":        "The subjects the latest evidence is about. Targets are built from these.",
	"Subject.components":      "The components the latest evidence is about, with their identity labels.",
	"SubjectRef.id":           "The subject's UUID.",
	"SubjectRef.type":         "The OSCAL subject type, for example component.",
	"SubjectRef.title":        "The subject's title.",
	"SubjectRef.props":        "The subject's properties.",
	"SubjectRef.links":        "The subject's links.",
	"Prop.name":               "Property name.",
	"Prop.ns":                 "Property namespace; absent for the OSCAL namespace.",
	"Prop.value":              "Property value.",
	"Link.href":               "Link target.",
	"Link.rel":                "Link relation, when given.",
	"Component.id":            "The component's UUID.",
	"Component.title":         "The component's title.",
	"Component.labels":        "The component's identity labels.",
}

// optionalFields are fields that may be absent (has() is false).
var optionalFields = map[string]bool{
	"Subject.expires": true,
	"Prop.ns":         true,
	"Link.rel":        true,
}

// Sources lists every source rules can watch. Phase 1 has the evidence source with state
// rules only.
func Sources() []Source {
	return []Source{evidenceSource()}
}

// SourceByName returns a source by name.
func SourceByName(name string) (Source, bool) {
	for _, s := range Sources() {
		if s.Name == name {
			return s, true
		}
	}
	return Source{}, false
}

func evidenceSource() Source {
	order := []reflect.Type{
		reflect.TypeFor[EvidenceSubject](),
		reflect.TypeFor[EvidenceSubjectRef](),
		reflect.TypeFor[EvidenceProp](),
		reflect.TypeFor[EvidenceLink](),
		reflect.TypeFor[EvidenceComponent](),
	}
	decls := make([]TypeDecl, 0, len(order))
	for _, t := range order {
		decls = append(decls, describeType(t))
	}
	return Source{
		Name:          effectors.SourceEvidence,
		Description:   "Evidence streams. A stream changes on every collection run; each change re-evaluates the source's rules for that stream.",
		Kinds:         []string{effectors.RuleKindState},
		AuthzResource: authz.ResourceEvidence,
		Subject:       "Subject",
		Variables: []Field{
			{Name: "subject", Type: "Subject", Description: "The subject being evaluated."},
			{Name: "now", Type: "timestamp", Description: "The evaluation time."},
		},
		Types:      decls,
		Events:     []TypeDecl{},
		Functions:  []Function{},
		Extensions: []string{"strings", "lists", "math"},
	}
}

func describeType(t reflect.Type) TypeDecl {
	name := evidenceTypeNames[t]
	decl := TypeDecl{Name: name, Description: evidenceTypeDescriptions[name], Fields: []Field{}}
	for i := range t.NumField() {
		f := t.Field(i)
		celName := strings.Split(f.Tag.Get("cel"), ",")[0]
		key := name + "." + celName
		decl.Fields = append(decl.Fields, Field{
			Name:        celName,
			Type:        celTypeName(f.Type),
			Optional:    optionalFields[key],
			Description: evidenceFieldDescriptions[key],
		})
	}
	return decl
}

func celTypeName(t reflect.Type) string {
	if t == reflect.TypeFor[time.Time]() {
		return "timestamp"
	}
	if t == reflect.TypeFor[time.Duration]() {
		return "duration"
	}
	if name, ok := evidenceTypeNames[t]; ok {
		return name
	}
	switch t.Kind() {
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "bool"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return "int"
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "uint"
	case reflect.Float32, reflect.Float64:
		return "double"
	case reflect.Slice:
		return fmt.Sprintf("list(%s)", celTypeName(t.Elem()))
	case reflect.Map:
		return fmt.Sprintf("map(%s, %s)", celTypeName(t.Key()), celTypeName(t.Elem()))
	}
	return "dyn"
}
