// Package validation checks OSCAL JSON documents against the OSCAL 1.1.3 JSON schema.
//
// CCF's OSCAL model is go-oscal's oscal-1-1-3 types, so every document is validated
// against 1.1.3 whatever oscal-version it claims. The schema is go-oscal's embedded
// "complete" schema, compiled once per process: go-oscal's own Validator recompiles it on
// every call (about 10 ms), which is too slow per request.
//
// The package takes bytes and returns problems. It has no HTTP or database dependencies.
package validation

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	gooscalvalidation "github.com/defenseunicorns/go-oscal/src/pkg/validation"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

// Version is the OSCAL version every document is validated against.
const Version = "1.1.3"

// MaxProblems bounds the problems Validate returns for one document.
const MaxProblems = 100

// Problem is one way a document breaks the schema.
type Problem struct {
	// Pointer is the RFC 6901 JSON pointer of the offending value ("" for the root).
	Pointer string `json:"pointer"`
	// Message says what is wrong with it.
	Message string `json:"message"`
}

func (p Problem) String() string {
	pointer := p.Pointer
	if pointer == "" {
		pointer = "/"
	}
	return pointer + ": " + p.Message
}

// schemas holds the compiled schema of each document type.
type schemas struct {
	// byModel holds the branch of the schema's root oneOf for each document type, keyed by
	// its root key ("catalog", "system-security-plan", ...). Validating a document against
	// its own branch keeps the other branches' "missing property" failures out of the
	// problems.
	byModel map[string]*jsonschema.Schema
	// models lists the keys of byModel, sorted, for messages.
	models string
}

var (
	compileOnce sync.Once
	compiled    *schemas
	compileErr  error

	printer = message.NewPrinter(language.English)
)

// schemaStub is the smallest document go-oscal accepts when asked for its schema: it
// only needs to name a model.
var schemaStub = []byte(`{"catalog":{}}`)

func schema() (*schemas, error) {
	compileOnce.Do(func() {
		compiled, compileErr = compile()
	})
	return compiled, compileErr
}

// compile builds the 1.1.3 schema from go-oscal's embedded copy. go-oscal keeps the
// schema files in an internal package, so they are reached through its validator's
// params rather than read directly.
func compile() (*schemas, error) {
	v, err := gooscalvalidation.NewValidatorDesiredVersion(schemaStub, Version)
	if err != nil {
		return nil, fmt.Errorf("oscal %s validator: %w", Version, err)
	}
	params, err := v.GetValidationParams()
	if err != nil {
		return nil, fmt.Errorf("oscal %s schema: %w", Version, err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(params.SchemaPath, params.SchemaData); err != nil {
		return nil, fmt.Errorf("oscal %s schema: %w", Version, err)
	}
	out := &schemas{byModel: map[string]*jsonschema.Schema{}}
	branches, _ := params.SchemaData["oneOf"].([]any)
	for i, branch := range branches {
		b, _ := branch.(map[string]any)
		required, _ := b["required"].([]any)
		if len(required) != 1 {
			continue
		}
		model, _ := required[0].(string)
		loc := fmt.Sprintf("%s#/oneOf/%d", params.SchemaPath, i)
		if out.byModel[model], err = c.Compile(loc); err != nil {
			return nil, fmt.Errorf("compile oscal %s schema for %s: %w", Version, model, err)
		}
	}
	if len(out.byModel) == 0 {
		return nil, fmt.Errorf("oscal %s schema: no document types found", Version)
	}
	models := make([]string, 0, len(out.byModel))
	for model := range out.byModel {
		models = append(models, model)
	}
	sort.Strings(models)
	out.models = strings.Join(models, ", ")
	return out, nil
}

// forDocument picks the schema for the document's type. It returns nil when the document
// isn't an object with exactly one known document type at its root ("$schema" aside).
func (s *schemas) forDocument(inst any) *jsonschema.Schema {
	obj, ok := inst.(map[string]any)
	if !ok {
		return nil
	}
	var found *jsonschema.Schema
	for key := range obj {
		if key == "$schema" {
			continue
		}
		sch, known := s.byModel[key]
		if !known || found != nil {
			return nil
		}
		found = sch
	}
	return found
}

// Validate checks doc, an OSCAL JSON document, against the OSCAL 1.1.3 schema. It returns
// no problems when the document is valid, and at most MaxProblems otherwise. A document
// that isn't JSON is reported as one problem at the root. The error is only for a schema
// that can't be compiled, which is a build problem rather than a problem with doc.
func Validate(doc []byte) ([]Problem, error) {
	s, err := schema()
	if err != nil {
		return nil, err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return []Problem{{Pointer: "", Message: "not a JSON document: " + err.Error()}}, nil
	}
	sch := s.forDocument(inst)
	if sch == nil {
		return []Problem{{Pointer: "", Message: "expected exactly one OSCAL document at the root, one of: " + s.models}}, nil
	}
	return validate(sch, inst), nil
}

func validate(sch *jsonschema.Schema, inst any) []Problem {
	err := sch.Validate(inst)
	if err == nil {
		return nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return []Problem{{Pointer: "", Message: err.Error()}}
	}
	c := collector{seen: map[Problem]struct{}{}}
	c.walk(ve)
	if len(c.problems) == 0 {
		// A failure with no leaf cause still has to be reported.
		return []Problem{{Pointer: pointer(ve.InstanceLocation), Message: ve.ErrorKind.LocalizedString(printer)}}
	}
	// The validator's traversal order isn't stable, so sort before capping: the same
	// document always gives the same problems.
	sort.Slice(c.problems, func(i, j int) bool {
		if c.problems[i].Pointer != c.problems[j].Pointer {
			return c.problems[i].Pointer < c.problems[j].Pointer
		}
		return c.problems[i].Message < c.problems[j].Message
	})
	if len(c.problems) > MaxProblems {
		c.problems = c.problems[:MaxProblems]
	}
	return c.problems
}

type collector struct {
	problems []Problem
	seen     map[Problem]struct{}
}

// walk keeps the leaves of the error tree: they are the concrete faults, while inner nodes
// only say that a branch (an allOf, a $ref) failed. Duplicates, which oneOf branches can
// produce, are dropped.
func (c *collector) walk(ve *jsonschema.ValidationError) {
	if len(ve.Causes) > 0 {
		for _, cause := range ve.Causes {
			c.walk(cause)
		}
		return
	}
	p := Problem{Pointer: pointer(ve.InstanceLocation), Message: ve.ErrorKind.LocalizedString(printer)}
	if _, dup := c.seen[p]; dup {
		return
	}
	c.seen[p] = struct{}{}
	c.problems = append(c.problems, p)
}

var pointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

func pointer(tokens []string) string {
	if len(tokens) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, t := range tokens {
		sb.WriteByte('/')
		sb.WriteString(pointerEscaper.Replace(t))
	}
	return sb.String()
}
