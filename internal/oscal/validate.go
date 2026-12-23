// Package oscal holds OSCAL document handling for import.
package oscal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/defenseunicorns/go-oscal/src/pkg/validation"
)

// SchemaVersion is the OSCAL version CCF stores. Documents are parsed into
// oscalTypes_1_1_3, so they are validated against 1.1.3 whatever
// oscal-version they claim: a 1.2.3 document that passed the 1.2.3 schema
// would still lose its 1.2 fields when parsed.
const SchemaVersion = "1.1.3"

// MaxProblems caps how many problems Validate returns, so one badly broken
// document cannot produce an unbounded response.
const MaxProblems = 100

// Problem is one schema violation in a document.
type Problem struct {
	// Pointer is a JSON pointer into the document, e.g. /catalog/groups/0/controls.
	Pointer string `json:"pointer"`
	// Message says what is wrong there, as the JSON schema validator reports it.
	Message string `json:"message"`
}

// ValidationReport is the outcome of validating one document.
type ValidationReport struct {
	// Problems lists the first MaxProblems schema violations, in the
	// validator's order. Empty means the document is valid.
	Problems []Problem
	// Total is the number of violations found, which is more than
	// len(Problems) when the list was capped.
	Total int
}

// ErrNotOneModel is returned for a document that does not hold exactly one
// OSCAL model, such as a catalog and a profile in one file.
var ErrNotOneModel = errors.New("the document must contain exactly one OSCAL model")

// ErrDuplicateKey is returned for a document that repeats a key within one
// JSON object. Validation would see only the last copy, while the importer
// merges them, so the two would disagree about what the document holds.
var ErrDuplicateKey = errors.New("the document repeats a key within one JSON object")

// Valid reports whether the document had no schema violations.
func (r ValidationReport) Valid() bool { return r.Total == 0 }

// Validate checks a raw OSCAL JSON document against the SchemaVersion schema.
//
// An invalid document is not an error: its violations are in the report. The
// error is for documents that could not be validated at all: bad JSON, a
// repeated key (ErrDuplicateKey), not exactly one model (ErrNotOneModel), or a
// validator failure. An unknown top-level key is reported as problems, since
// the schema rejects it.
func Validate(raw []byte) (report ValidationReport, err error) {
	// go-oscal panics on some invalid documents, such as a null
	// oscal-version. Turn that into an error so the caller carries on. The
	// panic value is left out: it can quote the document.
	defer func() {
		if r := recover(); r != nil {
			report, err = ValidationReport{}, errors.New("cannot validate document: the validator failed")
		}
	}()

	// Decode as JSON here: given bytes, go-oscal parses them as YAML, which
	// refuses some valid JSON (a \/ escape, a surrogate-pair emoji).
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ValidationReport{}, fmt.Errorf("cannot validate document: %w", err)
	}
	if hasDuplicateKey(json.NewDecoder(bytes.NewReader(raw))) {
		return ValidationReport{}, ErrDuplicateKey
	}
	// The schema allows a top-level $schema beside the model, but go-oscal
	// wants the model as the only key.
	delete(doc, "$schema")
	if len(doc) != 1 {
		return ValidationReport{}, ErrNotOneModel
	}

	v, err := validation.NewValidatorDesiredVersion(doc, SchemaVersion)
	if err != nil {
		return ValidationReport{}, fmt.Errorf("cannot validate document: %w", err)
	}

	// Validate also returns an error for a document that is merely invalid, so
	// the result decides: only a non-schema error means validation did not run.
	_ = v.Validate()
	res, err := v.GetValidationResult()
	if err != nil {
		return ValidationReport{}, fmt.Errorf("cannot validate document: %w", err)
	}
	if validation.IsNonSchemaValidationError(&res) {
		return ValidationReport{}, fmt.Errorf("cannot validate document: %w", validation.GetNonSchemaError(&res))
	}

	report = ValidationReport{Total: len(res.Errors)}
	for i, e := range res.Errors {
		if i == MaxProblems {
			break
		}
		report.Problems = append(report.Problems, Problem{Pointer: e.InstanceLocation, Message: problemMessage(e.Error)})
	}
	return report, nil
}

// problemMessage turns a go-oscal error into plain text. go-oscal stores each
// message JSON-encoded ("\"minItems: got 0, want 1\""), and joins several at
// one location with ", ", so the text decodes as a JSON list once wrapped in
// brackets. Anything else is kept as it is.
func problemMessage(s string) string {
	var msgs []string
	if err := json.Unmarshal([]byte("["+s+"]"), &msgs); err != nil || len(msgs) == 0 {
		return s
	}
	return strings.Join(msgs, "; ")
}

// hasDuplicateKey reports whether any object in the JSON value the decoder is
// at repeats a key. The input has already decoded, so token errors do not
// occur; one would stop the scan and report no duplicate.
func hasDuplicateKey(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return true
			}
			seen[key] = true
			if hasDuplicateKey(dec) {
				return true
			}
		}
		_, _ = dec.Token() // the closing }
	case json.Delim('['):
		for dec.More() {
			if hasDuplicateKey(dec) {
				return true
			}
		}
		_, _ = dec.Token() // the closing ]
	}
	return false
}
