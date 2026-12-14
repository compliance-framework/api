package importer

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/compliance-framework/api/internal/oscal/export"
)

// removePlaceholders drops what CCF's export made up so that a draft exports as a valid
// document (see export.PlaceholderProp): every object marked as a placeholder, and every
// href that points at one of them, such as a profile import or an SSP's import-profile
// pointing at a placeholder back-matter resource. An object in a list goes with its href;
// an object on its own (import-profile, import-ssp, import-ap) keeps an empty href, which
// the export fills in again. A list left empty goes too: OSCAL lists are never empty.
//
// Exporting a draft and importing it again therefore stores nothing CCF made up.
func removePlaceholders(data []byte) ([]byte, error) {
	if !bytes.Contains(data, []byte(export.PlaceholderNS)) {
		return data, nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}

	removed := map[string]bool{}
	doc, _ = dropPlaceholders(doc, removed)
	if len(removed) > 0 {
		doc, _ = dropHrefs(doc, removed)
	}

	out, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("re-encode the document: %w", err)
	}
	return out, nil
}

// isPlaceholder reports whether an object carries the placeholder prop.
func isPlaceholder(obj map[string]any) bool {
	props, _ := obj["props"].([]any)
	for _, p := range props {
		prop, _ := p.(map[string]any)
		if prop["name"] == export.PlaceholderName && prop["ns"] == export.PlaceholderNS {
			return true
		}
	}
	return false
}

// dropPlaceholders removes every placeholder object from v, recording the UUIDs of those it
// removes, and returns v and whether to keep it.
func dropPlaceholders(v any, removed map[string]bool) (any, bool) {
	return walk(v, true, func(obj map[string]any) bool {
		if !isPlaceholder(obj) {
			return true
		}
		if id, ok := obj["uuid"].(string); ok {
			removed[id] = true
		}
		return false
	})
}

// dropHrefs removes the objects in lists whose href points at a removed object, and empties
// such an href on an object that isn't in a list.
func dropHrefs(v any, removed map[string]bool) (any, bool) {
	pointsAtRemoved := func(obj map[string]any) bool {
		href, _ := obj["href"].(string)
		return len(href) > 1 && href[0] == '#' && removed[href[1:]]
	}
	return walk(v, false, func(obj map[string]any) bool {
		if !pointsAtRemoved(obj) {
			return true
		}
		obj["href"] = ""
		return false
	})
}

// walk visits every object under v, children first. An object in a list for which keep
// returns false is removed from the list. An object that is a member's value is removed
// too when dropMembers is set, and otherwise stays as keep left it. A list emptied by
// removals is removed as well. It returns v and whether its parent should keep it.
func walk(v any, dropMembers bool, keep func(map[string]any) bool) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			switch c := child.(type) {
			case map[string]any:
				walk(c, dropMembers, keep)
				if !keep(c) && dropMembers {
					delete(t, k)
				}
			case []any:
				if pruned, ok := walk(c, dropMembers, keep); ok {
					t[k] = pruned
				} else {
					delete(t, k)
				}
			}
		}
		return t, true
	case []any:
		if len(t) == 0 {
			return t, true // a list the document sent empty stays as it was
		}
		kept := t[:0]
		for _, item := range t {
			switch c := item.(type) {
			case map[string]any:
				walk(c, dropMembers, keep)
				if !keep(c) {
					continue
				}
			case []any:
				pruned, ok := walk(c, dropMembers, keep)
				if !ok {
					continue
				}
				item = pruned
			}
			kept = append(kept, item)
		}
		return kept, len(kept) > 0
	default:
		return v, true
	}
}
