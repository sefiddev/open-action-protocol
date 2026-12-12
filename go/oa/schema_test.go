package oa

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// C5 of decision 0256: the spec and the code must not drift apart. Every schema in spec/schemas is valid JSON, every
// example in spec/schemas/examples passes (or, named *.bad.*, fails) its schema, every JSON block of the spec is JSON
// that DCP's strict reading accepts (§4.6), and the envelope blocks match envelope.json.
const specDir = "../../spec"

func TestSchemasAndSpecExamples(t *testing.T) {
	schemas := map[string]map[string]any{}
	files, _ := filepath.Glob(filepath.Join(specDir, "schemas", "*.json"))
	if len(files) < 10 {
		t.Fatalf("expected the shared types' schemas, found %d", len(files))
	}
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		var s map[string]any
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		schemas[filepath.Base(f)] = s
	}
	examples, _ := filepath.Glob(filepath.Join(specDir, "schemas", "examples", "*.json"))
	good, bad := 0, 0
	for _, f := range examples {
		name := filepath.Base(f)
		schema := schemas[strings.SplitN(name, ".", 2)[0]+".json"]
		if schema == nil {
			t.Fatalf("%s: no schema for it", name)
		}
		raw, _ := os.ReadFile(f)
		if err := oacrypto.CheckJSON(raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var doc any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err := validate(schemas, schema, doc, "$")
		if strings.Contains(name, ".bad.") {
			if err == nil {
				t.Errorf("%s must fail its schema", name)
			}
			bad++
		} else {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			good++
		}
	}
	if good < 10 || bad < 8 {
		t.Fatalf("too few examples: %d good, %d bad", good, bad)
	}
	// the totals rule of §9.3 the schema language cannot say: exactly one subtotal and one total
	raw, _ := os.ReadFile(filepath.Join(specDir, "schemas", "examples", "quote.1.json"))
	var q struct {
		Totals []struct{ Type string } `json:"totals"`
	}
	_ = json.Unmarshal(raw, &q)
	kinds := map[string]int{}
	for _, x := range q.Totals {
		kinds[x.Type]++
	}
	if kinds["subtotal"] != 1 || kinds["total"] != 1 {
		t.Fatal("totals hold exactly one subtotal and one total")
	}

	spec, err := os.ReadFile(filepath.Join(specDir, "dcp-1.0.md"))
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)```json\n(.*?)```").FindAllSubmatch(spec, -1)
	if len(blocks) < 5 {
		t.Fatalf("expected the spec's JSON examples, found %d", len(blocks))
	}
	envelopes := 0
	for i, b := range blocks {
		body := bytes.TrimSpace(b[1])
		if !json.Valid(body) {
			t.Errorf("spec JSON block %d is not JSON:\n%s", i+1, body)
			continue
		}
		if err := oacrypto.CheckJSON(body); err != nil {
			t.Errorf("spec JSON block %d: %v", i+1, err)
		}
		var doc any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		_ = dec.Decode(&doc)
		if m, ok := doc.(map[string]any); ok && m["oa"] == "1" && m["status"] != nil {
			envelopes++
			if err := validate(schemas, schemas["envelope.json"], doc, "$"); err != nil {
				t.Errorf("spec envelope block %d: %v", i+1, err)
			}
		}
	}
	if envelopes == 0 {
		t.Fatal("the spec's envelope example was not found")
	}
}

// validate is the part of JSON Schema these schemas use: type, const, enum, required, properties,
// additionalProperties (a schema), items, minItems, minLength, minimum, pattern and $ref to a sibling file.
func validate(all map[string]map[string]any, s map[string]any, v any, at string) error {
	if ref, ok := s["$ref"].(string); ok {
		next := all[ref]
		if next == nil {
			return fmt.Errorf("%s: unknown $ref %s", at, ref)
		}
		return validate(all, next, v, at)
	}
	if c, ok := s["const"]; ok && fmt.Sprint(c) != fmt.Sprint(v) {
		return fmt.Errorf("%s: must be %v", at, c)
	}
	if e, ok := s["enum"].([]any); ok && !slices.ContainsFunc(e, func(x any) bool { return fmt.Sprint(x) == fmt.Sprint(v) }) {
		return fmt.Errorf("%s: %v is not one of %v", at, v, e)
	}
	if typ, ok := s["type"].(string); ok && !isType(typ, v) {
		return fmt.Errorf("%s: %v is not %s", at, v, typ)
	}
	switch x := v.(type) {
	case map[string]any:
		for _, r := range asList(s["required"]) {
			if _, has := x[r.(string)]; !has {
				return fmt.Errorf("%s: %s is required", at, r)
			}
		}
		props, _ := s["properties"].(map[string]any)
		for k, val := range x {
			if p, ok := props[k].(map[string]any); ok {
				if err := validate(all, p, val, at+"."+k); err != nil {
					return err
				}
			} else if ap, ok := s["additionalProperties"].(map[string]any); ok {
				if err := validate(all, ap, val, at+"."+k); err != nil {
					return err
				}
			}
		}
	case []any:
		if n, ok := s["minItems"].(float64); ok && float64(len(x)) < n {
			return fmt.Errorf("%s: at least %v items", at, n)
		}
		if it, ok := s["items"].(map[string]any); ok {
			for i, val := range x {
				if err := validate(all, it, val, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		}
	case string:
		if n, ok := s["minLength"].(float64); ok && float64(len([]rune(x))) < n {
			return fmt.Errorf("%s: too short", at)
		}
		if p, ok := s["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(x) {
			return fmt.Errorf("%s: %q does not match %s", at, x, p)
		}
	case json.Number:
		if m, ok := s["minimum"].(float64); ok {
			if f, _ := x.Float64(); f < m {
				return fmt.Errorf("%s: below %v", at, m)
			}
		}
	}
	return nil
}

func isType(typ string, v any) bool {
	switch typ {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return false
		}
		f, err := n.Float64()
		return err == nil && f == math.Trunc(f) && !strings.ContainsAny(n.String(), ".eE")
	case "number":
		_, ok := v.(json.Number)
		return ok
	}
	return true
}

func asList(v any) []any { l, _ := v.([]any); return l }
