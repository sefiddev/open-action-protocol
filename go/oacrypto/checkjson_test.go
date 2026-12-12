package oacrypto

import (
	"encoding/json"
	"os"
	"testing"
)

// §4.6: the shared vectors every SDK runs (conformance/json-vectors.json), and bytes that are not UTF-8
func TestCheckJSONVectors(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/json-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct {
			Name, JSON, Canonical string
			OK                    bool
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		got, err := Canonical([]byte(c.JSON))
		if c.OK != (err == nil) {
			t.Errorf("%s: ok=%v, err=%v", c.Name, c.OK, err)
			continue
		}
		if c.OK && string(got) != c.Canonical {
			t.Errorf("%s: got %s want %s", c.Name, got, c.Canonical)
		}
	}
	if CheckJSON([]byte("\"\xff\"")) == nil {
		t.Error("bytes that are not UTF-8 must be refused")
	}
}

func FuzzCheckJSON(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":[1,2,{"c":"\ud83d\ude00"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) { _ = CheckJSON(b) })
}

func BenchmarkCheckJSON(b *testing.B) {
	body := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"products.search","arguments":{"q":"شاهنامه","limit":10},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.github.sefiddev/open-action-guest":"0123456789abcdef0123456789abcdef"}}}`)
	b.ReportAllocs()
	for b.Loop() {
		if err := CheckJSON(body); err != nil {
			b.Fatal(err)
		}
	}
}
