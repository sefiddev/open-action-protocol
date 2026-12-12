package oa

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Whatever arrives at a business's endpoint (a hello, a session.open, a sealed body, a plain call, junk), the server
// answers without panicking and never with a 5xx it made itself (decision 0251, the self-review before an outside
// one). Seeds: a real hello's shape, a plain tools/list, a sealed-looking body, empty.
func FuzzServe(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"dcp/hello","params":{"hello":{"agent":"https://a.example/x.json","kid":"k","alg":"x25519+mlkem768","x25519":"AA","mlkem":"AA","ek":"AA","nonce":"AA","time":1,"sig":"oa1h.AA.AA"}}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"oa/session.open","params":{"agent":"https://a.example/x.json"}}`))
	f.Add([]byte{0x01, 0x02, 0xff, 0x00, 0x7b})
	f.Add([]byte{})
	w := newWorld(f, true, true, "required")
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, ct := range []string{"application/json", "application/octet-stream"} {
			q := httptest.NewRequest(http.MethodPost, "/oa", bytes.NewReader(body))
			q.Header.Set("Content-Type", ct)
			q.Header.Set("Oa-Session", "AAAAAAAAAAAAAAAAAAAAAA")
			rec := httptest.NewRecorder()
			w.srv.ServeHTTP(rec, q)
			if rec.Code >= 500 && rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status %d for %q", rec.Code, body)
			}
		}
	})
}

// FuzzSigned feeds the standard road (decision 0257) any body and any signature headers.
func FuzzSigned(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), `sig1=("@method" "@authority" "@path" "content-digest" "signature-agent");created=1;expires=2;keyid="k";tag="dcp"`, `sig1=:AAAA:`, `sha-256=:AAAA:`, `"https://agent.example/.well-known/open-action.json"`)
	f.Add([]byte{0xff}, `sig1=(`, `x`, ``, `"http://evil"`)
	w := newWorld(f, true, false, "preferred")
	f.Fuzz(func(t *testing.T, body []byte, input, sig, digest, agent string) {
		q := httptest.NewRequest(http.MethodPost, "/oa", bytes.NewReader(body))
		q.Header.Set("Content-Type", "application/json")
		q.Header.Set("Signature-Input", input)
		q.Header.Set("Signature", sig)
		q.Header.Set("Content-Digest", digest)
		q.Header.Set(HeaderSignatureAgent, agent)
		rec := httptest.NewRecorder()
		w.srv.ServeHTTP(rec, q)
		if rec.Code >= 500 {
			t.Fatalf("status %d", rec.Code)
		}
		if rec.Code == 200 {
			t.Fatalf("a made-up signature was taken: %q %q", input, sig)
		}
	})
}
