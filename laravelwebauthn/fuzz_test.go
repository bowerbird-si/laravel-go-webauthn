package laravelwebauthn_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-webauthn/laravelwebauthn"
)

func FuzzReadJSON(f *testing.F) {
	f.Add([]byte(`{"challenge_id":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","credential":{}}`), int64(64*1024))
	f.Add([]byte(`{}`), int64(1))
	f.Add([]byte(`{}`), int64(2))
	f.Add([]byte(`{"a":1}{"b":2}`), int64(1024))
	f.Add([]byte(`not json`), int64(1024))
	f.Add([]byte(``), int64(0))

	f.Fuzz(func(t *testing.T, body []byte, limit int64) {
		if limit > 1<<20 {
			limit = 1 << 20
		}
		req := web.NewRequest(httptest.NewRequest(http.MethodPost, "/webauthn", bytes.NewReader(body)))
		_, resp := laravelwebauthn.ReadJSON[map[string]any](req, limit)
		if resp != nil {
			if resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("missing Cache-Control: no-store on status %d", resp.Status)
			}
			if limit >= 0 && int64(len(body)) > limit && resp.Status != http.StatusRequestEntityTooLarge {
				t.Fatalf("len=%d > limit=%d returned status %d, want 413", len(body), limit, resp.Status)
			}
		} else if limit < 0 || int64(len(body)) > limit {
			t.Fatalf("accepted body of len=%d with limit=%d", len(body), limit)
		}
	})
}
