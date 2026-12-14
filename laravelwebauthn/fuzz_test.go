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
	f.Add([]byte(`{"challenge_id":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","credential":{}}`), int64(64*1024), false)
	f.Add([]byte(`{"challenge_id":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","credential":{}}`), int64(64*1024), true)
	f.Add([]byte(`{}`), int64(1), false)
	f.Add([]byte(`{}`), int64(2), false)
	f.Add([]byte(`{"a":1}{"b":2}`), int64(1024), false)
	f.Add([]byte(`not json`), int64(1024), true)
	f.Add([]byte(``), int64(0), false)

	f.Fuzz(func(t *testing.T, body []byte, limit int64, hasTrailer bool) {
		if limit > 1<<20 {
			limit = 1 << 20
		}
		httpReq := httptest.NewRequest(http.MethodPost, "/webauthn", bytes.NewReader(body))
		if hasTrailer {
			httpReq.Trailer = http.Header{"X-Fuzz-Trailer": {"1"}}
		}
		req := web.NewRequest(httpReq)
		_, resp := laravelwebauthn.ReadJSON[map[string]any](req, limit)
		if resp != nil {
			if resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("missing Cache-Control: no-store on status %d", resp.Status)
			}
			if hasTrailer && limit >= 0 && resp.Status != http.StatusBadRequest {
				t.Fatalf("trailer returned status %d, want 400", resp.Status)
			}
			if !hasTrailer && limit >= 0 && int64(len(body)) > limit && resp.Status != http.StatusRequestEntityTooLarge {
				t.Fatalf("len=%d > limit=%d returned status %d, want 413", len(body), limit, resp.Status)
			}
		} else if hasTrailer || limit < 0 || int64(len(body)) > limit {
			t.Fatalf("accepted body of len=%d with limit=%d hasTrailer=%v", len(body), limit, hasTrailer)
		}
	})
}
