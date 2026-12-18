package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testToken = "SECRET-TOKEN-abcd1234"

func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Setenv("MAILBAA_CF_API_BASE", srv.URL+"/")
	return New(testToken)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func TestVerifyTokenActive(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/user/tokens/verify" {
			t.Errorf("path %s", r.URL.Path)
		}
		writeJSON(w, 200, map[string]any{"success": true, "result": map[string]any{"status": "active"}})
	})
	if err := c.VerifyToken(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyTokenInvalid(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 401, map[string]any{"success": false, "errors": []any{map[string]any{"code": 1000, "message": "Invalid API Token " + testToken}}})
	})
	err := c.VerifyToken(context.Background())
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatal("token leaked in error")
	}
}

func TestVerifyTokenInactive(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"success": true, "result": map[string]any{"status": "disabled"}})
	})
	if err := c.VerifyToken(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("got %v", err)
	}
}

func zonesHandler(t *testing.T, have map[string]string, queried *[]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		*queried = append(*queried, name)
		if r.URL.Query().Get("status") != "active" {
			t.Errorf("status param missing")
		}
		res := []any{}
		if id, ok := have[name]; ok {
			res = append(res, map[string]any{"id": id, "name": name})
		}
		writeJSON(w, 200, map[string]any{"success": true, "result": res})
	}
}

func TestFindZoneLongestSuffix(t *testing.T) {
	var q []string
	c := newTestClient(t, zonesHandler(t, map[string]string{"ornek.com": "z1"}, &q))
	z, err := c.FindZone(context.Background(), "Mail.Sub.Ornek.com.")
	if err != nil {
		t.Fatal(err)
	}
	if z.ID != "z1" || z.Name != "ornek.com" {
		t.Fatalf("%+v", z)
	}
	want := []string{"mail.sub.ornek.com", "sub.ornek.com", "ornek.com"}
	if strings.Join(q, ",") != strings.Join(want, ",") {
		t.Fatalf("queried %v", q)
	}

	q = nil
	c = newTestClient(t, zonesHandler(t, map[string]string{"ornek.com": "z1", "sub.ornek.com": "z2"}, &q))
	z, err = c.FindZone(context.Background(), "mail.sub.ornek.com")
	if err != nil || z.ID != "z2" {
		t.Fatalf("%+v %v", z, err)
	}
}

func TestFindZoneNotFound(t *testing.T) {
	var q []string
	c := newTestClient(t, zonesHandler(t, nil, &q))
	_, err := c.FindZone(context.Background(), "a.ornek.com")
	if !errors.Is(err, ErrZoneNotFound) {
		t.Fatalf("got %v", err)
	}
	for _, n := range q {
		if n == "com" {
			t.Fatal("single-label suffix queried")
		}
	}
}

func TestListRecordsPaginates(t *testing.T) {
	calls := 0
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/zones/z1/dns_records" || r.URL.Query().Get("name") != "ornek.com" || r.URL.Query().Get("per_page") != "100" {
			t.Errorf("bad url %s", r.URL)
		}
		calls++
		page := r.URL.Query().Get("page")
		if page == "2" {
			writeJSON(w, 200, map[string]any{"success": true,
				"result":      []any{map[string]any{"id": "r3", "type": "MX", "name": "ornek.com", "content": "mail.x.com", "ttl": 1, "priority": 10}},
				"result_info": map[string]any{"page": 2, "per_page": 100, "total_pages": 2}})
			return
		}
		writeJSON(w, 200, map[string]any{"success": true,
			"result": []any{
				map[string]any{"id": "r1", "type": "TXT", "name": "ornek.com", "content": "v=spf1", "ttl": 1, "proxied": false, "comment": "by hand"},
				map[string]any{"id": "r2", "type": "SRV", "name": "_submissions._tcp.ornek.com", "ttl": 1,
					"data": map[string]any{"priority": 0, "weight": 1, "port": 465, "target": "mail.x.com"}},
			},
			"result_info": map[string]any{"page": 1, "per_page": 100, "total_pages": 2}})
	})
	recs, err := c.ListRecords(context.Background(), "z1", "ornek.com")
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(recs) != 3 {
		t.Fatalf("calls=%d recs=%d", calls, len(recs))
	}
	if recs[1].Data == nil || recs[1].Data.Port != 465 || recs[1].Data.Target != "mail.x.com" {
		t.Fatalf("srv %+v", recs[1])
	}
	if recs[2].Priority == nil || *recs[2].Priority != 10 {
		t.Fatalf("mx %+v", recs[2])
	}
	if recs[0].Proxied == nil || *recs[0].Proxied {
		t.Fatalf("proxied %+v", recs[0])
	}
	if recs[0].Comment != "by hand" {
		t.Fatalf("comment %+v", recs[0])
	}
}

func TestCreateSRVBody(t *testing.T) {
	var body map[string]any
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/zones/z1/dns_records" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		writeJSON(w, 200, map[string]any{"success": true, "result": map[string]any{"id": "new1", "type": "SRV", "name": "_submissions._tcp.ornek.com", "ttl": 1}})
	})
	r := NewRecord("SRV", "_submissions._tcp.ornek.com", "")
	r.Data = &SRVData{Priority: 0, Weight: 1, Port: 465, Target: "mail.x.com"}
	out, err := c.CreateRecord(context.Background(), "z1", r)
	if err != nil {
		t.Fatal(err)
	}
	if out.ID != "new1" {
		t.Fatalf("%+v", out)
	}
	if body["proxied"] != false || body["ttl"] != float64(1) {
		t.Fatalf("body %v", body)
	}
	d, ok := body["data"].(map[string]any)
	if !ok || d["port"] != float64(465) || d["target"] != "mail.x.com" {
		t.Fatalf("data %v", body["data"])
	}
	if _, has := body["content"]; has {
		t.Fatal("empty content must be omitted")
	}
	if _, has := body["priority"]; has {
		t.Fatal("nil priority must be omitted")
	}
	if _, has := body["comment"]; has {
		t.Fatal("empty comment must be omitted")
	}
}

func TestUpdateKeepsComment(t *testing.T) {
	var body map[string]any
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PUT" || r.URL.Path != "/zones/z1/dns_records/r9" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		writeJSON(w, 200, map[string]any{"success": true, "result": map[string]any{"id": "r9"}})
	})
	r := NewRecord("TXT", "a.ornek.com", "x")
	r.TTL, r.Comment = 3600, "keep me"
	if err := c.UpdateRecord(context.Background(), "z1", "r9", r); err != nil {
		t.Fatal(err)
	}
	if body["comment"] != "keep me" || body["ttl"] != float64(3600) {
		t.Fatalf("body %v", body)
	}
}

func TestCreateRecordAPIErrorMapped(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 400, map[string]any{"success": false, "errors": []any{map[string]any{"code": 81057, "message": "Record already exists."}}})
	})
	_, err := c.CreateRecord(context.Background(), "z1", NewRecord("TXT", "a.ornek.com", "x"))
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != 81057 || ae.Status != 400 {
		t.Fatalf("got %v", err)
	}
}

func TestCreateRecordForbidden(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 403, map[string]any{"success": false, "errors": []any{map[string]any{"code": 10000, "message": "Authentication error"}}})
	})
	_, err := c.CreateRecord(context.Background(), "z1", NewRecord("TXT", "a.ornek.com", "x"))
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("got %v", err)
	}
}

func TestUpdateAndDelete(t *testing.T) {
	var methods []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		writeJSON(w, 200, map[string]any{"success": true, "result": map[string]any{"id": "r1"}})
	})
	if err := c.UpdateRecord(context.Background(), "z1", "r1", NewRecord("TXT", "a.ornek.com", "y")); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteRecord(context.Background(), "z1", "r1"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(methods, ",") != "PUT /zones/z1/dns_records/r1,DELETE /zones/z1/dns_records/r1" {
		t.Fatalf("%v", methods)
	}
}

func TestAuthHeader(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("auth %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("ct %q", r.Header.Get("Content-Type"))
		}
		writeJSON(w, 200, map[string]any{"success": true, "result": map[string]any{"status": "active"}})
	})
	if err := c.VerifyToken(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestNonJSONErrorBodyTruncated(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		_, _ = w.Write([]byte(strings.Repeat("x", 5000)))
	})
	err := c.VerifyToken(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 502 || len(err.Error()) > 600 {
		t.Fatalf("got %v", err)
	}
}

func TestDefaultBase(t *testing.T) {
	t.Setenv("MAILBAA_CF_API_BASE", "")
	if c := New("x"); c.BaseURL != "https://api.cloudflare.com/client/v4" || c.HTTP.Timeout.Seconds() != 15 {
		t.Fatalf("%+v", c)
	}
}
