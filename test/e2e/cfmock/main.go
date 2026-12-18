// Command cfmock is an in-memory stand-in for the parts of the Cloudflare API
// v4 that mailbaa's DNS wizard uses. It exists only for the e2e test.
//
// Endpoints (all under /client/v4, Bearer test-token only; any other token
// gets 403 with Cloudflare error code 9109):
//
//	GET    /user/tokens/verify
//	GET    /zones?name=&status=
//	GET    /zones/{zone}/dns_records?name=&type=&per_page=&page=
//	POST   /zones/{zone}/dns_records
//	PUT    /zones/{zone}/dns_records/{id}
//	DELETE /zones/{zone}/dns_records/{id}
//
// plus, without auth, GET /_dump (a JSON array of every record) and
// GET /_requests (every POST/PUT body as sent), for assertions. TXT content
// is stored and returned quoted, like Cloudflare does.
// Seed: zone ornek.test (id z1) with TXT ornek.test "v=spf1 include:_spf.example.net ~all".
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const validToken = "test-token"

type srvData struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Port     uint16 `json:"port"`
	Target   string `json:"target"`
}

// record mirrors the fields of a Cloudflare DNS record that the client reads.
type record struct {
	ID         string   `json:"id"`
	ZoneID     string   `json:"zone_id"`
	ZoneName   string   `json:"zone_name"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Content    string   `json:"content"`
	Proxiable  bool     `json:"proxiable"`
	Proxied    *bool    `json:"proxied,omitempty"`
	TTL        int      `json:"ttl"`
	Priority   *uint16  `json:"priority,omitempty"`
	Data       *srvData `json:"data,omitempty"`
	Comment    *string  `json:"comment"`
	CreatedOn  string   `json:"created_on"`
	ModifiedOn string   `json:"modified_on"`
	seq        int
}

// input is a POST/PUT body.
type input struct {
	Type     string   `json:"type"`
	Name     string   `json:"name"`
	Content  string   `json:"content"`
	TTL      *int     `json:"ttl"`
	Proxied  *bool    `json:"proxied"`
	Priority *uint16  `json:"priority"`
	Data     *srvData `json:"data"`
	Comment  string   `json:"comment"`
}

type zone struct{ ID, Name string }

type mock struct {
	mu       sync.Mutex
	zones    []zone
	records  map[string]*record
	next     int
	requests []loggedRequest // every POST/PUT body, in order
}

func norm(s string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".") }

func proxiable(typ string) bool { return typ == "A" || typ == "AAAA" || typ == "CNAME" }

type cfErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func ok(w http.ResponseWriter, result any, info map[string]int) {
	body := map[string]any{"success": true, "errors": []cfErr{}, "messages": []any{}, "result": result}
	if info != nil {
		body["result_info"] = info
	}
	writeJSON(w, http.StatusOK, body)
}

func fail(w http.ResponseWriter, status, code int, msg string) {
	writeJSON(w, status, map[string]any{
		"success": false, "errors": []cfErr{{Code: code, Message: msg}}, "messages": []any{}, "result": nil,
	})
}

func pageOf[T any](items []T, r *http.Request) ([]T, map[string]int) {
	per, err := strconv.Atoi(r.URL.Query().Get("per_page"))
	if err != nil || per < 1 {
		per = 100
	}
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	total := len(items)
	pages := (total + per - 1) / per
	if pages == 0 {
		pages = 1
	}
	lo, hi := (page-1)*per, page*per
	if lo > total {
		lo = total
	}
	if hi > total {
		hi = total
	}
	out := items[lo:hi]
	if out == nil {
		out = []T{}
	}
	return out, map[string]int{"page": page, "per_page": per, "count": len(out), "total_count": total, "total_pages": pages}
}

func (m *mock) zoneByID(id string) (zone, bool) {
	for _, z := range m.zones {
		if z.ID == id {
			return z, true
		}
	}
	return zone{}, false
}

// build validates in and turns it into a record of zone z (id/seq unset).
func build(z zone, in input) (*record, *cfErr) {
	typ := strings.ToUpper(strings.TrimSpace(in.Type))
	name := norm(in.Name)
	if typ == "" || name == "" {
		return nil, &cfErr{9000, "DNS name and type are required"}
	}
	if name != z.Name && !strings.HasSuffix(name, "."+z.Name) {
		return nil, &cfErr{9005, "Record name is not in the zone"}
	}
	// Like Cloudflare: ttl is 1 (auto) or 30..86400. Unlike Cloudflare, a
	// missing ttl is refused too, so the test catches a client omitting it.
	if in.TTL == nil || !(*in.TTL == 1 || (*in.TTL >= 30 && *in.TTL <= 86400)) {
		return nil, &cfErr{9021, "Invalid TTL. Must be between 30 and 86400 seconds, or 1 for Automatic."}
	}
	rec := &record{ZoneID: z.ID, ZoneName: z.Name, Name: name, Type: typ, TTL: *in.TTL, Content: in.Content}
	if in.Comment != "" {
		c := in.Comment
		rec.Comment = &c
	}
	if proxiable(typ) {
		rec.Proxiable = true
		p := in.Proxied != nil && *in.Proxied
		rec.Proxied = &p
	}
	switch typ {
	case "MX":
		if in.Priority == nil {
			return nil, &cfErr{9100, "MX records require a priority"}
		}
		p := *in.Priority
		rec.Priority = &p
		rec.Content = norm(in.Content)
	case "CNAME":
		rec.Content = norm(in.Content)
	case "SRV":
		if in.Data == nil || in.Data.Target == "" || in.Data.Port == 0 {
			return nil, &cfErr{9101, "SRV records require data"}
		}
		d := *in.Data
		d.Target = norm(d.Target)
		rec.Data = &d
		p := d.Priority
		rec.Priority = &p
		rec.Content = fmt.Sprintf("%d %d %s", d.Weight, d.Port, d.Target)
	}
	if typ == "TXT" {
		rec.Content = quoteTXT(rec.Content)
	}
	if rec.Content == "" {
		return nil, &cfErr{9007, "Content is required"}
	}
	return rec, nil
}

// clash reports a Cloudflare-like refusal of rec next to the zone's other
// records (skipping the one with id skip): CNAME exclusivity and duplicates.
func (m *mock) clash(rec *record, skip string) *cfErr {
	for _, o := range m.records {
		if o.ID == skip || o.ZoneID != rec.ZoneID || o.Name != rec.Name {
			continue
		}
		if o.Type == "CNAME" || rec.Type == "CNAME" {
			return &cfErr{81053, "A CNAME record cannot coexist with other records with that name."}
		}
		if o.Type == rec.Type && o.Content == rec.Content &&
			(o.Type != "MX" || *o.Priority == *rec.Priority) &&
			(o.Type != "SRV" || *o.Data == *rec.Data) {
			return &cfErr{81058, "An identical record already exists."}
		}
	}
	return nil
}

func (m *mock) sorted(filter func(*record) bool) []record {
	var out []record
	for _, r := range m.records {
		if filter(r) {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	if out == nil {
		out = []record{}
	}
	return out
}

func (m *mock) add(rec *record) {
	m.next++
	rec.seq = m.next
	rec.ID = fmt.Sprintf("rec%04d", m.next)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	rec.CreatedOn, rec.ModifiedOn = now, now
	m.records[rec.ID] = rec
}

func authorized(r *http.Request) bool {
	return r.Header.Get("Authorization") == "Bearer "+validToken
}

// decode reads a POST/PUT body and records it raw for GET /_requests.
func (m *mock) decode(w http.ResponseWriter, r *http.Request) (input, bool) {
	var in input
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		return in, false
	}
	body := json.RawMessage(raw)
	if !json.Valid(raw) {
		body, _ = json.Marshal(string(raw))
	}
	m.requests = append(m.requests, loggedRequest{Method: r.Method, Path: r.URL.Path, Body: body})
	return in, json.Unmarshal(raw, &in) == nil
}

type loggedRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body"`
}

// quoteTXT returns TXT content the way Cloudflare returns it: quoted, split
// into strings of at most 255 bytes. Already quoted content is kept.
func quoteTXT(s string) string {
	if strings.HasPrefix(s, `"`) {
		return s
	}
	var parts []string
	for len(s) > 0 {
		n := min(len(s), 255)
		c := strings.ReplaceAll(strings.ReplaceAll(s[:n], `\`, `\\`), `"`, `\"`)
		parts = append(parts, `"`+c+`"`)
		s = s[n:]
	}
	return strings.Join(parts, " ")
}

func (m *mock) routes() *http.ServeMux {
	mux := http.NewServeMux()
	api := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !authorized(r) {
				fail(w, http.StatusForbidden, 9109, "Invalid access token")
				return
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			h(w, r)
		})
	}
	const base = "/client/v4"

	api("GET "+base+"/user/tokens/verify", func(w http.ResponseWriter, r *http.Request) {
		ok(w, map[string]string{"id": "tok1", "status": "active"}, nil)
	})

	api("GET "+base+"/zones", func(w http.ResponseWriter, r *http.Request) {
		name := norm(r.URL.Query().Get("name"))
		status := r.URL.Query().Get("status")
		var zs []map[string]any
		for _, z := range m.zones {
			if (name == "" || z.Name == name) && (status == "" || status == "active") {
				zs = append(zs, map[string]any{"id": z.ID, "name": z.Name, "status": "active"})
			}
		}
		out, info := pageOf(zs, r)
		ok(w, out, info)
	})

	api("GET "+base+"/zones/{zone}/dns_records", func(w http.ResponseWriter, r *http.Request) {
		z, found := m.zoneByID(r.PathValue("zone"))
		if !found {
			fail(w, http.StatusNotFound, 7003, "Could not route to /zones, perhaps your object identifier is invalid?")
			return
		}
		name := norm(r.URL.Query().Get("name"))
		typ := strings.ToUpper(r.URL.Query().Get("type"))
		recs := m.sorted(func(rec *record) bool {
			return rec.ZoneID == z.ID && (name == "" || rec.Name == name) && (typ == "" || rec.Type == typ)
		})
		out, info := pageOf(recs, r)
		ok(w, out, info)
	})

	api("POST "+base+"/zones/{zone}/dns_records", func(w http.ResponseWriter, r *http.Request) {
		z, found := m.zoneByID(r.PathValue("zone"))
		if !found {
			fail(w, http.StatusNotFound, 7003, "Could not route to /zones, perhaps your object identifier is invalid?")
			return
		}
		in, good := m.decode(w, r)
		if !good {
			fail(w, http.StatusBadRequest, 9207, "Request body is invalid.")
			return
		}
		rec, e := build(z, in)
		if e == nil {
			e = m.clash(rec, "")
		}
		if e != nil {
			fail(w, http.StatusBadRequest, e.Code, e.Message)
			return
		}
		m.add(rec)
		log.Printf("create %s %s %q", rec.Type, rec.Name, rec.Content)
		ok(w, rec, nil)
	})

	api("PUT "+base+"/zones/{zone}/dns_records/{id}", func(w http.ResponseWriter, r *http.Request) {
		z, found := m.zoneByID(r.PathValue("zone"))
		old := m.records[r.PathValue("id")]
		if !found || old == nil || old.ZoneID != z.ID {
			fail(w, http.StatusNotFound, 81044, "Record does not exist.")
			return
		}
		in, good := m.decode(w, r)
		if !good {
			fail(w, http.StatusBadRequest, 9207, "Request body is invalid.")
			return
		}
		rec, e := build(z, in)
		if e == nil {
			e = m.clash(rec, old.ID)
		}
		if e != nil {
			fail(w, http.StatusBadRequest, e.Code, e.Message)
			return
		}
		rec.ID, rec.seq, rec.CreatedOn = old.ID, old.seq, old.CreatedOn
		rec.ModifiedOn = time.Now().UTC().Format(time.RFC3339Nano)
		m.records[old.ID] = rec
		log.Printf("update %s %s %s %q", rec.ID, rec.Type, rec.Name, rec.Content)
		ok(w, rec, nil)
	})

	api("DELETE "+base+"/zones/{zone}/dns_records/{id}", func(w http.ResponseWriter, r *http.Request) {
		z, found := m.zoneByID(r.PathValue("zone"))
		old := m.records[r.PathValue("id")]
		if !found || old == nil || old.ZoneID != z.ID {
			fail(w, http.StatusNotFound, 81044, "Record does not exist.")
			return
		}
		delete(m.records, old.ID)
		log.Printf("delete %s %s %s", old.ID, old.Type, old.Name)
		ok(w, map[string]string{"id": old.ID}, nil)
	})

	mux.HandleFunc("GET /_dump", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		writeJSON(w, http.StatusOK, m.sorted(func(*record) bool { return true }))
	})

	mux.HandleFunc("GET /_requests", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		reqs := m.requests
		if reqs == nil {
			reqs = []loggedRequest{}
		}
		writeJSON(w, http.StatusOK, reqs)
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("unhandled %s %s", r.Method, r.URL.Path)
		fail(w, http.StatusNotFound, 7000, "No route for that URI")
	})
	return mux
}

func newMock() *mock {
	m := &mock{zones: []zone{{ID: "z1", Name: "ornek.test"}}, records: map[string]*record{}}
	m.add(&record{ZoneID: "z1", ZoneName: "ornek.test", Name: "ornek.test", Type: "TXT",
		Content: quoteTXT("v=spf1 include:_spf.example.net ~all"), TTL: 1})
	return m
}

func main() {
	addr := flag.String("listen", ":8080", "listen address")
	flag.Parse()
	srv := &http.Server{Addr: *addr, Handler: newMock().routes(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("cfmock listening on %s", *addr)
	log.Fatal(srv.ListenAndServe())
}
