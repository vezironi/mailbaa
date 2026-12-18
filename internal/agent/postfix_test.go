package agent

import (
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestPostqueueJSONParse(t *testing.T) {
	raw, err := os.ReadFile("testdata/postqueue.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePostqueue(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []QueueEntry{
		{ID: "4BC2D1E0A3F", Queue: "deferred", Sender: "ali@ornek.test", Recipients: []string{"x@example.com", "y@example.com"},
			Size: 1186, Arrival: 1766000000, Reason: "connect to example.com[192.0.2.1]:25: Connection refused"},
		{ID: "7F01A2B3C4", Queue: "active", Sender: "", Recipients: []string{"veli@ornek.test"}, Size: 512, Arrival: 1766000100},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if got, err := ParsePostqueue(nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty queue: %v %v", got, err)
	}
	if _, err := ParsePostqueue([]byte("{not json\n")); err == nil {
		t.Fatal("bad JSON accepted")
	}
}

func TestQueueEndpoint(t *testing.T) {
	e := newEnv(t, "postfix")
	e.run.out["postqueue -j"], _ = os.ReadFile("testdata/postqueue.jsonl")
	rec := e.do("GET", "/queue", "", testToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var got []QueueEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got) != 2 || got[0].ID != "4BC2D1E0A3F" {
		t.Fatalf("body %s err %v", rec.Body, err)
	}
	e.run.out["postqueue -j"] = nil
	if rec := e.do("GET", "/queue", "", testToken); rec.Body.String() != "[]\n" {
		t.Fatalf("empty queue body %q", rec.Body)
	}
}

func TestQueueIDValidation(t *testing.T) {
	e := newEnv(t, "postfix")
	for _, id := range []string{"ALL", "abcdef", "4BC2D", "4BC2D1E0A3F0123456789", "4BC2D1E0A3F%20-d", "..%2F4BC2D1E0A3F", "4BC2D1E0A3G", "-d4BC2D1"} {
		for _, action := range []string{"delete", "requeue"} {
			rec := e.do("POST", "/queue/"+id+"/"+action, "", testToken)
			if rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
				t.Errorf("%s %q: status %d, want 400/404", action, id, rec.Code)
			}
		}
	}
	if c := e.run.called(); len(c) != 0 {
		t.Fatalf("invalid ids reached commands: %v", c)
	}
	if rec := e.do("POST", "/queue/4BC2D1E0A3F/delete", "", testToken); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("POST", "/queue/7F01A2/requeue", "", testToken); rec.Code != http.StatusOK {
		t.Fatalf("requeue: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("POST", "/queue/flush", "", testToken); rec.Code != http.StatusOK {
		t.Fatalf("flush: %d %s", rec.Code, rec.Body)
	}
	want := "postsuper -d 4BC2D1E0A3F|postsuper -r 7F01A2|postqueue -f"
	if got := strings.Join(e.run.called(), "|"); got != want {
		t.Fatalf("calls %q, want %q", got, want)
	}
}
