package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
)

// QueueIDRe matches a short Postfix queue ID (enable_long_queue_ids = no,
// the default).
var QueueIDRe = regexp.MustCompile(`^[0-9A-F]{6,20}$`)

// maxQueueEntries caps GET /queue; X-Queue-Truncated is set when cut.
const maxQueueEntries = 5000

// QueueEntry is one message in the Postfix queue.
type QueueEntry struct {
	ID         string   `json:"id"`
	Queue      string   `json:"queue"`
	Sender     string   `json:"sender"`
	Recipients []string `json:"recipients"`
	Size       int64    `json:"size"`
	Arrival    int64    `json:"arrival"`
	Reason     string   `json:"reason,omitempty"`
}

type postqueueLine struct {
	QueueName   string `json:"queue_name"`
	QueueID     string `json:"queue_id"`
	ArrivalTime int64  `json:"arrival_time"`
	MessageSize int64  `json:"message_size"`
	Sender      string `json:"sender"`
	Recipients  []struct {
		Address     string `json:"address"`
		DelayReason string `json:"delay_reason"`
	} `json:"recipients"`
}

// ParsePostqueue parses `postqueue -j` output (one JSON object per line).
// Reason is the first recipient's non-empty delay reason.
func ParsePostqueue(raw []byte) ([]QueueEntry, error) {
	out := []QueueEntry{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var l postqueueLine
		if err := json.Unmarshal(line, &l); err != nil {
			return nil, fmt.Errorf("postqueue -j: %w", err)
		}
		e := QueueEntry{ID: l.QueueID, Queue: l.QueueName, Sender: l.Sender, Size: l.MessageSize,
			Arrival: l.ArrivalTime, Recipients: []string{}}
		for _, r := range l.Recipients {
			e.Recipients = append(e.Recipients, r.Address)
			if e.Reason == "" {
				e.Reason = r.DelayReason
			}
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) handleQueue(w http.ResponseWriter, r *http.Request) {
	raw, err := s.run(r, "postqueue", "-j")
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	entries, err := ParsePostqueue(raw)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if len(entries) > maxQueueEntries {
		w.Header().Set("X-Queue-Truncated", fmt.Sprint(len(entries)))
		entries = entries[:maxQueueEntries]
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleFlush(w http.ResponseWriter, r *http.Request) {
	s.runOK(w, r, "postqueue", "-f")
}

// handleQueueAction runs `postsuper <flag> <id>` for a validated queue ID.
func (s *Server) handleQueueAction(flag, what string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !QueueIDRe.MatchString(id) {
			writeError(w, http.StatusBadRequest, "invalid queue id")
			return
		}
		s.cfg.Logf("agent: queue %s id=%s", what, id)
		s.runOK(w, r, "postsuper", flag, id)
	}
}
