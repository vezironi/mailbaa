package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ClientTimeout bounds every agent call made by a Client from NewClient.
const ClientTimeout = 10 * time.Second

// Client calls one agent (Postfix or Dovecot role) from the panel.
type Client struct {
	BaseURL string // e.g. http://postfix:8700
	Token   string
	HTTP    *http.Client
}

// NewClient returns a Client with a ClientTimeout HTTP client.
func NewClient(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: &http.Client{Timeout: ClientTimeout}}
}

// StatusError is a non-2xx answer from the agent.
type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("agent: HTTP %d: %s", e.Code, e.Message)
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: ClientTimeout}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct{ Error string }
		msg := strings.TrimSpace(string(data))
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		return &StatusError{Code: resp.StatusCode, Message: msg}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

var errBadQueueID = errors.New("agent: invalid queue id")

// Queue lists the Postfix queue (postfix role).
func (c *Client) Queue(ctx context.Context) ([]QueueEntry, error) {
	var out []QueueEntry
	return out, c.do(ctx, http.MethodGet, "/queue", nil, &out)
}

// FlushQueue asks Postfix to retry every deferred message (postfix role).
func (c *Client) FlushQueue(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/queue/flush", nil, nil)
}

// DeleteQueued deletes one message from the queue (postfix role).
func (c *Client) DeleteQueued(ctx context.Context, id string) error {
	if !QueueIDRe.MatchString(id) {
		return errBadQueueID
	}
	return c.do(ctx, http.MethodPost, "/queue/"+id+"/delete", nil, nil)
}

// Requeue requeues one message (postfix role).
func (c *Client) Requeue(ctx context.Context, id string) error {
	if !QueueIDRe.MatchString(id) {
		return errBadQueueID
	}
	return c.do(ctx, http.MethodPost, "/queue/"+id+"/requeue", nil, nil)
}

// Logs returns up to lines log lines (newest last), only those containing
// grep (fixed string, case-insensitive) when it is not empty.
func (c *Client) Logs(ctx context.Context, lines int, grep string) ([]string, error) {
	v := url.Values{}
	if lines > 0 {
		v.Set("lines", strconv.Itoa(lines))
	}
	if grep != "" {
		v.Set("grep", grep)
	}
	path := "/logs"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	var out []string
	return out, c.do(ctx, http.MethodGet, path, nil, &out)
}

// Reload reloads the daemon of the agent's role.
func (c *Client) Reload(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/reload", nil, nil)
}

// Quota returns every mailbox's storage use (dovecot role).
func (c *Client) Quota(ctx context.Context) ([]Quota, error) {
	var out []Quota
	return out, c.do(ctx, http.MethodGet, "/quota", nil, &out)
}

// DeleteMaildir moves /var/vmail/<domain>/<local> to the agent's trash and
// returns the trash entry's name (dovecot role).
func (c *Client) DeleteMaildir(ctx context.Context, domain, local string) (string, error) {
	var out struct{ Trash string }
	err := c.do(ctx, http.MethodPost, "/maildir/delete", map[string]string{"domain": domain, "local": local}, &out)
	return out.Trash, err
}

// DeleteDomainDir moves an empty /var/vmail/<domain> to the trash (dovecot
// role).
func (c *Client) DeleteDomainDir(ctx context.Context, domain string) (string, error) {
	var out struct{ Trash string }
	err := c.do(ctx, http.MethodPost, "/maildir/delete-domain", map[string]string{"domain": domain}, &out)
	return out.Trash, err
}
