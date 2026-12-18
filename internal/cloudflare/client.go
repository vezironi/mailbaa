// Package cloudflare is a thin Cloudflare API v4 client for DNS records.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultBase = "https://api.cloudflare.com/client/v4"
	maxBody     = 4 << 20
	maxMsg      = 256
)

var (
	ErrUnauthorized = errors.New("cloudflare: unauthorized")
	ErrZoneNotFound = errors.New("cloudflare: zone not found")
)

// APIError is a Cloudflare API failure. It never contains the token.
type APIError struct {
	Status  int
	Code    int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("cloudflare: API error (HTTP %d, code %d): %s", e.Status, e.Code, e.Message)
}

type Zone struct{ ID, Name string }

type SRVData struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Port     uint16 `json:"port"`
	Target   string `json:"target"`
}

type Record struct {
	ID       string   `json:"id,omitempty"`
	Type     string   `json:"type"`
	Name     string   `json:"name"`
	Content  string   `json:"content,omitempty"`
	TTL      int      `json:"ttl"`
	Proxied  *bool    `json:"proxied,omitempty"`
	Priority *uint16  `json:"priority,omitempty"`
	Data     *SRVData `json:"data,omitempty"`
	Comment  string   `json:"comment,omitempty"`
}

// NewRecord returns a record with TTL auto (1) and proxied=false.
func NewRecord(typ, name, content string) Record {
	p := false
	return Record{Type: typ, Name: name, Content: content, TTL: 1, Proxied: &p}
}

type Client struct {
	BaseURL string
	token   string
	HTTP    *http.Client
}

func New(token string) *Client {
	base := os.Getenv("MAILBAA_CF_API_BASE")
	if base == "" {
		base = defaultBase
	}
	return &Client{
		BaseURL: strings.TrimRight(base, "/"),
		token:   token,
		HTTP:    &http.Client{Timeout: 15 * time.Second},
	}
}

type envelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

func (c *Client) scrub(s string) string {
	if c.token != "" {
		s = strings.ReplaceAll(s, c.token, "***")
	}
	if len(s) > maxMsg {
		s = s[:maxMsg]
	}
	return s
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, body any) (*envelope, error) {
	u := c.BaseURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, errors.New("cloudflare: building request failed")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// url.Error may embed the URL; the token is only in a header, but keep it minimal.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("cloudflare: request failed")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, errors.New("cloudflare: reading response failed")
	}
	var env envelope
	jsonErr := json.Unmarshal(raw, &env)

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, ErrUnauthorized
	}
	for _, e := range env.Errors {
		if e.Code == 9109 || e.Code == 10000 {
			return nil, ErrUnauthorized
		}
	}
	if jsonErr != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil, errors.New("cloudflare: invalid response")
		}
		return nil, &APIError{Status: resp.StatusCode, Message: c.scrub(strings.TrimSpace(string(raw)))}
	}
	if !env.Success || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		ae := &APIError{Status: resp.StatusCode}
		if len(env.Errors) > 0 {
			ae.Code = env.Errors[0].Code
			ae.Message = c.scrub(env.Errors[0].Message)
		}
		return nil, ae
	}
	return &env, nil
}

func (c *Client) VerifyToken(ctx context.Context) error {
	env, err := c.do(ctx, http.MethodGet, "/user/tokens/verify", nil, nil)
	if err != nil {
		return err
	}
	var r struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(env.Result, &r) != nil || r.Status != "active" {
		return ErrUnauthorized
	}
	return nil
}

// FindZone tries each suffix of domain with at least two labels, longest first.
func (c *Client) FindZone(ctx context.Context, domain string) (Zone, error) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	labels := strings.Split(name, ".")
	for i := 0; len(labels)-i >= 2; i++ {
		cand := strings.Join(labels[i:], ".")
		env, err := c.do(ctx, http.MethodGet, "/zones", url.Values{"name": {cand}, "status": {"active"}}, nil)
		if err != nil {
			return Zone{}, err
		}
		var zs []Zone
		var raw []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(env.Result, &raw); err != nil {
			return Zone{}, errors.New("cloudflare: invalid response")
		}
		for _, z := range raw {
			zs = append(zs, Zone{ID: z.ID, Name: z.Name})
		}
		if len(zs) > 0 {
			return zs[0], nil
		}
	}
	return Zone{}, ErrZoneNotFound
}

func (c *Client) ListRecords(ctx context.Context, zoneID, name string) ([]Record, error) {
	var out []Record
	for page := 1; page <= 1000; page++ {
		q := url.Values{"name": {name}, "per_page": {"100"}, "page": {strconv.Itoa(page)}}
		env, err := c.do(ctx, http.MethodGet, "/zones/"+url.PathEscape(zoneID)+"/dns_records", q, nil)
		if err != nil {
			return nil, err
		}
		var recs []Record
		if err := json.Unmarshal(env.Result, &recs); err != nil {
			return nil, errors.New("cloudflare: invalid response")
		}
		out = append(out, recs...)
		if page >= env.ResultInfo.TotalPages {
			break
		}
	}
	return out, nil
}

func (c *Client) CreateRecord(ctx context.Context, zoneID string, r Record) (Record, error) {
	r.ID = ""
	env, err := c.do(ctx, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/dns_records", nil, r)
	if err != nil {
		return Record{}, err
	}
	var out Record
	if err := json.Unmarshal(env.Result, &out); err != nil {
		return Record{}, errors.New("cloudflare: invalid response")
	}
	return out, nil
}

func (c *Client) UpdateRecord(ctx context.Context, zoneID, recordID string, r Record) error {
	r.ID = ""
	_, err := c.do(ctx, http.MethodPut, "/zones/"+url.PathEscape(zoneID)+"/dns_records/"+url.PathEscape(recordID), nil, r)
	return err
}

func (c *Client) DeleteRecord(ctx context.Context, zoneID, recordID string) error {
	_, err := c.do(ctx, http.MethodDelete, "/zones/"+url.PathEscape(zoneID)+"/dns_records/"+url.PathEscape(recordID), nil, nil)
	return err
}
