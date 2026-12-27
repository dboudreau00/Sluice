package sluice

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Version is reported in the default User-Agent.
const Version = "0.1.0"

// ErrNeedsCredential is returned by Registry.Feed when a feed exists but the
// credential unlocking it was not supplied.
var ErrNeedsCredential = errors.New("sluice: feed requires a credential that was not provided")

// Descriptor is a feed's static identity: who publishes it, what it costs you
// in obligations, and how often it is polite to ask.
type Descriptor struct {
	Slug     string  `json:"slug"`
	Name     string  `json:"name"`
	Vendor   string  `json:"vendor"`
	Homepage string  `json:"homepage"`
	Licence  Licence `json:"licence"`

	// NeedsKey reports whether a credential is mandatory. As of 2025 every
	// abuse.ch community API requires one; there is no anonymous fallback.
	NeedsKey bool `json:"needs_key"`

	// MinInterval is the shortest polling interval that is reasonable for this
	// feed, based on how often the provider actually publishes. Polling faster
	// wastes their bandwidth and earns rate limits without producing new data.
	MinInterval time.Duration `json:"min_interval"`
}

// Feed is one upstream intelligence source.
//
// Implementations must be safe for concurrent use and must respect ctx.
type Feed interface {
	Descriptor() Descriptor
	Fetch(ctx context.Context, c *http.Client) ([]Observation, error)
}

// Credentials holds the API keys that unlock authenticated feeds. Every field
// is optional; feeds whose credential is absent are simply not registered.
type Credentials struct {
	// AbuseCh is one free key from https://auth.abuse.ch/ that unlocks
	// URLhaus, ThreatFox and MalwareBazaar together.
	AbuseCh string
	// PhishTank is a free application key. It raises the dump refresh from
	// every six hours to every three.
	PhishTank string
	// AnyRun unlocks the ANY.RUN STIX bundle. Note that only the demo bundle
	// is open and it lags roughly six months; live feeds are a paid product.
	AnyRun string
}

// Registry is the set of feeds available given a set of credentials.
type Registry struct {
	feeds map[string]Feed
}

// NewRegistry builds the registry. Feeds needing a credential you did not
// supply are left out entirely, so ranging over All never yields a feed that
// is guaranteed to fail.
func NewRegistry(creds Credentials, opts ...Option) *Registry {
	r := &Registry{feeds: map[string]Feed{}}
	add := func(f Feed) { r.feeds[f.Descriptor().Slug] = f }

	// Open feeds, no credential required.
	add(NewFeodoTracker(opts...))
	add(NewOpenPhish(opts...))
	add(NewBlocklistDE(opts...))
	add(NewCINSArmy(opts...))
	add(NewTorExits(opts...))
	add(NewSpamhausDROP(opts...))

	if creds.AbuseCh != "" {
		add(NewURLhaus(creds.AbuseCh, opts...))
		add(NewThreatFox(creds.AbuseCh, opts...))
		add(NewMalwareBazaar(creds.AbuseCh, opts...))
	}
	if creds.PhishTank != "" {
		add(NewPhishTank(creds.PhishTank, opts...))
	}
	if creds.AnyRun != "" {
		add(NewAnyRun(creds.AnyRun, opts...))
	}
	return r
}

// Feed returns one feed by slug.
func (r *Registry) Feed(slug string) (Feed, error) {
	f, ok := r.feeds[slug]
	if !ok {
		if _, known := knownSlugs[slug]; known {
			return nil, fmt.Errorf("%w: %s", ErrNeedsCredential, slug)
		}
		return nil, fmt.Errorf("sluice: no feed named %q", slug)
	}
	return f, nil
}

// All returns every available feed, ordered by slug for stable output.
func (r *Registry) All() []Feed {
	out := make([]Feed, 0, len(r.feeds))
	for _, f := range r.feeds {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Descriptor().Slug < out[j].Descriptor().Slug
	})
	return out
}

// Permitted returns only the feeds whose terms clear a gate. Call this before
// you build a public blocklist, not after.
func (r *Registry) Permitted(g *Gate) []Feed {
	var out []Feed
	for _, f := range r.All() {
		if ok, _ := g.Permits(f.Descriptor().Licence); ok {
			out = append(out, f)
		}
	}
	return out
}

// knownSlugs lets Feed() distinguish "you forgot the key" from "no such feed".
var knownSlugs = map[string]bool{
	"urlhaus": true, "threatfox": true, "malwarebazaar": true,
	"phishtank": true, "anyrun": true,
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

type config struct {
	baseURL   string
	userAgent string
}

// Option customises a feed. WithBaseURL is what makes every adapter testable
// against a local fixture server.
type Option func(*config)

// WithBaseURL overrides the upstream endpoint. Used by the test suite and the
// canary; you should not need it in production.
func WithBaseURL(u string) Option {
	return func(c *config) { c.baseURL = strings.TrimRight(u, "/") }
}

// WithUserAgent sets the User-Agent header.
//
// Set this. PhishTank rate limits or challenges blank and generic agents, and
// abuse.ch would rather email you than silently ban your key. Include a
// contact address.
func WithUserAgent(ua string) Option {
	return func(c *config) { c.userAgent = ua }
}

func newConfig(defaultBase string, opts ...Option) config {
	c := config{
		baseURL:   defaultBase,
		userAgent: "sluice/" + Version + " (+https://github.com/dboudreau00/sluice)",
	}
	for _, o := range opts {
		o(&c)
	}
	return c
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

// HTTPError carries the status code so callers can distinguish a rate limit
// from a revoked key from an outage, and back off accordingly.
type HTTPError struct {
	URL        string
	StatusCode int
	Status     string
	Body       string
}

func (e *HTTPError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("sluice: %s returned %s: %s", e.URL, e.Status, e.Body)
	}
	return fmt.Sprintf("sluice: %s returned %s", e.URL, e.Status)
}

// Retryable reports whether waiting and trying again might help.
func (e *HTTPError) Retryable() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

func (c config) do(ctx context.Context, client *http.Client, method, url, body string, hdr map[string]string) (io.ReadCloser, error) {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept-Encoding", "gzip")
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}

	if client == nil {
		client = &http.Client{Timeout: 90 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, &HTTPError{
			URL: url, StatusCode: resp.StatusCode, Status: resp.Status,
			Body: strings.TrimSpace(string(snippet)),
		}
	}

	// net/http decompresses transparently only when it set the header itself.
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			resp.Body.Close()
			return nil, err
		}
		return struct {
			io.Reader
			io.Closer
		}{gz, resp.Body}, nil
	}
	return resp.Body, nil
}

func (c config) getJSON(ctx context.Context, client *http.Client, url string, hdr map[string]string, into any) error {
	body, err := c.do(ctx, client, http.MethodGet, url, "", hdr)
	if err != nil {
		return err
	}
	defer body.Close()
	return json.NewDecoder(body).Decode(into)
}

func (c config) postJSON(ctx context.Context, client *http.Client, url, form string, hdr map[string]string, into any) error {
	body, err := c.do(ctx, client, http.MethodPost, url, form, hdr)
	if err != nil {
		return err
	}
	defer body.Close()
	return json.NewDecoder(body).Decode(into)
}

// eachLine walks a plain-text list, skipping blanks and comments.
func (c config) eachLine(ctx context.Context, client *http.Client, url string, hdr map[string]string, fn func(string)) error {
	body, err := c.do(ctx, client, http.MethodGet, url, "", hdr)
	if err != nil {
		return err
	}
	defer body.Close()

	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024) // some lists have long lines
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fn(line)
	}
	return sc.Err()
}

func expires(d time.Duration) *time.Time {
	t := time.Now().UTC().Add(d)
	return &t
}

func itoa(i int) string { return strconv.Itoa(i) }

// splitHostPort peels a :port suffix, reporting an error when there isn't one.
// A bare IPv6 address errors here, which is the behaviour callers want: it has
// colons but no port to strip.
func splitHostPort(s string) (host, port string, err error) {
	return net.SplitHostPort(s)
}
