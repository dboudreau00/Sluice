// Command canary polls the real provider endpoints and reports when a response
// stops matching its recorded fixture.
//
// This exists because the expensive failure in feed tooling is not a loud one.
// A provider renames a field, the adapter keeps returning HTTP 200, the parser
// yields zero observations, and nobody notices until an incident review asks
// why a whole feed went quiet three weeks ago. The canary turns that into an
// issue with the drifted field names in the title.
//
//	go run ./internal/canary            # human readable
//	go run ./internal/canary -github    # writes a GitHub Actions step summary
//
// Exit codes: 0 all good, 1 drift detected, 2 the canary itself broke.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	sluice "github.com/yourorg/sluice"
)

// probe describes how to fetch one feed's raw response for shape comparison.
// It duplicates endpoint knowledge from the adapters on purpose: if a probe
// and its adapter drift apart, that is itself worth knowing.
type probe struct {
	slug    string
	url     string
	method  string
	body    string
	headers func(creds sluice.Credentials) map[string]string
	fixture string // empty for plain-text feeds, which are shape-checked differently
	needs   func(creds sluice.Credentials) bool
}

func abuseKey(c sluice.Credentials) map[string]string {
	return map[string]string{"Auth-Key": c.AbuseCh}
}
func hasAbuse(c sluice.Credentials) bool     { return c.AbuseCh != "" }
func hasPhishTank(c sluice.Credentials) bool { return c.PhishTank != "" }

func probes(c sluice.Credentials) []probe {
	return []probe{
		{slug: "urlhaus", method: "GET",
			url:     "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/25/",
			headers: abuseKey, fixture: "urlhaus_recent.json", needs: hasAbuse},
		{slug: "threatfox", method: "POST",
			url:     "https://threatfox-api.abuse.ch/api/v1/",
			body:    `{"query":"get_iocs","days":1}`,
			headers: abuseKey, fixture: "threatfox_recent.json", needs: hasAbuse},
		{slug: "malwarebazaar", method: "POST",
			url:     "https://mb-api.abuse.ch/api/v1/",
			body:    "query=get_recent&selector=time",
			headers: abuseKey, fixture: "malwarebazaar_recent.json", needs: hasAbuse},
		{slug: "phishtank", method: "GET",
			url:     "https://data.phishtank.com/data/" + c.PhishTank + "/online-valid.json",
			fixture: "phishtank_online_valid.json", needs: hasPhishTank},

		// Plain-text lists: no JSON shape, so these are checked by parse rate.
		{slug: "feodotracker", method: "GET", url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"},
		{slug: "openphish", method: "GET", url: "https://openphish.com/feed.txt"},
		{slug: "blocklist_de", method: "GET", url: "https://lists.blocklist.de/lists/all.txt"},
		{slug: "cins_army", method: "GET", url: "https://cinsscore.com/list/ci-badguys.txt"},
		{slug: "tor_exits", method: "GET", url: "https://check.torproject.org/torbulkexitlist"},
		{slug: "spamhaus_drop", method: "GET", url: "https://www.spamhaus.org/drop/drop.txt"},
	}
}

type result struct {
	Slug     string   `json:"slug"`
	State    string   `json:"state"` // ok, drift, error, skipped
	Detail   string   `json:"detail,omitempty"`
	Added    []string `json:"added_fields,omitempty"`
	Removed  []string `json:"removed_fields,omitempty"`
	Parsed   int      `json:"parsed_observations"`
	ParsePct int      `json:"parse_rate_pct,omitempty"`
}

func main() {
	var (
		gh      = flag.Bool("github", false, "emit a GitHub Actions step summary")
		asJSON  = flag.Bool("json", false, "emit machine-readable results")
		timeout = flag.Duration("timeout", 3*time.Minute, "overall deadline")
		only    = flag.String("only", "", "check a single feed by slug")
	)
	flag.Parse()

	creds := sluice.Credentials{
		AbuseCh:   os.Getenv("ABUSECH_AUTH_KEY"),
		PhishTank: os.Getenv("PHISHTANK_APP_KEY"),
		AnyRun:    os.Getenv("ANYRUN_API_KEY"),
	}
	ua := os.Getenv("SLUICE_USER_AGENT")
	if ua == "" {
		ua = "sluice-canary/" + sluice.Version + " (+https://github.com/yourorg/sluice)"
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := &http.Client{Timeout: 60 * time.Second}
	registry := sluice.NewRegistry(creds, sluice.WithUserAgent(ua))

	var results []result
	for _, p := range probes(creds) {
		if *only != "" && p.slug != *only {
			continue
		}
		if p.needs != nil && !p.needs(creds) {
			results = append(results, result{Slug: p.slug, State: "skipped",
				Detail: "credential not provided to this run"})
			continue
		}
		results = append(results, check(ctx, client, registry, p, creds, ua))
		// Be a good citizen: these are free services.
		time.Sleep(2 * time.Second)
	}

	drift := 0
	for _, r := range results {
		if r.State == "drift" || r.State == "error" {
			drift++
		}
	}

	switch {
	case *asJSON:
		json.NewEncoder(os.Stdout).Encode(results)
	case *gh:
		writeSummary(results)
	default:
		printText(results)
	}

	if drift > 0 {
		os.Exit(1)
	}
}

func check(ctx context.Context, client *http.Client, reg *sluice.Registry, p probe, creds sluice.Credentials, ua string) result {
	r := result{Slug: p.slug, State: "ok"}

	// 1. Does the adapter still produce observations against live data?
	feed, err := reg.Feed(p.slug)
	if err != nil {
		return result{Slug: p.slug, State: "skipped", Detail: err.Error()}
	}
	obs, err := feed.Fetch(ctx, client)
	if err != nil {
		return result{Slug: p.slug, State: "error", Detail: err.Error()}
	}
	r.Parsed = len(obs)
	if len(obs) == 0 {
		r.State = "drift"
		r.Detail = "adapter returned zero observations from a live response"
		return r
	}

	// 2. Compare the raw response shape against the recorded fixture.
	raw, err := fetchRaw(ctx, client, p, creds, ua)
	if err != nil {
		r.State = "error"
		r.Detail = "raw fetch: " + err.Error()
		return r
	}

	if p.fixture == "" {
		// Plain-text list. The meaningful signal is what fraction of
		// non-comment lines still classify as indicators. A provider adding a
		// column or switching to CSV shows up here as a collapse.
		total, parsed := parseRate(raw)
		if total == 0 {
			r.State = "drift"
			r.Detail = "live list is empty"
			return r
		}
		r.ParsePct = parsed * 100 / total
		if r.ParsePct < 90 {
			r.State = "drift"
			r.Detail = fmt.Sprintf("only %d%% of %d lines classify as indicators", r.ParsePct, total)
		}
		return r
	}

	fixture, err := os.ReadFile(filepath.Join("testdata", p.fixture))
	if err != nil {
		r.State = "error"
		r.Detail = "read fixture: " + err.Error()
		return r
	}

	live, errL := shapeOf(raw)
	rec, errR := shapeOf(fixture)
	if errL != nil || errR != nil {
		r.State = "error"
		r.Detail = "shape parse failed; the response may no longer be JSON"
		return r
	}

	for path := range live {
		if _, ok := rec[path]; !ok {
			r.Added = append(r.Added, path)
		}
	}
	for path, kind := range rec {
		if _, ok := live[path]; !ok {
			r.Removed = append(r.Removed, path+" ("+kind+")")
		}
	}
	sort.Strings(r.Added)
	sort.Strings(r.Removed)

	// A removed field is a break. A new field is informational: providers add
	// columns routinely and it costs nothing until someone wants to use it.
	if len(r.Removed) > 0 {
		r.State = "drift"
		r.Detail = fmt.Sprintf("%d field(s) disappeared from the live response", len(r.Removed))
	}
	return r
}

func fetchRaw(ctx context.Context, client *http.Client, p probe, creds sluice.Credentials, ua string) ([]byte, error) {
	var body io.Reader
	if p.body != "" {
		body = strings.NewReader(p.body)
	}
	req, err := http.NewRequestWithContext(ctx, p.method, p.url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	if p.body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if p.headers != nil {
		for k, v := range p.headers(creds) {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

// shapeOf reduces a JSON document to a set of "path -> kind" entries. Array
// elements collapse into one path so a 3-record fixture compares fairly with a
// 1000-record live response, and the union of keys across elements is kept so
// an optional field present in only some records still registers.
func shapeOf(b []byte) (map[string]string, error) {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	out := map[string]string{}
	walk(v, "", out)
	return out, nil
}

func walk(v any, path string, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		if path != "" {
			out[path] = "object"
		}
		for k, child := range t {
			p := k
			if path != "" {
				p = path + "." + k
			}
			walk(child, p, out)
		}
	case []any:
		out[path] = "array"
		for _, child := range t {
			walk(child, path+"[]", out)
		}
	case nil:
		// Null is not evidence of a type. Record presence only, and never let
		// a null in the fixture masquerade as a removed field later.
		if _, seen := out[path]; !seen {
			out[path] = "null"
		}
	case bool:
		out[path] = "bool"
	case float64:
		promote(out, path, "number")
	case string:
		promote(out, path, "string")
	}
}

// promote lets a concrete type win over a previously recorded null.
func promote(out map[string]string, path, kind string) {
	if existing, ok := out[path]; !ok || existing == "null" {
		out[path] = kind
	}
}

func parseRate(raw []byte) (total, parsed int) {
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Spamhaus-style trailing comments are legitimate.
		if cut, _, found := strings.Cut(line, ";"); found {
			line = strings.TrimSpace(cut)
		}
		total++
		if _, ok := sluice.Classify(line); ok {
			parsed++
		}
	}
	return total, parsed
}

func printText(rs []result) {
	for _, r := range rs {
		mark := map[string]string{"ok": "ok  ", "drift": "DRIFT", "error": "ERROR", "skipped": "skip"}[r.State]
		fmt.Printf("%-6s %-16s %s\n", mark, r.Slug, r.Detail)
		for _, f := range r.Removed {
			fmt.Printf("           - %s\n", f)
		}
		for _, f := range r.Added {
			fmt.Printf("           + %s (new, informational)\n", f)
		}
	}
}

func writeSummary(rs []result) {
	var b strings.Builder
	b.WriteString("## Feed canary\n\n| feed | state | observations | detail |\n|---|---|---|---|\n")
	for _, r := range rs {
		icon := map[string]string{"ok": "🟢", "drift": "🟠", "error": "🔴", "skipped": "⚪"}[r.State]
		b.WriteString(fmt.Sprintf("| `%s` | %s %s | %d | %s |\n",
			r.Slug, icon, r.State, r.Parsed, r.Detail))
	}
	for _, r := range rs {
		if len(r.Removed) == 0 && len(r.Added) == 0 {
			continue
		}
		b.WriteString("\n### " + r.Slug + "\n")
		for _, f := range r.Removed {
			b.WriteString("- **gone:** `" + f + "`\n")
		}
		for _, f := range r.Added {
			b.WriteString("- new: `" + f + "`\n")
		}
	}

	out := b.String()
	fmt.Print(out)
	if path := os.Getenv("GITHUB_STEP_SUMMARY"); path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		if err == nil {
			defer f.Close()
			f.WriteString(out)
		}
	}
	// Written to a file rather than an output variable so the issue body can
	// carry the full table without shell-escaping it.
	os.WriteFile("canary-report.md", []byte(out), 0o644)
}
