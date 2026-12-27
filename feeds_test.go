package sluice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// fixtureServer serves synthetic responses by request path. Every adapter is
// exercised against it, so the whole suite runs offline and deterministically.
func fixtureServer(t *testing.T, routes map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, ok := routes[r.URL.Path]
		if !ok {
			t.Errorf("unexpected request path %q; adapter is calling the wrong endpoint", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatalf("read fixture %s: %v", name, err)
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fetch(t *testing.T, f Feed) []Observation {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	obs, err := f.Fetch(ctx, nil)
	if err != nil {
		t.Fatalf("%s fetch: %v", f.Descriptor().Slug, err)
	}
	return obs
}

// find returns the first observation with the given value, failing if absent.
func find(t *testing.T, obs []Observation, value string) Observation {
	t.Helper()
	for _, o := range obs {
		if o.Value == value {
			return o
		}
	}
	t.Fatalf("no observation with value %q in %d results", value, len(obs))
	return Observation{}
}

// ---------------------------------------------------------------------------

func TestURLhaus(t *testing.T) {
	srv := fixtureServer(t, map[string]string{
		"/urls/recent/limit/1000/": "urlhaus_recent.json",
	})
	obs := fetch(t, NewURLhaus("test-key", WithBaseURL(srv.URL)))

	// Three URLs, each also yielding a host record.
	if len(obs) != 6 {
		t.Fatalf("got %d observations, want 6 (3 urls + 3 hosts)", len(obs))
	}

	u := find(t, obs, "http://192.0.2.15/razor/r4z0r.mips")
	if u.Type != TypeURL {
		t.Errorf("type = %q, want url", u.Type)
	}
	if u.ThreatType != "malware_download" {
		t.Errorf("threat_type = %q", u.ThreatType)
	}
	if want := mustTime("2026-07-21T09:02:05Z"); !u.SeenAt.Equal(want) {
		t.Errorf("seen_at = %v, want %v", u.SeenAt, want)
	}
	if u.Licence.Redistribute != Prohibited {
		t.Error("URLhaus observations must carry a redistribution prohibition")
	}

	// The host record is what survives URL path rotation.
	h := find(t, obs, "cdn-update.invalid")
	if h.Type != TypeDomain {
		t.Errorf("host type = %q, want domain", h.Type)
	}

	// A host published as ip:port must still classify and normalise.
	hp := find(t, obs, "198.51.100.7:8080")
	if hp.Type != TypeIPv4 {
		t.Errorf("ip:port host type = %q, want ipv4", hp.Type)
	}
	if got := Normalise(hp.Type, hp.Value); got != "198.51.100.7" {
		t.Errorf("normalised ip:port = %q, want 198.51.100.7", got)
	}
}

func TestThreatFox(t *testing.T) {
	srv := fixtureServer(t, map[string]string{"/": "threatfox_recent.json"})
	obs := fetch(t, NewThreatFox("test-key", WithBaseURL(srv.URL)))

	if len(obs) != 3 {
		t.Fatalf("got %d observations, want 3", len(obs))
	}

	// The :port suffix must be stripped from the indexed value so this
	// correlates with feeds that publish bare addresses.
	ip := find(t, obs, "198.51.100.44")
	if ip.Type != TypeIPv4 {
		t.Errorf("type = %q, want ipv4", ip.Type)
	}
	if ip.MalwareFamily != "redline" {
		t.Errorf("family = %q, want redline", ip.MalwareFamily)
	}
	if ip.Raw["reported_ioc"] != "198.51.100.44:443" {
		t.Error("the original ioc string must survive in Raw")
	}

	// Upstream retires indicators at six months. Anything longer resurrects
	// addresses that have already changed tenants.
	if ip.ExpiresAt == nil {
		t.Fatal("ThreatFox observations must carry an expiry")
	}
	ttl := ip.ExpiresAt.Sub(time.Now().UTC())
	if ttl > 181*24*time.Hour || ttl < 179*24*time.Hour {
		t.Errorf("ttl = %v, want ~180 days to mirror upstream expiry", ttl)
	}

	d := find(t, obs, "api-telemetry-sync.invalid")
	if d.Type != TypeDomain || d.MalwareFamily != "lumma" {
		t.Errorf("domain record = %+v", d)
	}
}

func TestMalwareBazaar(t *testing.T) {
	srv := fixtureServer(t, map[string]string{"/": "malwarebazaar_recent.json"})
	obs := fetch(t, NewMalwareBazaar("test-key", WithBaseURL(srv.URL)))

	if len(obs) != 2 {
		t.Fatalf("got %d observations, want 2", len(obs))
	}
	s := obs[0]
	if s.Type != TypeSHA256 {
		t.Errorf("type = %q, want sha256", s.Type)
	}
	if s.MalwareFamily != "agenttesla" {
		t.Errorf("family = %q, want agenttesla", s.MalwareFamily)
	}
	// A null signature must not become the string "null".
	if obs[1].MalwareFamily != "" {
		t.Errorf("unsigned sample family = %q, want empty", obs[1].MalwareFamily)
	}
}

func TestPhishTank(t *testing.T) {
	srv := fixtureServer(t, map[string]string{
		"/data/test-key/online-valid.json": "phishtank_online_valid.json",
	})
	obs := fetch(t, NewPhishTank("test-key", WithBaseURL(srv.URL)))

	if len(obs) != 2 {
		t.Fatalf("got %d observations, want 2", len(obs))
	}
	p := obs[0]
	if p.ThreatType != "phishing" {
		t.Errorf("threat_type = %q", p.ThreatType)
	}
	if !hasTag(p.Tags, "brand:microsoft") {
		t.Errorf("tags = %v, want a brand tag", p.Tags)
	}
	// "Other" is not a brand and must not become one.
	if hasTag(obs[1].Tags, "brand:other") {
		t.Error(`target "Other" must not produce a brand tag`)
	}
	if p.Licence.Commercial != Allowed {
		t.Error("PhishTank permits commercial use")
	}
	if p.Licence.Redistribute != Prohibited {
		t.Error("PhishTank prohibits redistribution")
	}
}

func TestListFeeds(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		file  string
		build func(string) Feed
		want  int
		typ   Type
	}{
		{"feodo", "/downloads/ipblocklist.txt", "feodo_ipblocklist.txt",
			func(u string) Feed { return NewFeodoTracker(WithBaseURL(u)) }, 3, TypeIPv4},
		{"openphish", "/feed.txt", "openphish_feed.txt",
			func(u string) Feed { return NewOpenPhish(WithBaseURL(u)) }, 3, TypeURL},
		{"blocklist_de", "/lists/all.txt", "blocklist_de_all.txt",
			func(u string) Feed { return NewBlocklistDE(WithBaseURL(u)) }, 4, TypeIPv4},
		{"cins", "/list/ci-badguys.txt", "cins_ci_badguys.txt",
			func(u string) Feed { return NewCINSArmy(WithBaseURL(u)) }, 3, TypeIPv4},
		{"tor", "/torbulkexitlist", "tor_exits.txt",
			func(u string) Feed { return NewTorExits(WithBaseURL(u)) }, 3, TypeIPv4},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := fixtureServer(t, map[string]string{c.path: c.file})
			obs := fetch(t, c.build(srv.URL))
			if len(obs) != c.want {
				t.Fatalf("got %d observations, want %d", len(obs), c.want)
			}
			slug := c.build(srv.URL).Descriptor().Slug
			for _, o := range obs {
				if o.Type != c.typ {
					t.Errorf("value %q classified as %q, want %q", o.Value, o.Type, c.typ)
				}
				if o.Source != slug {
					t.Errorf("source = %q, want %q", o.Source, slug)
				}
				if o.Licence.Class == "" {
					t.Errorf("observation %q carries no licence", o.Value)
				}
			}
		})
	}
}

// Comment and header lines must never reach the parser as indicators.
func TestListFeedSkipsComments(t *testing.T) {
	srv := fixtureServer(t, map[string]string{
		"/downloads/ipblocklist.txt": "feodo_ipblocklist.txt",
	})
	for _, o := range fetch(t, NewFeodoTracker(WithBaseURL(srv.URL))) {
		if len(o.Value) > 0 && (o.Value[0] == '#' || o.Value[0] == ';') {
			t.Errorf("comment line leaked through as an indicator: %q", o.Value)
		}
	}
}

func TestSpamhausDROP(t *testing.T) {
	srv := fixtureServer(t, map[string]string{"/drop/drop.txt": "spamhaus_drop.txt"})
	obs := fetch(t, NewSpamhausDROP(WithBaseURL(srv.URL)))

	if len(obs) != 3 {
		t.Fatalf("got %d observations, want 3", len(obs))
	}
	c := obs[0]
	if c.Type != TypeCIDR || c.Value != "192.0.2.0/24" {
		t.Errorf("first record = %s %s", c.Type, c.Value)
	}
	if c.Raw["sbl"] != "SBL123456" {
		t.Errorf("sbl reference = %v, want SBL123456", c.Raw["sbl"])
	}
}

func TestSTIXBundle(t *testing.T) {
	srv := fixtureServer(t, map[string]string{"/v1/feeds/stix.json": "anyrun_stix.json"})
	obs := fetch(t, NewAnyRun("dGVzdA==", WithBaseURL(srv.URL)))

	// Three objects, but the compound AND pattern describes a combination
	// rather than one indicator and must be skipped.
	if len(obs) != 2 {
		t.Fatalf("got %d observations, want 2 (compound pattern skipped)", len(obs))
	}

	ip := find(t, obs, "203.0.113.9")
	if ip.Type != TypeIPv4 || ip.MalwareFamily != "redline" {
		t.Errorf("sco record = %+v", ip)
	}

	// An explicit valid_until overrides the adapter's default TTL.
	d := find(t, obs, "payload-host.invalid")
	if d.ExpiresAt == nil || !d.ExpiresAt.Equal(mustTime("2026-07-13T07:10:00Z")) {
		t.Errorf("valid_until not honoured: %v", d.ExpiresAt)
	}
}

// ---------------------------------------------------------------------------

func TestHTTPErrorSurfacesStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte("slow down"))
	}))
	defer srv.Close()

	_, err := NewURLhaus("k", WithBaseURL(srv.URL)).Fetch(context.Background(), nil)
	he, ok := err.(*HTTPError)
	if !ok {
		t.Fatalf("error type = %T, want *HTTPError", err)
	}
	if he.StatusCode != http.StatusTooManyRequests {
		t.Errorf("status = %d", he.StatusCode)
	}
	if !he.Retryable() {
		t.Error("429 must be reported as retryable so callers back off rather than give up")
	}
}

// abuse.ch signals failure in the body with HTTP 200. Checking only the status
// code produces silently empty result sets, which is worse than an error.
func TestAbuseStatusInBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"query_status":"unauthorized","urls":[]}`))
	}))
	defer srv.Close()

	if _, err := NewURLhaus("bad", WithBaseURL(srv.URL)).Fetch(context.Background(), nil); err == nil {
		t.Fatal("a query_status failure with HTTP 200 must surface as an error")
	}
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}
