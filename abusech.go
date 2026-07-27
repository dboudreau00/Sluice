package sluice

// abuse.ch moved every community API behind a mandatory Auth-Key header. One
// free key from https://auth.abuse.ch/ covers URLhaus, ThreatFox and
// MalwareBazaar. There is no anonymous fallback worth implementing: requests
// without the header are rejected outright.

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// abuseLicence is shared by all three abuse.ch feeds.
//
// Commercial is Ask, not Allowed: the community API is free under fair use,
// but abuse.ch states that commercial or for-profit use may require their paid
// subscription. Redistribute is Prohibited because you are consuming their
// dataset, not licensing it onward.
func abuseLicence(product, terms string) Licence {
	return Licence{
		Class:        ClassFreeNonComm,
		Commercial:   Ask,
		Redistribute: Prohibited,
		Attribution:  "Data from abuse.ch " + product,
		Note:         "Community API is free under fair use. Commercial or for-profit use may require the paid abuse.ch API.",
		TermsURL:     terms,
	}
}

func abuseHeader(key string) map[string]string { return map[string]string{"Auth-Key": key} }

// ---------------------------------------------------------------------------
// URLhaus
// ---------------------------------------------------------------------------

// URLhaus tracks URLs used for malware distribution.
type URLhaus struct {
	cfg   config
	key   string
	Limit int // recent-URL page size, default 1000
}

func NewURLhaus(key string, opts ...Option) *URLhaus {
	return &URLhaus{cfg: newConfig("https://urlhaus-api.abuse.ch/v1", opts...), key: key, Limit: 1000}
}

func (f *URLhaus) Descriptor() Descriptor {
	return Descriptor{
		Slug: "urlhaus", Name: "URLhaus malware URLs", Vendor: "abuse.ch",
		Homepage: "https://urlhaus.abuse.ch/", NeedsKey: true,
		MinInterval: 5 * time.Minute,
		Licence:     abuseLicence("URLhaus", "https://urlhaus.abuse.ch/api/"),
	}
}

type urlhausResponse struct {
	QueryStatus string `json:"query_status"`
	URLs        []struct {
		ID        string   `json:"id"`
		URL       string   `json:"url"`
		Host      string   `json:"host"`
		Status    string   `json:"url_status"`
		DateAdded string   `json:"date_added"`
		Threat    string   `json:"threat"`
		Reporter  string   `json:"reporter"`
		Reference string   `json:"urlhaus_reference"`
		Tags      []string `json:"tags"`
	} `json:"urls"`
}

func (f *URLhaus) Fetch(ctx context.Context, c *http.Client) ([]Observation, error) {
	var r urlhausResponse
	url := f.cfg.baseURL + "/urls/recent/limit/" + itoa(f.Limit) + "/"
	if err := f.cfg.getJSON(ctx, c, url, abuseHeader(f.key), &r); err != nil {
		return nil, err
	}
	if err := abuseStatus(r.QueryStatus); err != nil {
		return nil, err
	}

	lic := f.Descriptor().Licence
	out := make([]Observation, 0, len(r.URLs)*2)
	for _, u := range r.URLs {
		seen := parseAbuseTime(u.DateAdded)
		tags := append([]string{}, u.Tags...)
		if u.Status != "" {
			tags = append(tags, u.Status)
		}
		out = append(out, Observation{
			Type: TypeURL, Value: u.URL, Source: "urlhaus", Licence: lic,
			SeenAt: seen, ExpiresAt: expires(90 * 24 * time.Hour),
			ThreatType: u.Threat, Reporter: u.Reporter, Reference: u.Reference,
			Tags: tags, Raw: map[string]any{"id": u.ID, "url_status": u.Status},
		})
		// The host is worth its own record: URL paths rotate far faster than
		// the infrastructure serving them, so host-level correlation survives
		// campaign churn that URL-level correlation misses.
		if t, ok := Classify(u.Host); ok {
			out = append(out, Observation{
				Type: t, Value: u.Host, Source: "urlhaus", Licence: lic,
				SeenAt: seen, ExpiresAt: expires(90 * 24 * time.Hour),
				ThreatType: u.Threat, Reference: u.Reference,
				Tags: []string{"distribution-host"},
			})
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// ThreatFox
// ---------------------------------------------------------------------------

// ThreatFox is abuse.ch's open IOC exchange, and the best free source of
// malware family attribution.
type ThreatFox struct {
	cfg  config
	key  string
	Days int // lookback; upstream caps this endpoint at 7
}

func NewThreatFox(key string, opts ...Option) *ThreatFox {
	return &ThreatFox{cfg: newConfig("https://threatfox-api.abuse.ch/api/v1", opts...), key: key, Days: 1}
}

func (f *ThreatFox) Descriptor() Descriptor {
	return Descriptor{
		Slug: "threatfox", Name: "ThreatFox IOCs", Vendor: "abuse.ch",
		Homepage: "https://threatfox.abuse.ch/", NeedsKey: true,
		MinInterval: 10 * time.Minute,
		Licence:     abuseLicence("ThreatFox", "https://threatfox.abuse.ch/api/"),
	}
}

type threatFoxResponse struct {
	QueryStatus string `json:"query_status"`
	Data        []struct {
		ID         string   `json:"id"`
		IOC        string   `json:"ioc"`
		IOCType    string   `json:"ioc_type"`
		ThreatType string   `json:"threat_type"`
		Malware    string   `json:"malware_printable"`
		Confidence int      `json:"confidence_level"`
		FirstSeen  string   `json:"first_seen"`
		Reporter   string   `json:"reporter"`
		Reference  string   `json:"reference"`
		Tags       []string `json:"tags"`
	} `json:"data"`
}

func (f *ThreatFox) Fetch(ctx context.Context, c *http.Client) ([]Observation, error) {
	days := f.Days
	if days < 1 || days > 7 {
		days = 1 // the recent-IOC endpoint refuses more than 7 days
	}
	var r threatFoxResponse
	err := f.cfg.postJSON(ctx, c, f.cfg.baseURL+"/",
		`{"query":"get_iocs","days":`+itoa(days)+`}`, abuseHeader(f.key), &r)
	if err != nil {
		return nil, err
	}
	if err := abuseStatus(r.QueryStatus); err != nil {
		return nil, err
	}

	lic := f.Descriptor().Licence
	out := make([]Observation, 0, len(r.Data))
	for _, d := range r.Data {
		typ, ok := Classify(d.IOC)
		if !ok {
			continue
		}
		// ThreatFox appends :port to C2 indicators. Index the bare host so it
		// correlates with feeds that publish addresses alone; the original
		// string stays in Raw.
		value := d.IOC
		if typ == TypeIPv4 || typ == TypeIPv6 || typ == TypeDomain {
			if h, _, err := splitHostPort(d.IOC); err == nil {
				value = h
			}
		}
		out = append(out, Observation{
			Type: typ, Value: value, Source: "threatfox", Licence: lic,
			SeenAt: parseAbuseTime(d.FirstSeen),
			// Upstream expires indicators at six months, because cloud
			// addresses change tenants. Mirror it exactly.
			ExpiresAt:     expires(180 * 24 * time.Hour),
			ThreatType:    d.ThreatType,
			MalwareFamily: FamilyLabel(d.Malware),
			Reporter:      d.Reporter, Reference: d.Reference, Tags: d.Tags,
			Raw: map[string]any{
				"id": d.ID, "reported_ioc": d.IOC,
				"ioc_type": d.IOCType, "confidence_level": d.Confidence,
				"malware_printable": d.Malware,
			},
		})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// MalwareBazaar
// ---------------------------------------------------------------------------

// MalwareBazaar publishes sample metadata. Hashes and family labels only; this
// adapter never downloads binaries.
type MalwareBazaar struct {
	cfg config
	key string
}

func NewMalwareBazaar(key string, opts ...Option) *MalwareBazaar {
	return &MalwareBazaar{cfg: newConfig("https://mb-api.abuse.ch/api/v1", opts...), key: key}
}

func (f *MalwareBazaar) Descriptor() Descriptor {
	return Descriptor{
		Slug: "malwarebazaar", Name: "MalwareBazaar samples", Vendor: "abuse.ch",
		Homepage: "https://bazaar.abuse.ch/", NeedsKey: true,
		MinInterval: 15 * time.Minute,
		Licence:     abuseLicence("MalwareBazaar", "https://bazaar.abuse.ch/api/"),
	}
}

type bazaarResponse struct {
	QueryStatus string `json:"query_status"`
	Data        []struct {
		SHA256    string   `json:"sha256_hash"`
		MD5       string   `json:"md5_hash"`
		FileName  string   `json:"file_name"`
		FileType  string   `json:"file_type"`
		Signature string   `json:"signature"`
		Reporter  string   `json:"reporter"`
		FirstSeen string   `json:"first_seen"`
		Tags      []string `json:"tags"`
	} `json:"data"`
}

func (f *MalwareBazaar) Fetch(ctx context.Context, c *http.Client) ([]Observation, error) {
	var r bazaarResponse
	err := f.cfg.postJSON(ctx, c, f.cfg.baseURL+"/",
		"query=get_recent&selector=time", abuseHeader(f.key), &r)
	if err != nil {
		return nil, err
	}
	if err := abuseStatus(r.QueryStatus); err != nil {
		return nil, err
	}

	lic := f.Descriptor().Licence
	out := make([]Observation, 0, len(r.Data))
	for _, d := range r.Data {
		if d.SHA256 == "" {
			continue
		}
		out = append(out, Observation{
			Type: TypeSHA256, Value: d.SHA256, Source: "malwarebazaar", Licence: lic,
			SeenAt: parseAbuseTime(d.FirstSeen), ThreatType: "malware_sample",
			MalwareFamily: FamilyLabel(d.Signature), Reporter: d.Reporter,
			Reference: "https://bazaar.abuse.ch/sample/" + d.SHA256 + "/",
			Tags:      d.Tags,
			Raw: map[string]any{
				"file_name": d.FileName, "file_type": d.FileType,
				"md5": d.MD5, "signature": d.Signature,
			},
		})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

// abuseStatus turns the JSON-level status field into an error. All three APIs
// return HTTP 200 with query_status set on failure, so checking the status
// code alone silently produces empty result sets.
func abuseStatus(s string) error {
	switch s {
	case "", "ok":
		return nil
	case "no_results":
		return nil // legitimately empty, not a failure
	default:
		return &FeedError{Reason: "abuse.ch query_status=" + s}
	}
}

// FeedError is a provider-level failure that arrived with a 200 status.
type FeedError struct{ Reason string }

func (e *FeedError) Error() string { return "sluice: " + e.Reason }

func parseAbuseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{
		"2006-01-02 15:04:05 UTC",
		"2006-01-02 15:04:05",
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}
