package sluice

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// PhishTank
// ---------------------------------------------------------------------------

// PhishTank publishes community-verified phishing URLs. A free application key
// raises the dump refresh from every six hours to every three.
//
// PhishTank rate limits or challenges requests with a blank or generic
// User-Agent, so pass WithUserAgent including a contact address.
type PhishTank struct {
	cfg config
	key string
}

func NewPhishTank(appKey string, opts ...Option) *PhishTank {
	return &PhishTank{cfg: newConfig("https://data.phishtank.com", opts...), key: appKey}
}

func (f *PhishTank) Descriptor() Descriptor {
	return Descriptor{
		Slug: "phishtank", Name: "PhishTank verified phishing", Vendor: "Cisco Talos",
		Homepage: "https://www.phishtank.com/", NeedsKey: true,
		MinInterval: time.Hour,
		Licence: Licence{
			Class: ClassFreeAttrib, Commercial: Allowed, Redistribute: Prohibited,
			Attribution: "Phishing data from PhishTank",
			Note:        "Free including commercial use, under a restrictive licence. Requires a descriptive User-Agent.",
			TermsURL:    "https://www.phishtank.com/developer_info.php",
		},
	}
}

type phishTankEntry struct {
	PhishID          string `json:"phish_id"`
	URL              string `json:"url"`
	PhishDetailURL   string `json:"phish_detail_url"`
	SubmissionTime   string `json:"submission_time"`
	VerificationTime string `json:"verification_time"`
	Verified         string `json:"verified"`
	Online           string `json:"online"`
	Target           string `json:"target"`
}

func (f *PhishTank) Fetch(ctx context.Context, c *http.Client) ([]Observation, error) {
	var entries []phishTankEntry
	url := f.cfg.baseURL + "/data/" + f.key + "/online-valid.json"
	if err := f.cfg.getJSON(ctx, c, url, nil, &entries); err != nil {
		return nil, err
	}

	lic := f.Descriptor().Licence
	out := make([]Observation, 0, len(entries))
	for _, e := range entries {
		if e.URL == "" {
			continue
		}
		seen, err := time.Parse(time.RFC3339, e.SubmissionTime)
		if err != nil {
			seen = time.Now().UTC()
		}
		tags := []string{"phishing", "verified"}
		if t := strings.TrimSpace(e.Target); t != "" && !strings.EqualFold(t, "Other") {
			tags = append(tags, "brand:"+strings.ToLower(t))
		}
		out = append(out, Observation{
			Type: TypeURL, Value: e.URL, Source: "phishtank", Licence: lic,
			SeenAt: seen.UTC(), ExpiresAt: expires(30 * 24 * time.Hour),
			ThreatType: "phishing", Reference: e.PhishDetailURL, Tags: tags,
			Raw: map[string]any{"phish_id": e.PhishID, "target": e.Target},
		})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// STIX 2.x bundles
// ---------------------------------------------------------------------------

// STIXBundle parses a STIX 2.x bundle into observations. It handles both SCOs
// carrying a bare value and indicator objects carrying a pattern.
//
// Use it for any TAXII collection, not just the feed below.
type STIXBundle struct {
	cfg      config
	desc     Descriptor
	path     string
	header   map[string]string
	ttl      time.Duration
	baseTags []string
}

func (f *STIXBundle) Descriptor() Descriptor { return f.desc }

// NewAnyRun returns the ANY.RUN STIX feed.
//
// Be clear about what this is: ANY.RUN's live TI Feeds are a paid product.
// Only the demo bundle is openly available and it lags roughly six months,
// which makes it useful for retro-hunting and for exercising this parser, and
// useless for live detection. It is registered only when a key is supplied.
func NewAnyRun(key string, opts ...Option) Feed {
	return &STIXBundle{
		cfg:  newConfig("https://api.any.run", opts...),
		path: "/v1/feeds/stix.json?period=day",
		desc: Descriptor{
			Slug: "anyrun", Name: "ANY.RUN TI feed", Vendor: "ANY.RUN",
			Homepage: "https://any.run/threat-intelligence-feeds/", NeedsKey: true,
			MinInterval: 24 * time.Hour,
			Licence: Licence{
				Class: ClassRestricted, Commercial: Prohibited, Redistribute: Prohibited,
				Attribution: "Sandbox indicators from ANY.RUN",
				Note:        "Live feeds are a paid product. The open demo bundle lags about six months; do not treat it as current.",
				TermsURL:    "https://any.run/terms/",
			},
		},
		header:   map[string]string{"Authorization": "Basic " + key},
		ttl:      180 * 24 * time.Hour,
		baseTags: []string{"sandbox"},
	}
}

// NewSTIXFeed adapts any STIX 2.x endpoint. Supply your own descriptor so the
// licence travels with the observations like every other feed.
func NewSTIXFeed(desc Descriptor, endpoint string, header map[string]string, ttl time.Duration) Feed {
	return &STIXBundle{
		cfg: newConfig(strings.TrimRight(endpoint, "/")), desc: desc,
		header: header, ttl: ttl, baseTags: []string{"stix"},
	}
}

type stixEnvelope struct {
	Objects []struct {
		Type               string   `json:"type"`
		Value              string   `json:"value"`
		Pattern            string   `json:"pattern"`
		Created            string   `json:"created"`
		Modified           string   `json:"modified"`
		ValidUntil         string   `json:"valid_until"`
		Labels             []string `json:"labels"`
		Name               string   `json:"name"`
		ExternalReferences []struct {
			SourceName string `json:"source_name"`
			URL        string `json:"url"`
		} `json:"external_references"`
	} `json:"objects"`
}

func (f *STIXBundle) Fetch(ctx context.Context, c *http.Client) ([]Observation, error) {
	var env stixEnvelope
	if err := f.cfg.getJSON(ctx, c, f.cfg.baseURL+f.path, f.header, &env); err != nil {
		return nil, err
	}

	lic := f.desc.Licence
	out := make([]Observation, 0, len(env.Objects))
	for _, o := range env.Objects {
		raw := o.Value
		if raw == "" {
			raw = ValueFromPattern(o.Pattern)
		}
		if raw == "" {
			continue
		}
		typ, ok := Classify(raw)
		if !ok {
			continue
		}

		seen := time.Now().UTC()
		if t, err := time.Parse(time.RFC3339, o.Created); err == nil {
			seen = t.UTC()
		}
		exp := expires(f.ttl)
		// Honour an explicit valid_until over our default TTL.
		if t, err := time.Parse(time.RFC3339, o.ValidUntil); err == nil {
			u := t.UTC()
			exp = &u
		}

		family := ""
		if len(o.Labels) > 0 {
			family = FamilyLabel(o.Labels[0])
		}
		ref := ""
		if len(o.ExternalReferences) > 0 {
			ref = o.ExternalReferences[0].URL
		}

		out = append(out, Observation{
			Type: typ, Value: raw, Source: f.desc.Slug, Licence: lic,
			SeenAt: seen, ExpiresAt: exp, ThreatType: "sandbox_ioc",
			MalwareFamily: family, Reference: ref,
			Tags:          append(append([]string{}, f.baseTags...), o.Labels...),
			Raw:           map[string]any{"stix_type": o.Type},
		})
	}
	return out, nil
}

// ValueFromPattern extracts the literal from a STIX pattern such as
// [ipv4-addr:value = '1.2.3.4']. It returns empty for patterns it cannot
// reduce to a single value, including compound expressions joined by AND,
// which describe a combination rather than one indicator.
func ValueFromPattern(p string) string {
	if p == "" {
		return ""
	}
	if strings.Contains(p, " AND ") || strings.Contains(p, " OR ") {
		return ""
	}
	i := strings.Index(p, "'")
	if i < 0 {
		return ""
	}
	j := strings.Index(p[i+1:], "'")
	if j < 0 {
		return ""
	}
	return p[i+1 : i+1+j]
}
