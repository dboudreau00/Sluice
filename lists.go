package sluice

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// listFeed covers the many providers that publish one indicator per line. The
// differences between them are metadata, not parsing, so they share an
// implementation and differ only in their descriptors.
type listFeed struct {
	cfg        config
	desc       Descriptor
	path       string
	threatType string
	tags       []string
	ttl        time.Duration
}

func (f *listFeed) Descriptor() Descriptor { return f.desc }

func (f *listFeed) Fetch(ctx context.Context, c *http.Client) ([]Observation, error) {
	now := time.Now().UTC()
	lic := f.desc.Licence
	var out []Observation
	err := f.cfg.eachLine(ctx, c, f.cfg.baseURL+f.path, nil, func(line string) {
		t, ok := Classify(line)
		if !ok {
			return
		}
		out = append(out, Observation{
			Type: t, Value: line, Source: f.desc.Slug, Licence: lic,
			SeenAt: now, ExpiresAt: expires(f.ttl),
			ThreatType: f.threatType, Tags: f.tags,
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ---------------------------------------------------------------------------

// NewFeodoTracker returns abuse.ch's list of active botnet C2 servers.
func NewFeodoTracker(opts ...Option) Feed {
	return &listFeed{
		cfg:  newConfig("https://feodotracker.abuse.ch", opts...),
		path: "/downloads/ipblocklist.txt",
		desc: Descriptor{
			Slug: "feodotracker", Name: "Feodo Tracker botnet C2", Vendor: "abuse.ch",
			Homepage: "https://feodotracker.abuse.ch/", MinInterval: 30 * time.Minute,
			Licence: abuseLicence("Feodo Tracker", "https://feodotracker.abuse.ch/"),
		},
		threatType: "c2", tags: []string{"botnet", "c2"}, ttl: 30 * 24 * time.Hour,
	}
}

// NewOpenPhish returns the OpenPhish community feed.
//
// Redistribution is prohibited by their Terms of Use, and the community feed
// refreshes roughly every six hours, so polling faster returns the same file.
func NewOpenPhish(opts ...Option) Feed {
	return &listFeed{
		cfg:  newConfig("https://openphish.com", opts...),
		path: "/feed.txt",
		desc: Descriptor{
			Slug: "openphish", Name: "OpenPhish Community feed", Vendor: "OpenPhish",
			Homepage: "https://openphish.com/", MinInterval: time.Hour,
			Licence: Licence{
				Class: ClassFreeNoRedist, Commercial: Prohibited, Redistribute: Prohibited,
				Attribution: "Phishing URLs from OpenPhish",
				Note:        "Community feed. Refreshes roughly every 6 hours. Redistribution prohibited by the Terms of Use.",
				TermsURL:    "https://openphish.com/terms.html",
			},
		},
		threatType: "phishing", tags: []string{"phishing"}, ttl: 14 * 24 * time.Hour,
	}
}

// NewBlocklistDE returns hosts reported by fail2ban sensors.
//
// High volume and low specificity: an address here attacked someone's SSH, not
// necessarily anything targeted. Treat it as weak corroboration, never as sole
// grounds for a block.
func NewBlocklistDE(opts ...Option) Feed {
	return &listFeed{
		cfg:  newConfig("https://lists.blocklist.de", opts...),
		path: "/lists/all.txt",
		desc: Descriptor{
			Slug: "blocklist_de", Name: "blocklist.de attacking hosts", Vendor: "blocklist.de",
			Homepage: "https://www.blocklist.de/", MinInterval: 30 * time.Minute,
			Licence: Licence{
				Class: ClassFreeAttrib, Commercial: Allowed, Redistribute: Allowed,
				Attribution: "Attack data from blocklist.de",
				Note:        "High volume, low specificity. Weak signal by design.",
				TermsURL:    "https://www.blocklist.de/en/index.html",
			},
		},
		threatType: "scanner",
		tags:       []string{"bruteforce", "low-confidence"}, ttl: 48 * time.Hour,
	}
}

// NewCINSArmy returns the Sentinel IPS poor-reputation address list.
func NewCINSArmy(opts ...Option) Feed {
	return &listFeed{
		cfg:  newConfig("https://cinsscore.com", opts...),
		path: "/list/ci-badguys.txt",
		desc: Descriptor{
			Slug: "cins_army", Name: "CINS Army list", Vendor: "Sentinel IPS",
			Homepage: "https://cinsscore.com/", MinInterval: time.Hour,
			Licence: Licence{
				Class: ClassFreeAttrib, Commercial: Allowed, Redistribute: Prohibited,
				Attribution: "Reputation data from the CINS Army list (Sentinel IPS)",
				TermsURL:    "https://cinsscore.com/#list",
			},
		},
		threatType: "scanner", tags: []string{"poor-reputation"}, ttl: 7 * 24 * time.Hour,
	}
}

// NewTorExits returns current Tor exit relays.
//
// These are not malicious. The list exists so traffic can be tagged by origin;
// scoring a Tor exit as a threat produces noise and blocks legitimate users.
func NewTorExits(opts ...Option) Feed {
	return &listFeed{
		cfg:  newConfig("https://check.torproject.org", opts...),
		path: "/torbulkexitlist",
		desc: Descriptor{
			Slug: "tor_exits", Name: "Tor exit relays", Vendor: "The Tor Project",
			Homepage: "https://check.torproject.org/", MinInterval: time.Hour,
			Licence: Licence{
				Class: ClassPublicDomain, Commercial: Allowed, Redistribute: Allowed,
				Note: "Context only. Not an indicator of compromise.",
			},
		},
		threatType: "anonymiser",
		tags:       []string{"tor", "context-only", "not-malicious"}, ttl: 24 * time.Hour,
	}
}

// ---------------------------------------------------------------------------
// Spamhaus DROP needs its own parser: lines are "CIDR ; SBL reference".
// ---------------------------------------------------------------------------

// SpamhausDROP lists netblocks that should never appear in routing tables.
type SpamhausDROP struct{ cfg config }

func NewSpamhausDROP(opts ...Option) *SpamhausDROP {
	return &SpamhausDROP{cfg: newConfig("https://www.spamhaus.org", opts...)}
}

func (f *SpamhausDROP) Descriptor() Descriptor {
	return Descriptor{
		Slug: "spamhaus_drop", Name: "Spamhaus DROP", Vendor: "Spamhaus",
		Homepage: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
		// DROP changes slowly; hourly polling is already generous.
		MinInterval: 6 * time.Hour,
		Licence: Licence{
			Class: ClassFreeNoRedist, Commercial: Ask, Redistribute: Prohibited,
			Attribution: "Netblock data from Spamhaus DROP",
			Note:        "Free to use, not to resell or republish.",
			TermsURL:    "https://www.spamhaus.org/legal/terms/",
		},
	}
}

func (f *SpamhausDROP) Fetch(ctx context.Context, c *http.Client) ([]Observation, error) {
	now := time.Now().UTC()
	lic := f.Descriptor().Licence
	var out []Observation
	err := f.cfg.eachLine(ctx, c, f.cfg.baseURL+"/drop/drop.txt", nil, func(line string) {
		cidr, sbl, _ := strings.Cut(line, ";")
		cidr = strings.TrimSpace(cidr)
		if !strings.Contains(cidr, "/") {
			return
		}
		if t, ok := Classify(cidr); !ok || t != TypeCIDR {
			return
		}
		out = append(out, Observation{
			Type: TypeCIDR, Value: cidr, Source: "spamhaus_drop", Licence: lic,
			SeenAt: now, ExpiresAt: expires(7 * 24 * time.Hour),
			ThreatType: "hijacked_netblock", Tags: []string{"drop", "netblock"},
			Raw: map[string]any{"sbl": strings.TrimSpace(sbl)},
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
