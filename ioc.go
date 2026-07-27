package sluice

import (
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Type enumerates the indicator kinds sluice can parse. Feeds that publish
// mixed lists rely on Classify to sort values into these.
type Type string

const (
	TypeIPv4   Type = "ipv4"
	TypeIPv6   Type = "ipv6"
	TypeCIDR   Type = "cidr"
	TypeDomain Type = "domain"
	TypeURL    Type = "url"
	TypeSHA256 Type = "sha256"
	TypeSHA1   Type = "sha1"
	TypeMD5    Type = "md5"
	TypeEmail  Type = "email"
)

// Observation is one provider asserting one indicator at one point in time.
//
// It is deliberately not a verdict. Two feeds listing the same address produce
// two Observations, and deciding what that means is the caller's job. Source
// and Licence travel with every record so that a downstream export can answer
// "am I allowed to publish this" without a second lookup.
type Observation struct {
	Type  Type   `json:"type"`
	Value string `json:"value"`

	// Source identifies the feed that asserted this. Licence is copied from
	// the feed descriptor at fetch time so an Observation is self-describing
	// once it leaves the library.
	Source  string  `json:"source"`
	Licence Licence `json:"licence"`

	SeenAt time.Time `json:"seen_at"`

	// ExpiresAt mirrors the provider's own retention where they state one.
	// ThreatFox retires indicators after six months because cloud addresses
	// change tenants; honouring that is the difference between intelligence
	// and a false positive generator. Nil means the provider states no TTL.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`

	ThreatType    string         `json:"threat_type,omitempty"`
	MalwareFamily string         `json:"malware_family,omitempty"`
	Reporter      string         `json:"reporter,omitempty"`
	Reference     string         `json:"reference,omitempty"`
	Tags          []string       `json:"tags,omitempty"`
	Raw           map[string]any `json:"raw,omitempty"`
}

// Expired reports whether the provider's stated retention has elapsed.
func (o Observation) Expired(now time.Time) bool {
	return o.ExpiresAt != nil && o.ExpiresAt.Before(now)
}

// Key returns the deduplication key: normalised value plus type. Two feeds
// reporting the same host in different shapes collapse to one key, which is
// what makes cross-source corroboration countable.
func (o Observation) Key() string {
	return string(o.Type) + "|" + Normalise(o.Type, o.Value)
}

var (
	reHex    = regexp.MustCompile(`^[a-fA-F0-9]+$`)
	reDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

	// Analysts and reports routinely defang indicators before sharing them.
	// Feeds occasionally echo that formatting back. Refang first, always.
	refang = strings.NewReplacer(
		"[.]", ".", "(.)", ".", "{.}", ".", "\\.", ".",
		"[:]", ":", "[://]", "://", "[/]", "/", "[@]", "@", "[at]", "@",
		"hxxp", "http", "hXXp", "http", "hxxps", "https",
	)
)

// Normalise produces the canonical form used for deduplication.
//
// This is the load-bearing function in the library. If it is wrong, two feeds
// reporting the same infrastructure will not collapse, corroboration counts
// silently under-report, and every confidence score built on top is wrong in
// a way nobody notices.
func Normalise(t Type, raw string) string {
	v := strings.TrimSpace(refang.Replace(strings.TrimSpace(raw)))
	switch t {
	case TypeSHA256, TypeSHA1, TypeMD5:
		return strings.ToLower(v)

	case TypeDomain:
		v = strings.ToLower(strings.TrimSuffix(v, "."))
		// Strip a leading www. so that www.evil.test and evil.test are one
		// indicator. Deeper subdomains are kept: they are usually meaningful.
		return strings.TrimPrefix(v, "www.")

	case TypeURL:
		u, err := url.Parse(v)
		if err != nil || u.Host == "" {
			return strings.ToLower(v)
		}
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		u.Fragment = "" // never identifies distinct server-side content
		// Drop a default port; http://x:80/a and http://x/a are one URL.
		if h, p, err := net.SplitHostPort(u.Host); err == nil {
			if (u.Scheme == "http" && p == "80") || (u.Scheme == "https" && p == "443") {
				u.Host = h
			}
		}
		if u.Path == "/" {
			u.Path = ""
		}
		return u.String()

	case TypeIPv4, TypeIPv6:
		host := v
		if h, _, err := net.SplitHostPort(v); err == nil {
			host = h
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			return ip.String() // collapses 001.2.3.4 and IPv6 casing
		}
		return strings.ToLower(v)

	case TypeCIDR:
		if _, n, err := net.ParseCIDR(v); err == nil {
			return n.String() // 10.0.0.5/24 -> 10.0.0.0/24
		}
		return strings.ToLower(v)

	default:
		return strings.ToLower(v)
	}
}

// Classify infers a Type from a bare string, reporting false when the value is
// not an indicator sluice understands. Feeds publishing mixed or untyped lists
// depend on this.
func Classify(raw string) (Type, bool) {
	v := strings.TrimSpace(refang.Replace(strings.TrimSpace(raw)))
	if v == "" {
		return "", false
	}
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil && u.Host != "" {
			return TypeURL, true
		}
		return "", false
	}
	if strings.Contains(v, "/") {
		if _, _, err := net.ParseCIDR(v); err == nil {
			return TypeCIDR, true
		}
		return "", false
	}

	// C2 feeds routinely append :port. Strip it before deciding.
	host := v
	if h, _, err := net.SplitHostPort(v); err == nil && h != "" {
		host = h
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if ip.To4() != nil {
			return TypeIPv4, true
		}
		return TypeIPv6, true
	}
	if reHex.MatchString(v) {
		switch len(v) {
		case 64:
			return TypeSHA256, true
		case 40:
			return TypeSHA1, true
		case 32:
			return TypeMD5, true
		}
	}
	if strings.Count(v, "@") == 1 {
		if parts := strings.Split(v, "@"); reDomain.MatchString(strings.ToLower(parts[1])) {
			return TypeEmail, true
		}
	}
	if reDomain.MatchString(strings.ToLower(host)) {
		return TypeDomain, true
	}
	return "", false
}

var familySuffixes = []string{
	"_stealer", "_loader", "_rat", "_bot", "_banker",
	"stealer", "loader", "rat", "bot",
}

// FamilyLabel collapses vendor-specific malware naming so that "RedLine",
// "redline_stealer" and "win.redline" aggregate into one bucket.
//
// This is heuristic and will occasionally be wrong. Callers who need precise
// attribution should keep the original label in Raw and treat this as an index.
func FamilyLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	switch s {
	case "unknown", "n/a", "na", "none", "-":
		return ""
	}
	// Platform prefixes: win.redline, elf.mirai, osx.shlayer -> redline etc.
	if i := strings.LastIndex(s, "."); i >= 0 && i < len(s)-1 {
		s = s[i+1:]
	}
	for _, suf := range familySuffixes {
		if len(s) > len(suf)+2 { // never reduce a name to nothing
			s = strings.TrimSuffix(s, suf)
		}
	}
	s = strings.ReplaceAll(s, "-", "_")
	return strings.Trim(s, "_ ")
}
