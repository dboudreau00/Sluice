package sluice

import (
	"fmt"
	"sort"
	"strings"
)

// Permission is what a provider's terms say about a given use.
//
// Ask exists because most feed terms are not binary. abuse.ch, for instance,
// offers its community API free under fair use but states that commercial or
// for-profit use may require a paid subscription. That is neither a yes nor a
// no, and flattening it to either one is how people end up in breach.
type Permission uint8

const (
	PermissionUnknown Permission = iota
	Allowed
	Ask
	Prohibited
)

func (p Permission) String() string {
	switch p {
	case Allowed:
		return "allowed"
	case Ask:
		return "ask"
	case Prohibited:
		return "prohibited"
	default:
		return "unknown"
	}
}

// stricter reports the more restrictive of two permissions. Unknown is treated
// as the most restrictive of all: if nobody has read the terms, assume no.
func stricter(a, b Permission) Permission {
	rank := map[Permission]int{Allowed: 0, Ask: 1, Prohibited: 2, PermissionUnknown: 3}
	if rank[a] >= rank[b] {
		return a
	}
	return b
}

// Class is a coarse label for scanning a feed list at a glance. The Permission
// fields are what code should branch on.
type Class string

const (
	ClassPublicDomain Class = "public_domain"
	ClassFreeAttrib   Class = "free_attribution"
	ClassFreeNonComm  Class = "free_noncommercial"
	ClassFreeNoRedist Class = "free_no_redistribution"
	ClassRestricted   Class = "restricted"
)

// Licence describes what a provider permits. Every Observation carries one.
type Licence struct {
	Class        Class      `json:"class"`
	Commercial   Permission `json:"commercial"`
	Redistribute Permission `json:"redistribute"`

	// Attribution is the credit line the provider requires, empty if none.
	// Collect these with Attributions before publishing anything derived.
	Attribution string `json:"attribution,omitempty"`

	Note     string `json:"note,omitempty"`
	TermsURL string `json:"terms_url,omitempty"`
}

// Merge returns the most restrictive combination of several licences.
//
// This is the case aggregation creates and nothing else models: once an
// indicator is corroborated by four feeds, the terms governing it are the
// intersection of all four, not the friendliest one. Attributions accumulate.
func Merge(ls ...Licence) Licence {
	if len(ls) == 0 {
		return Licence{}
	}
	out := Licence{
		Class:        ls[0].Class,
		Commercial:   ls[0].Commercial,
		Redistribute: ls[0].Redistribute,
	}
	var attrib []string
	var notes []string
	for _, l := range ls {
		out.Commercial = stricter(out.Commercial, l.Commercial)
		out.Redistribute = stricter(out.Redistribute, l.Redistribute)
		if l.Attribution != "" {
			attrib = append(attrib, l.Attribution)
		}
		if l.Note != "" {
			notes = append(notes, l.Note)
		}
		if classRank(l.Class) > classRank(out.Class) {
			out.Class = l.Class
		}
	}
	out.Attribution = strings.Join(dedupe(attrib), "; ")
	out.Note = strings.Join(dedupe(notes), " ")
	return out
}

func classRank(c Class) int {
	switch c {
	case ClassPublicDomain:
		return 0
	case ClassFreeAttrib:
		return 1
	case ClassFreeNoRedist:
		return 2
	case ClassFreeNonComm:
		return 3
	default:
		return 4
	}
}

// Use is what the caller intends to do with the data.
type Use uint8

const (
	// UseInternal consumes indicators inside your own organisation. Every
	// feed in the registry permits this; the gate is close to a no-op.
	UseInternal Use = iota
	// UseCommercial embeds indicators in a for-profit product or service.
	UseCommercial
	// UseRedistribute republishes indicators or anything derived from them,
	// including a public blocklist or an exported CSV handed to a third party.
	UseRedistribute
)

func (u Use) String() string {
	switch u {
	case UseCommercial:
		return "commercial use"
	case UseRedistribute:
		return "redistribution"
	default:
		return "internal use"
	}
}

// Gate filters observations against an intended use.
//
//	gate := sluice.NewGate(sluice.UseRedistribute)
//	cleared, blocked := gate.Filter(all)
//
// By default Ask is treated as prohibited, because "may require a paid
// subscription" is not permission. Call PermitAsk if you have written
// confirmation from the provider and want those feeds included.
type Gate struct {
	use       Use
	permitAsk bool
}

func NewGate(use Use) *Gate { return &Gate{use: use} }

// PermitAsk includes feeds whose terms are conditional. Use it only when you
// have actually asked and been told yes; record who and when somewhere durable.
func (g *Gate) PermitAsk() *Gate { g.permitAsk = true; return g }

// Permits reports whether a licence clears the gate, and why not if it doesn't.
func (g *Gate) Permits(l Licence) (bool, string) {
	var p Permission
	switch g.use {
	case UseCommercial:
		p = l.Commercial
	case UseRedistribute:
		p = l.Redistribute
	default:
		return true, ""
	}

	switch p {
	case Allowed:
		return true, ""
	case Ask:
		if g.permitAsk {
			return true, ""
		}
		return false, fmt.Sprintf("%s requires provider confirmation", g.use)
	case Prohibited:
		return false, fmt.Sprintf("%s is prohibited by the provider", g.use)
	default:
		return false, fmt.Sprintf("terms for %s are unrecorded, treating as prohibited", g.use)
	}
}

// Blocked is an observation the gate rejected, with the reason attached so it
// can be logged or shown rather than silently dropped.
type Blocked struct {
	Observation Observation `json:"observation"`
	Reason      string      `json:"reason"`
}

// Filter splits observations into those cleared for the gate's use and those
// blocked. Both slices are returned: silently dropping data is how people lose
// track of why their export shrank.
func (g *Gate) Filter(obs []Observation) (cleared []Observation, blocked []Blocked) {
	for _, o := range obs {
		if ok, why := g.Permits(o.Licence); ok {
			cleared = append(cleared, o)
		} else {
			blocked = append(blocked, Blocked{Observation: o, Reason: o.Source + ": " + why})
		}
	}
	return cleared, blocked
}

// FilterMerged applies the gate to indicators that several feeds agree on.
//
// Group observations by Key first. An indicator is cleared only if every feed
// backing it clears the gate, since you cannot publish a fact and omit where
// half of it came from. Returns the cleared keys and the merged licence for
// each, which is what an export header needs.
func (g *Gate) FilterMerged(groups map[string][]Observation) (map[string]Licence, map[string]string) {
	cleared := make(map[string]Licence)
	blocked := make(map[string]string)
	for key, obs := range groups {
		ls := make([]Licence, 0, len(obs))
		for _, o := range obs {
			ls = append(ls, o.Licence)
		}
		merged := Merge(ls...)
		if ok, why := g.Permits(merged); ok {
			cleared[key] = merged
		} else {
			blocked[key] = why
		}
	}
	return cleared, blocked
}

// GroupByKey buckets observations by deduplicated indicator. The length of
// each bucket, counted by distinct source, is your corroboration count.
func GroupByKey(obs []Observation) map[string][]Observation {
	out := make(map[string][]Observation)
	for _, o := range obs {
		k := o.Key()
		out[k] = append(out[k], o)
	}
	return out
}

// Attributions returns the sorted, deduplicated credit lines required by the
// feeds behind these observations. Put them in your export header or your
// documentation; several providers require it and none of them chase you until
// they do.
func Attributions(obs []Observation) []string {
	seen := map[string]bool{}
	var out []string
	for _, o := range obs {
		if a := o.Licence.Attribution; a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
