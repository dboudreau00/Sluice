package sluice

import (
	"reflect"
	"strings"
	"testing"
)

var (
	permissive = Licence{Class: ClassFreeAttrib, Commercial: Allowed, Redistribute: Allowed,
		Attribution: "Data from Permissive"}
	noRedist = Licence{Class: ClassFreeNoRedist, Commercial: Allowed, Redistribute: Prohibited,
		Attribution: "Data from NoRedist"}
	conditional = Licence{Class: ClassFreeNonComm, Commercial: Ask, Redistribute: Prohibited,
		Attribution: "Data from Conditional"}
	unrecorded = Licence{Class: ClassRestricted}
)

func TestGatePermits(t *testing.T) {
	cases := []struct {
		name string
		use  Use
		lic  Licence
		want bool
	}{
		{"internal always clears", UseInternal, conditional, true},
		{"internal clears even unrecorded", UseInternal, unrecorded, true},
		{"commercial allowed", UseCommercial, permissive, true},
		{"commercial allowed despite no redist", UseCommercial, noRedist, true},
		{"commercial ask is not permission", UseCommercial, conditional, false},
		{"commercial unrecorded is refused", UseCommercial, unrecorded, false},
		{"redistribute allowed", UseRedistribute, permissive, true},
		{"redistribute prohibited", UseRedistribute, noRedist, false},
		{"redistribute prohibited via conditional", UseRedistribute, conditional, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, why := NewGate(c.use).Permits(c.lic)
			if got != c.want {
				t.Fatalf("Permits = %v, want %v (reason %q)", got, c.want, why)
			}
			if !got && why == "" {
				t.Error("a refusal must explain itself")
			}
		})
	}
}

func TestGatePermitAsk(t *testing.T) {
	if ok, _ := NewGate(UseCommercial).Permits(conditional); ok {
		t.Fatal("Ask must default to refused")
	}
	if ok, _ := NewGate(UseCommercial).PermitAsk().Permits(conditional); !ok {
		t.Fatal("PermitAsk must include conditional terms")
	}
	// PermitAsk relaxes Ask only. It must never override an outright ban.
	if ok, _ := NewGate(UseRedistribute).PermitAsk().Permits(noRedist); ok {
		t.Fatal("PermitAsk must not override a prohibition")
	}
}

// TestMergeTakesStrictest covers the case aggregation creates and nothing else
// models: once an indicator is corroborated by several feeds, the terms
// governing it are the intersection of all of them.
func TestMergeTakesStrictest(t *testing.T) {
	m := Merge(permissive, noRedist, conditional)
	if m.Commercial != Ask {
		t.Errorf("commercial = %v, want ask (strictest of allowed/allowed/ask)", m.Commercial)
	}
	if m.Redistribute != Prohibited {
		t.Errorf("redistribute = %v, want prohibited", m.Redistribute)
	}
	if m.Class != ClassFreeNonComm {
		t.Errorf("class = %v, want the most restrictive class", m.Class)
	}
	// Every contributing attribution has to survive, or you publish a
	// derived list crediting only some of your sources.
	for _, want := range []string{"Permissive", "NoRedist", "Conditional"} {
		if !strings.Contains(m.Attribution, want) {
			t.Errorf("merged attribution %q is missing %q", m.Attribution, want)
		}
	}
}

func TestMergeUnknownIsStrictest(t *testing.T) {
	m := Merge(permissive, unrecorded)
	if m.Commercial != PermissionUnknown || m.Redistribute != PermissionUnknown {
		t.Error("an unrecorded licence must dominate: if nobody read the terms, assume no")
	}
	if ok, _ := NewGate(UseRedistribute).Permits(m); ok {
		t.Error("unrecorded terms must not clear a redistribution gate")
	}
}

func TestMergeEmpty(t *testing.T) {
	if m := Merge(); m.Class != "" {
		t.Errorf("Merge() of nothing = %+v, want zero value", m)
	}
}

func TestFilterSplitsAndExplains(t *testing.T) {
	obs := []Observation{
		{Value: "a", Source: "permissive", Licence: permissive},
		{Value: "b", Source: "noredist", Licence: noRedist},
		{Value: "c", Source: "conditional", Licence: conditional},
	}
	cleared, blocked := NewGate(UseRedistribute).Filter(obs)

	if len(cleared) != 1 || cleared[0].Value != "a" {
		t.Fatalf("cleared = %+v, want only the permissive record", cleared)
	}
	if len(blocked) != 2 {
		t.Fatalf("blocked %d records, want 2", len(blocked))
	}
	for _, b := range blocked {
		if b.Reason == "" {
			t.Error("blocked records must carry a reason; silently shrinking an export is how people lose track")
		}
		if !strings.Contains(b.Reason, b.Observation.Source) {
			t.Errorf("reason %q should name the source", b.Reason)
		}
	}
}

// An indicator corroborated by several feeds may only be published if every
// contributing feed permits it. You cannot publish a fact and omit half of
// where it came from.
func TestFilterMergedRequiresAllSources(t *testing.T) {
	obs := []Observation{
		{Type: TypeIPv4, Value: "192.0.2.1", Source: "permissive", Licence: permissive},
		{Type: TypeIPv4, Value: "192.0.2.1", Source: "noredist", Licence: noRedist},
		{Type: TypeIPv4, Value: "192.0.2.2", Source: "permissive", Licence: permissive},
	}
	groups := GroupByKey(obs)
	if len(groups) != 2 {
		t.Fatalf("grouped into %d buckets, want 2", len(groups))
	}

	cleared, blocked := NewGate(UseRedistribute).FilterMerged(groups)
	if len(cleared) != 1 {
		t.Errorf("cleared %d indicators, want 1", len(cleared))
	}
	if len(blocked) != 1 {
		t.Errorf("blocked %d indicators, want 1", len(blocked))
	}
	if _, ok := cleared[(Observation{Type: TypeIPv4, Value: "192.0.2.2"}).Key()]; !ok {
		t.Error("the single-source permissive indicator should have cleared")
	}
}

func TestGroupByKeyCollapsesShapes(t *testing.T) {
	obs := []Observation{
		{Type: TypeIPv4, Value: "192.0.2.1", Source: "a"},
		{Type: TypeIPv4, Value: "192.0.2.1:443", Source: "b"},
		{Type: TypeIPv4, Value: "192[.]0[.]2[.]1", Source: "c"},
	}
	groups := GroupByKey(obs)
	if len(groups) != 1 {
		t.Fatalf("grouped into %d buckets, want 1: three feeds reporting one address", len(groups))
	}
	for _, v := range groups {
		if len(v) != 3 {
			t.Errorf("bucket holds %d observations, want 3", len(v))
		}
	}
}

func TestAttributionsSortedAndDeduped(t *testing.T) {
	obs := []Observation{
		{Licence: noRedist}, {Licence: permissive}, {Licence: noRedist},
		{Licence: Licence{}}, // no attribution required
	}
	got := Attributions(obs)
	want := []string{"Data from NoRedist", "Data from Permissive"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Attributions = %v, want %v", got, want)
	}
}

func TestRegistryOmitsUncredentialledFeeds(t *testing.T) {
	r := NewRegistry(Credentials{})
	if _, err := r.Feed("urlhaus"); err == nil {
		t.Fatal("urlhaus must not be available without an abuse.ch key")
	} else if !strings.Contains(err.Error(), "credential") {
		t.Errorf("error should explain the missing credential, got %q", err)
	}
	if _, err := r.Feed("nonsense"); err == nil {
		t.Fatal("unknown slugs must error")
	}
	for _, f := range r.All() {
		if f.Descriptor().NeedsKey {
			t.Errorf("%s needs a key but was registered without one", f.Descriptor().Slug)
		}
	}
}

func TestRegistryWithCredentials(t *testing.T) {
	r := NewRegistry(Credentials{AbuseCh: "k", PhishTank: "p"})
	for _, slug := range []string{"urlhaus", "threatfox", "malwarebazaar", "phishtank"} {
		if _, err := r.Feed(slug); err != nil {
			t.Errorf("feed %s: %v", slug, err)
		}
	}
	if _, err := r.Feed("anyrun"); err == nil {
		t.Error("anyrun must stay unregistered without its own key")
	}
}

func TestRegistryPermitted(t *testing.T) {
	r := NewRegistry(Credentials{AbuseCh: "k"})
	all := len(r.All())
	redist := len(r.Permitted(NewGate(UseRedistribute)))

	if redist >= all {
		t.Error("a redistribution gate must exclude at least the abuse.ch feeds")
	}
	for _, f := range r.Permitted(NewGate(UseRedistribute)) {
		if f.Descriptor().Licence.Redistribute != Allowed {
			t.Errorf("%s cleared a redistribution gate but its terms say %v",
				f.Descriptor().Slug, f.Descriptor().Licence.Redistribute)
		}
	}
}

// Every descriptor must declare its terms. A feed added without them would
// silently inherit the zero value, which the gate treats as unrecorded.
func TestEveryFeedDeclaresTerms(t *testing.T) {
	r := NewRegistry(Credentials{AbuseCh: "k", PhishTank: "p", AnyRun: "a"})
	for _, f := range r.All() {
		d := f.Descriptor()
		if d.Slug == "" || d.Name == "" || d.Vendor == "" {
			t.Errorf("incomplete descriptor: %+v", d)
		}
		if d.Licence.Class == "" {
			t.Errorf("%s declares no licence class", d.Slug)
		}
		if d.MinInterval <= 0 {
			t.Errorf("%s declares no minimum poll interval", d.Slug)
		}
	}
}

