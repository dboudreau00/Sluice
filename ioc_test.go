package sluice

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want Type
		ok   bool
	}{
		{"ipv4", "192.0.2.1", TypeIPv4, true},
		{"ipv4 with port", "192.0.2.1:443", TypeIPv4, true},
		{"ipv4 defanged", "192[.]0[.]2[.]1", TypeIPv4, true},
		{"ipv6", "2001:db8::1", TypeIPv6, true},
		{"ipv6 bracketed with port", "[2001:db8::1]:8080", TypeIPv6, true},
		{"cidr", "192.0.2.0/24", TypeCIDR, true},
		{"domain", "evil.invalid", TypeDomain, true},
		{"domain defanged", "evil[.]invalid", TypeDomain, true},
		{"subdomain", "a.b.evil.invalid", TypeDomain, true},
		{"url", "https://evil.invalid/a/b?c=d", TypeURL, true},
		{"url hxxp", "hxxp://evil[.]invalid/pay", TypeURL, true},
		{"sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", TypeSHA256, true},
		{"sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", TypeSHA1, true},
		{"md5", "d41d8cd98f00b204e9800998ecf8427e", TypeMD5, true},
		{"email", "billing@evil.invalid", TypeEmail, true},

		{"empty", "", "", false},
		{"whitespace", "   ", "", false},
		{"prose", "not an indicator", "", false},
		{"bare tld", "invalid", "", false},
		{"truncated hash", "abc123", "", false},
		{"malformed cidr", "192.0.2.0/99", "", false},
		{"scheme without host", "http://", "", false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Classify(c.in)
			if ok != c.ok {
				t.Fatalf("Classify(%q) ok = %v, want %v", c.in, ok, c.ok)
			}
			if ok && got != c.want {
				t.Errorf("Classify(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// TestNormaliseCollapses is the test that matters most. If two feeds report the
// same infrastructure in different shapes and these do not collapse to one
// key, corroboration counts silently under-report and every confidence score
// built on top is wrong.
func TestNormaliseCollapses(t *testing.T) {
	groups := []struct {
		name string
		typ  Type
		vals []string
	}{
		{"ipv4 with and without port", TypeIPv4, []string{
			"192.0.2.1", "192.0.2.1:443", "192[.]0[.]2[.]1",
		}},
		{"ipv6 casing and brackets", TypeIPv6, []string{
			"2001:DB8::1", "2001:db8::1", "[2001:db8::1]:8080",
		}},
		{"domain www and trailing dot", TypeDomain, []string{
			"evil.invalid", "www.evil.invalid", "EVIL.invalid.", "evil[.]invalid",
		}},
		{"url default port and fragment", TypeURL, []string{
			"http://evil.invalid/a", "http://evil.invalid:80/a",
			"http://EVIL.invalid/a#frag", "hxxp://evil[.]invalid/a",
		}},
		{"url bare root", TypeURL, []string{
			"https://evil.invalid", "https://evil.invalid/",
		}},
		{"cidr host bits", TypeCIDR, []string{
			"192.0.2.0/24", "192.0.2.55/24",
		}},
		{"hash casing", TypeSHA256, []string{
			"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
			"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		}},
	}

	for _, g := range groups {
		t.Run(g.name, func(t *testing.T) {
			first := Normalise(g.typ, g.vals[0])
			for _, v := range g.vals[1:] {
				if got := Normalise(g.typ, v); got != first {
					t.Errorf("Normalise(%q) = %q, want %q (same indicator as %q)",
						v, got, first, g.vals[0])
				}
			}
		})
	}
}

// TestNormaliseKeepsDistinct guards the opposite failure: over-collapsing, which
// merges unrelated infrastructure and manufactures false corroboration.
func TestNormaliseKeepsDistinct(t *testing.T) {
	cases := []struct {
		typ  Type
		a, b string
	}{
		{TypeDomain, "evil.invalid", "mail.evil.invalid"},
		{TypeURL, "http://evil.invalid/a", "http://evil.invalid/b"},
		{TypeURL, "http://evil.invalid/a", "https://evil.invalid/a"},
		{TypeURL, "http://evil.invalid:8080/a", "http://evil.invalid/a"},
		{TypeCIDR, "192.0.2.0/24", "192.0.2.0/25"},
		{TypeIPv4, "192.0.2.1", "192.0.2.2"},
	}
	for _, c := range cases {
		if Normalise(c.typ, c.a) == Normalise(c.typ, c.b) {
			t.Errorf("Normalise collapsed distinct indicators %q and %q", c.a, c.b)
		}
	}
}

func TestFamilyLabel(t *testing.T) {
	cases := []struct{ in, want string }{
		{"RedLine", "redline"},
		{"RedLine Stealer", "redline"},
		{"win.redline_stealer", "redline"},
		{"redline-stealer", "redline"},
		{"elf.mirai", "mirai"},
		{"Lumma Stealer", "lumma"},
		{"AgentTesla", "agenttesla"},
		{"", ""},
		{"unknown", ""},
		{"n/a", ""},
		{"-", ""},
		// Short names must survive suffix stripping intact.
		{"bot", "bot"},
		{"rat", "rat"},
	}
	for _, c := range cases {
		if got := FamilyLabel(c.in); got != c.want {
			t.Errorf("FamilyLabel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestValueFromPattern(t *testing.T) {
	cases := []struct{ in, want string }{
		{"[ipv4-addr:value = '192.0.2.1']", "192.0.2.1"},
		{"[domain-name:value = 'evil.invalid']", "evil.invalid"},
		{"[file:hashes.'SHA-256' = 'abc']", "SHA-256"}, // known limitation, documented
		{"", ""},
		{"[ipv4-addr:value = '192.0.2.1' AND ipv4-addr:value = '192.0.2.2']", ""},
		{"no quotes here", ""},
	}
	for _, c := range cases {
		if got := ValueFromPattern(c.in); got != c.want {
			t.Errorf("ValueFromPattern(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestObservationExpired(t *testing.T) {
	past := mustTime("2020-01-01T00:00:00Z")
	future := mustTime("2999-01-01T00:00:00Z")
	now := mustTime("2026-07-21T00:00:00Z")

	if !(Observation{ExpiresAt: &past}).Expired(now) {
		t.Error("past expiry should read as expired")
	}
	if (Observation{ExpiresAt: &future}).Expired(now) {
		t.Error("future expiry should not read as expired")
	}
	if (Observation{}).Expired(now) {
		t.Error("nil expiry means the provider states no TTL, never expired")
	}
}
