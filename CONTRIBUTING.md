# Contributing

The goal is that adding a feed takes about an hour, most of it reading the
provider's terms rather than writing Go.

## Adding a feed adapter

**1. Read the terms first.** This is the part that can't be skipped. You are
filling in a `Licence`, and the fields are load-bearing:

- `Commercial` and `Redistribute` are `Allowed`, `Ask`, or `Prohibited`.
- Use `Ask` when the provider says something like "may require a subscription".
  Do not round it to either extreme. `Ask` is refused by default and callers
  opt in with `PermitAsk()` once they have confirmation.
- Leave nothing zero. An undeclared permission is `PermissionUnknown`, which
  the gate refuses, and `TestEveryFeedDeclaresTerms` will fail.
- `TermsURL` is mandatory in practice. Someone will need to re-check it.

**2. Write the adapter.** If the feed is one indicator per line, add a
constructor in `lists.go` using `listFeed` — descriptor and TTL only. Otherwise
implement `Feed`:

```go
func (f *Thing) Descriptor() Descriptor { ... }
func (f *Thing) Fetch(ctx context.Context, c *http.Client) ([]Observation, error)
```

Rules:

- Accept `...Option` and build with `newConfig(defaultBaseURL, opts...)`.
  Without `WithBaseURL` your adapter is untestable.
- Set `Licence` on every observation from your own descriptor.
- Set `ExpiresAt` when the provider states a retention. Mirror theirs; don't
  invent a longer one.
- Check for errors in the response body, not just the status code. Several
  providers signal failure with HTTP 200.
- Never let a parse failure on one record kill the batch. Skip and continue.

**3. Record a fixture.** Save a real response to `testdata/`, trim it to a
handful of records, then replace every address with an RFC 5737 documentation
range (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and every domain
with `.invalid`. Keep every field, including the nulls — a null in a fixture
documents that the field is optional.

**4. Add a table test.** Point a fixture server at your adapter and assert
count, types, timestamps, licence, and at least one field that would silently
vanish if the provider renamed it.

**5. Add a canary probe.** One entry in `internal/canary/main.go`: slug, URL,
method, fixture name, and a `needs` function if it takes a credential.

**6. Register it** in `NewRegistry`, and add its slug to `knownSlugs` if it
requires a credential — that's what makes "you forgot the key" distinguishable
from "no such feed".

## Correcting licence metadata

Second most valuable contribution here, and often the most consequential.

If you have written confirmation from a provider that changes a `Permission`,
open a PR changing it and put the substance in the description: who said it,
when, and in what form. We won't publish anyone's email, but a maintainer
needs to be able to weigh it.

If terms have changed on a provider's site, a link to the current page is
enough.

## House rules

- **No dependencies.** CI fails the build if `go.mod` grows a `require` block.
  If you need something from a library, it's usually thirty lines of stdlib.
- `gofmt` and `go vet` clean. CI checks both.
- Tests never touch the network. If a test needs a credential or an internet
  connection, it belongs in the canary.
- Comments explain *why*. What the code does is visible; why this TTL, why this
  field is stripped, why this provider is treated as `Ask` is not.
- Indicator values are attacker-controlled strings. Never interpolate one into
  a shell command, a SQL statement, or unescaped HTML.

## Running things

```
go test ./...                     # offline, no credentials
go test -race ./...
go run ./internal/canary          # hits live endpoints
go run ./examples/export -use=redistribute > out.json
```

## Reporting a problem

For a feed that stopped working, run `go run ./internal/canary -only=<slug>`
and paste the output. That usually contains the whole answer.
