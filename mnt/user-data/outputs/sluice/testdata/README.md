# Fixtures

Recorded responses, trimmed to a few records each and rewritten to use
RFC 5737 documentation addresses (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and `.invalid` domains.

Shape is real. Values are not. That is deliberate: nobody should be able to
mistake a fixture for live intelligence, and no fixture should ever land in
someone's blocklist because a test wrote to the wrong place.

`internal/canary` compares the *shape* of live responses against these files
and reports drift. When a provider changes their schema, re-record the fixture
in the same style: trim to a handful of records, replace every address and
domain, keep every field.
