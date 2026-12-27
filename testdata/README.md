# Fixtures

Synthetic responses, a few records each, written by hand to the layout each
adapter parses. They use RFC 5737 documentation addresses (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) and `.invalid` domains.

They hold only the fields the adapters read, and they are not captures of live
responses: a provider's real reply carries more. The values are made up.

That is deliberate: nobody should be able to mistake a fixture for live
intelligence, and no fixture should ever land in someone's blocklist because a
test wrote to the wrong place.

`internal/canary` compares the *shape* of live responses against these files
and reports drift. When a provider changes their schema, replace the fixture
with a trimmed live response: a handful of records, every address and domain
replaced, every field kept.
