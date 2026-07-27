// Rename this module path to your own repo before publishing.
module github.com/yourorg/sluice

go 1.23

// No require block, and that is deliberate. Everything here is stdlib, so
// importing sluice adds nothing to your dependency tree and there is no
// supply chain to audit.
