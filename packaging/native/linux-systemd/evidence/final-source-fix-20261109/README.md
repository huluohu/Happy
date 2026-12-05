# Final native source fix evidence

See REPORT.md for exact tested source, finding resolutions, commands and remaining qualification limits. This is source-only evidence pending scoped re-review, not native Linux qualification.

manifest.json maps retained raw logs to deterministic gzip files in raw/, including original byte lengths and SHA256 plus compressed byte lengths and SHA256. Decompress a file and compare its raw hash to restore the exact original test output. All original local raw logs remain retained. No binary or actual product data is included.

source-before.json and source-after.json must remain byte-identical. verification-steps.json gives exact commands and exits, verification-summary.json distinguishes full normal from scoped race tests, development-steps.json distinguishes behavioral RED from build/fixture corrections, and artifacts.json records compile-only binary identities without packaging those binaries.
