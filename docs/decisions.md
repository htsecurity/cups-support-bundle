# Decisions

- 2026-12-02: Collect in memory and sanitize before writing the archive, avoiding
  temporary files that could contain unredacted logs.
- 2026-12-02: Favor over-redaction over leaking secrets, while clearly documenting
  that redaction is best-effort and the archive must be reviewed.
- 2026-12-02: Treat missing commands and permission errors as non-fatal. A partial
  support bundle is more useful than no bundle.
- 2026-12-02: Use deterministic tar/gzip metadata and a SHA-256 sidecar so the
  output is reproducible and easy to verify.