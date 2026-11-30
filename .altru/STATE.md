# STATE - MCP-DriftGuard
Updated: 2026-11-29 by Claude (cloud session)

## Now
Branch altru/frequency adds `mcpdrift frequency` (internal/frequency + cmd/mcpdrift/frequency.go, FREQUENCY.md). Not merged; delivered as a patch because the session had read-only access.

## Last session
- Frequency signatures, built-in core set builtin-1, ghosts, candidate cores, drift by high-risk trait

## Next
1. Review and `git am -s` the patch (DCO sign-off is Altru's)
2. Run `frequency` over real registry scans; freeze a measured core set as v2
3. Feed candidate cores into H/R Trust / Trustwright views

## Gotchas
- Share-based traits dilute one risky tool: high-risk traits use a 0.6 floor; keep it
- Default bands are sharp (0.85/0.10): interference ghosts are rare by design
- Traits come from words + annotations; bland names can hide behaviour

## Rollback
- Not deployed
