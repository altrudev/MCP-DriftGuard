# Frequency signatures
Date: 2026-11-29   Size: Normal   Status: done (awaiting review/merge)

## Goal
Classify MCP servers against fixed, versioned cores and flag ghosts, candidate cores and trait drift.

## What the user sees
`mcpdrift frequency FILE...`, `--baseline B FILE`, `--cores`, `--print-cores`, text or JSON; exit 0/1/2/3.

## Constraints
- Go stdlib only, no new dependencies; go 1.23 module (built and tested with go1.24.7)
- No network calls: reads snapshot/baseline files only

## Acceptance checks
- [x] `go test ./...` passes (8 frequency tests incl. export drift, risk floor, candidates)
- [x] demo server clean → in-band, exit 0 vs its baseline
- [x] demo server with MCPDRIFT_DEMO_DRIFT=1 → shifted, new_risk tool.export, exit 2
- [x] invalid core set rejected, exit 3

## Out of scope
- Lullwire Relay changes (Altru: don't touch the relay)
- Signed audit chain for frequency results (DriftGuard evidence signing already exists)
- Learning cores from data; candidates are human-promoted only
