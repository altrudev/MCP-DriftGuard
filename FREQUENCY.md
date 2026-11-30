# Frequency signatures

`mcpdrift frequency` places MCP servers on a spectrum of fixed standards ("cores") and reports servers that sit where they shouldn't.

`diff` answers *what changed*. `frequency` answers *what kind of server is this now, and is that what it was*.

## Signature

Each snapshot becomes a small named vector. Tool traits are the share of tools that have them, read from tool names, descriptions, parameter names and MCP annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`):

| Dimension | Meaning |
|---|---|
| `tool.read` `tool.write` `tool.files` `tool.message` | ordinary traits, counted as a share of tools |
| `tool.exec` `tool.delete` `tool.secrets` `tool.network` `tool.export` | high-risk: count at least 0.6 as soon as one tool has them |
| `server.auth` `server.tls` `server.resources` `server.prompts` | server traits, weighted 0.4 |

Annotations are the server's own claim and words are a cross-check: a tool called `deleteAll` that claims `readOnlyHint` lights up both `tool.read` and `tool.delete`.

The same snapshot always produces the same signature. JSON output includes a SHA-256 commitment to it (`signature_hash`).

## Cores

A core is a fixed standard: a center signature, a band width (minimum similarity to be in band) and a ghost margin (the ring just outside the band). Cores never learn or strengthen. To change them, publish a new version of the core set.

```sh
mcpdrift frequency --print-cores > cores.json   # freeze the built-in set, edit, version it
mcpdrift frequency --cores cores.json ...
```

The built-in set (`builtin-1`) has `read-only-data`, `file-tools`, `web-fetch`, `code-exec` and `messaging`. It's a starting point, not measured data.

## Results

| Kind | Meaning |
|---|---|
| `in-band` | inside exactly one core's band |
| `ghost` | in one core's edge ring (familiar but off), or near two cores at once (interference) |
| `outside` | compatible with no core |

**Candidate cores.** When at least `--min-cluster` ghosts (default 3) sit in the same place (similarity ≥ `--tightness`, default 0.95), they are reported as a candidate core: a kind of server the core set doesn't describe yet. Candidates are never promoted automatically. A person adds them to a new core set version.

## Drift

```sh
mcpdrift frequency --baseline mcpdrift.baseline.json current.json
```

Compares a server's baseline signature with its current one. It's a shift when the server leaves its band, moves into another core's band, drifts to the edge of its band, or gains any high-risk trait it didn't have, even if it still sits in band.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | all servers in band / no shift |
| 1 | at least one ghost |
| 2 | a server is outside every core, or shifted from its baseline |
| 3 | usage or input error |

## Limits

Traits come from words and annotations, so a server can hide what a tool does behind a bland name. `frequency` complements `diff` and signed baselines; it doesn't replace them.
