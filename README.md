# conformance

An over-the-wire conformance suite for atproto spaces ([Proposal 0016](https://github.com/bluesky-social/proposals/tree/main/0016-permissioned-data)). It grades each revision separately: the [October 29](https://github.com/bluesky-social/proposals/tree/701ef9c6be5a99c2d3e87e107fe2531459d1c984/0016-permissioned-data) text and the [November 12](https://github.com/bluesky-social/proposals/tree/2755e73a31511c54729921b50340944ba8b02c93/0016-permissioned-data) "Release 11/12", the [November 25](https://github.com/bluesky-social/proposals/tree/1831b5db05b3caeef2397fdafaf3a16d91c98747/0016-permissioned-data) text, which moves space URIs to `at:space/`, the [November 30](https://github.com/bluesky-social/proposals/tree/1363bfcc5a2a6a2fc872cfd95087e3f8265cc506/0016-permissioned-data) text, which adds guidance on legacy sessions, and the [December 1](https://github.com/bluesky-social/proposals/tree/9624615ac48b9c77ee1a37967e3dc8c13865dfc9/0016-permissioned-data) beta release. It grades space hosts and repo hosts against the spec text, talking to each implementation only over HTTP.

**Status: phase 2.** The catalogue, the harness's crypto, the OAuth client, the stack runner, the reporter and `verdict` exist. A few suites run end to end against the reference PDS. Most assertions don't have a test yet.

## Layout

| Path | What |
|---|---|
| `spec/revisions.json` | Pinned proposal and lexicon commits, one entry per graded revision (Oct 29, Nov 12, Nov 25, Nov 30 and Dec 1). The proposal text is fetched by commit and checked by SHA-256. |
| `spec/assertions.yaml` | The assertion catalogue. Each row cites a sentence of the pinned text, or the pinned lexicons. |
| `spec/lexicons/` | The lexicons pinned with each revision, copied unmodified from `bluesky-social/atproto`. |
| `schemas/` | JSON Schemas for assertions, manifests, deviations and results. |
| `harness/` | Loaders and validators. The client, crypto and actors land here in phase 2. |
| `implementations/` | `base.compose.yml`, plus one folder per implementation with a manifest, a compose fragment and, if it has any, known deviations. |
| `pins/images.env` | Image digests. They change only by pull request. |
| `cli/validate.ts` | Validates every data file. |
| `cli/run.ts`, `cli/verdict.ts` | The stack runner and the verdict. |
| `cli/store.ts` | The results store: the `results` branch's `runs/` and `index/` (`docs/automation.md`). |
| `cli/report.ts`, `cli/pin.ts`, `cli/prune.ts` | What CI does with a run: the pin-or-issue decision and its text, a pin bump, and pruning fixed deviations. |
| `suites/` | The tests, one `assertion(id, ...)` per catalogue row. |
| `fixtures/records/` | Record samples, plain and typed. |
| `docs/catalogue.md` | The formats and the rules the validator enforces. |
| `evidence/passes.json` | Which implementations each assertion has passed on, rebuilt from committed results by `cli/passes.ts`. It decides the lineage rule (`docs/catalogue.md`). |
| `docs/parity.md` | How the suite's results compare with HappyView's interop tests at the same pins, difference by difference. |
| `site/` | The results site: static Astro, built from the `results` branch (`site/README.md`). |
| `spikes/` | The phase 0 spikes (HappyView auth, networking) and their findings, kept as a record. Not part of the harness. |

## Working on it

Requires Node 24+ and Bun.

```sh
bun install
bun run check      # typecheck, unit tests, validate
```

Run the suites against one implementation. This brings up its stack, runs the suites in the harness container, writes `results-local/<run-id>.json`, prints the verdict, and tears the stack down:

```sh
node cli/run.ts reference              # --keep leaves the stack up, --suites digest,records narrows it,
                                       # --revision 2026-11-12 grades another revision (one per run)
node cli/verdict.ts results-local/<run-id>.json [--deviations file]
```

`verdict` exits 1 on an unexpected result: an unlisted fail, a listed fail that isn't the failure its deviation expects, a pass that's still listed as a deviation, or an error. Provisional results (`vectors/README.md`), flaky passes and fails on `should` rows only warn. A `should` fail lowers the recommended score, never the required one.

To bring up a stack by hand:

```sh
docker compose --env-file pins/images.env \
  -f implementations/base.compose.yml \
  -f implementations/happyview/compose.yml \
  -f implementations/pdsjs/compose.yml up -d --wait
```

The network is internal, so nothing in the stack can reach the internet. Caddy fronts each implementation as `https://<name>.test` with its own CA, and every container trusts that CA. pds.js is served over plain http (see `implementations/base/Caddyfile`).

## Licence

MIT. See `LICENSE`.
