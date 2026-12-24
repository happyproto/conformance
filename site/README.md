# The results site

Static Astro, built from the `results` branch (design ch. 8). It's built in HappyUI (`@happyview/design-system`'s `happyui.css`), laid out like happyproto.at, in both themes. The top bar, footer, page head, section head and callout are components in `src/components/`, ready to move into the design system.

```sh
bun install                                   # in the repository root and in site/
SEED=fixtures bun run build                   # from the committed pass-index runs
RESULTS_STORE=../path/to/results bun run build  # from a checkout of the results branch
./node_modules/.bin/astro preview
```

How a build works:
- `scripts/data.ts` checks the store with `cli/store.ts check` rules. If anything fails, it exits 1 and writes nothing, so nothing deploys.
- It then judges every run with `harness/judge.ts`, the same code `conformance verdict` uses, and writes `src/data/site.json`. The pages render only from that file.
- `scripts/count.ts` fails the build at 900 files. wisp.place allows 1000 per site.

| Page | Shows |
|---|---|
| `/` | Each implementation's required checks per role, then the grid: its newest run per revision, by suite, with a legend. Then the pairings, hidden until the harness runs any. |
| `/impl/<id>/` | What its manifest rules out, the score per role, the run (image digest, source revision, CI link), deviations by cause with each entry's age, every row by suite, and 90 days of history. |
| `/assertion/<id>/` | The quoted sentence per revision, with a link to the pinned anchor, its level and basis, and each implementation's result or why it doesn't apply. |
| `/spec/` | Every section of each pinned revision, and the assertions that cite it. |
| `/about/` | How it runs, who runs it, scoring, profiles, adding an implementation, disputing a result. |

`.github/workflows/site.yml` builds it on every PR and push, and deploys it once `vars.WISP_SITE` is set.

## Where it's served

The site is the wisp site `vars.WISP_SITE` (`pds-conformance`) on the `vars.WISP_HANDLE` account (`happyproto.at`). Wisp maps hostnames to it, outside this repository (`wispctl domain …`). Today it's served at `pds-conformance.happyproto.at` and at the wisp subdomain `conformance.wisp.place`. Canonical links and the deploy's smoke check use `vars.SITE_URL`. Without it, the build falls back to `https://conformance.happyproto.at`, the custom domain this is meant to move to, with `pds-conformance.happyproto.at` kept so old links still work.
