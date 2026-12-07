// Display states, scoring and CI gating (design ch. 4.4). The same module
// serves `conformance verdict`, the reporter's summary and, later, the site.
//
// | Raw   | Listed            | Provisional | Shown as             | Scored as   | Gated CI  |
// | pass  | no                | either      | pass                 | pass        | ok        |
// | fail  | no                | no          | fail                 | fail        | fails     |
// | fail  | no                | yes         | fail (provisional)   | excluded    | warns     |
// | fail  | yes, as expected  | either      | known deviation      | not passing | ok        |
// | fail  | yes, other fail   | no          | deviation changed    | fail        | fails     |
// | fail  | yes, other fail   | yes         | deviation changed    | excluded    | warns     |
// | pass  | yes               | no          | fixed, still listed  | pass        | fails     |
// | pass  | yes               | yes         | fixed, still listed  | pass        | warns     |
// | error | either            | either      | error                | excluded    | fails     |
// | skip  | n/a               | n/a         | not applicable       | excluded    | ok        |
//
// "As expected" means the fail matches the entry's `expect` (harness/deviations.ts).
//
// A fail on a `should` row only warns, whatever its display: it lowers the
// recommended score and never fails the gate (judgeAll, gateFor). An error
// still fails, at any level.

import type { Assertion, Role } from './catalogue.ts';
import { type Deviation, expectMismatch } from './deviations.ts';
import type { Independence } from './independence.ts';
import type { Area, AreaStatus } from './provisional.ts';
import { provisionalReason } from './provisional.ts';

export type Raw = 'pass' | 'fail' | 'error' | 'skip';
export type Display =
  | 'pass'
  | 'pass (flaky)'
  | 'fail'
  | 'fail (provisional)'
  | 'known deviation'
  | 'deviation changed'
  | 'fixed, still listed'
  | 'error'
  | 'not applicable';
export type Gate = 'ok' | 'warn' | 'fail';

export interface Judged {
  id: string;
  raw: Raw;
  display: Display;
  gate: Gate;
  /** Counted toward the score, and whether it counts as passing. */
  scored: boolean;
  passing: boolean;
  provisional: string | null;
  /** For 'deviation changed': how the failure differs from the entry's `expect`. */
  changed?: string;
}

// A pass after an earlier attempt's fail or error is 'pass (flaky)': scored as a pass, gate warn.
// A listed fail that doesn't match the entry's `expect` (expected = false) is
// 'deviation changed': judged as the unlisted fail it is, so a known deviation
// can't hide a new failure on the same assertion.
export function judge(raw: Raw, listed: boolean, provisional: boolean, flaky = false, expected = true): Omit<Judged, 'id' | 'raw' | 'provisional' | 'changed'> {
  if (raw === 'skip') return { display: 'not applicable', gate: 'ok', scored: false, passing: false };
  if (raw === 'error') return { display: 'error', gate: 'fail', scored: false, passing: false };
  if (raw === 'pass') {
    if (!listed) return { display: flaky ? 'pass (flaky)' : 'pass', gate: flaky ? 'warn' : 'ok', scored: !provisional, passing: true };
    return { display: 'fixed, still listed', gate: provisional ? 'warn' : 'fail', scored: !provisional, passing: true };
  }
  if (listed && expected) return { display: 'known deviation', gate: 'ok', scored: !provisional, passing: false };
  if (listed) return { display: 'deviation changed', gate: provisional ? 'warn' : 'fail', scored: !provisional, passing: false };
  return provisional
    ? { display: 'fail (provisional)', gate: 'warn', scored: false, passing: false }
    : { display: 'fail', gate: 'fail', scored: true, passing: false };
}

/** A `should` row's fail (listed or not) gates as warn, never fail. */
export function gateFor(gate: Gate, raw: Raw, level: Assertion['level'] | undefined): Gate {
  return gate === 'fail' && raw === 'fail' && level === 'should' ? 'warn' : gate;
}

export interface Summary {
  by_role: Partial<Record<Role, { must_applicable: number; must_pass: number; should_applicable: number; should_pass: number }>>;
  unexpected: number;
}

export function judgeAll(
  results: { id: string; status: Raw; flaky?: unknown; message?: string; evidence?: Record<string, unknown> }[],
  byId: Map<string, Assertion>,
  /** The deviation list in force, by assertion id. */
  listed: Map<string, Pick<Deviation, 'expect'>>,
  areas: Map<Area, AreaStatus>,
  roles: Role[],
  /** The S5 evidence. Every real caller passes loadIndependence(); leaving it out skips the lineage rule. */
  independence?: Independence,
): { judged: Judged[]; summary: Summary } {
  const judged: Judged[] = [];
  const by_role: Summary['by_role'] = Object.fromEntries(
    roles.map((r) => [r, { must_applicable: 0, must_pass: 0, should_applicable: 0, should_pass: 0 }]),
  );
  for (const r of results) {
    const a = byId.get(r.id);
    const provisional = a ? provisionalReason(a, areas, independence) : 'not in the catalogue';
    const changed = r.status === 'fail' && listed.has(r.id) ? expectMismatch(listed.get(r.id)!.expect, r) : null;
    const base = judge(r.status, listed.has(r.id), provisional !== null, !!r.flaky, changed === null);
    const j: Judged = {
      id: r.id,
      raw: r.status,
      provisional,
      ...base,
      gate: gateFor(base.gate, r.status, a?.level),
      ...(changed ? { changed } : {}),
    };
    judged.push(j);
    if (!a || !j.scored || a.level === 'info') continue;
    for (const role of a.roles.filter((x) => roles.includes(x))) {
      const s = by_role[role]!;
      if (a.level === 'must') {
        s.must_applicable++;
        if (j.passing) s.must_pass++;
      } else {
        s.should_applicable++;
        if (j.passing) s.should_pass++;
      }
    }
  }
  return { judged, summary: { by_role, unexpected: judged.filter((j) => j.gate === 'fail').length } };
}
