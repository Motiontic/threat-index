import type { FixesResponse } from '@ti/core/api';
import {
  FIX_CONFIDENCES,
  FIX_GRADES,
  FIX_ORIGINS,
  type FixGrade,
  type FixOrigin,
} from '@ti/core/fix-commits';
import { canonicalEcosystem } from '@ti/core/packages';
import { openCursor, sealCursor } from '../cursor';
import { ENTRY_ID, normaliseEntryId } from '../input';
import { arr, COMMON_OUT, int, nstr, obj, root, str } from '../schema';
import { credits, matching, rec } from './common';
import { cleanFixItems, FIX_OUT_SCHEMA } from './fix-format';
import { apiJson, asOfFrom, fitToBudget, type ToolDef } from './shared';

type Args = {
  since?: string;
  seenSince?: string;
  ecosystem?: string;
  minConfidence?: 'high' | 'medium' | 'low';
  origin?: FixOrigin | 'any';
  grade?: FixGrade | 'any';
  vuln?: string;
  limit?: number;
  cursor?: string;
};

const MAX_LIMIT = 100;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const TIME_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2}))?$/;
/** The API's cursor as the sealed `{ c }` cursor state allows it. */
const API_CURSOR = /^[A-Za-z0-9_-]{1,200}$/;
const LONG_CURSOR_NOTE =
  'More fixes match than this page holds, but the position could not be kept. Narrow the search by date, ecosystem or vulnerability ID.';

export const tool: ToolDef<Args> = {
  name: 'mti_find_fixes',
  enabled: true,
  title: 'Find fix commits',
  description:
    "Lists the commits that fixed known vulnerabilities: the repository, the commit, its origin, a confidence level and the records that name it. Origin advisory (the default) is taken from OSV and GitHub Advisory records; cna_git from CVE records whose CNA names the fixing commit (Linux kernel); patch_ref from CVE List and NVD references tagged as a patch. Confidence follows the rule of the row's origin. Grade gold marks cna_git commits and advisory high commits not resting on an OSS-Fuzz bisection alone; grade silver marks patch_ref commits; bisected marks commits named only by OSS-Fuzz bisection. Filters by publish date, date first stored, ecosystem, origin, grade, minimum confidence and one vulnerability ID; a grade without an origin reads every origin.",
  inputSchema: root(
    obj(
      {
        since: str(10, { pattern: '^\\d{4}-\\d{2}-\\d{2}$' }),
        seenSince: str(40, { minLength: 10 }),
        ecosystem: str(40, { minLength: 1 }),
        minConfidence: { type: 'string', enum: [...FIX_CONFIDENCES] },
        origin: { type: 'string', enum: [...FIX_ORIGINS, 'any'] },
        grade: { type: 'string', enum: [...FIX_GRADES, 'any'] },
        vuln: str(64, { minLength: 3, pattern: '^[A-Za-z0-9._:-]+$' }),
        limit: int({ minimum: 1, maximum: MAX_LIMIT, default: 25 }),
        cursor: str(512),
      },
      [],
    ),
  ),
  outputSchema: root(
    obj({
      ...COMMON_OUT,
      items: arr(FIX_OUT_SCHEMA, MAX_LIMIT),
      truncated: { type: 'boolean' },
      nextCursor: nstr(512),
    }),
  ),
  async run(args, deps, signal) {
    const q = new URLSearchParams();
    if (args.since !== undefined) {
      if (!DAY_RE.test(args.since)) return { ok: false, code: 'invalid_argument', field: 'since' };
      q.set('since', args.since);
    }
    if (args.seenSince !== undefined) {
      if (!TIME_RE.test(args.seenSince)) return { ok: false, code: 'invalid_argument', field: 'seenSince' };
      q.set('seenSince', args.seenSince);
    }
    if (args.ecosystem !== undefined) {
      const eco = canonicalEcosystem(args.ecosystem.normalize('NFKC'));
      if (!eco) return { ok: false, code: 'invalid_argument', field: 'ecosystem' };
      q.set('ecosystem', eco);
    }
    if (args.minConfidence !== undefined) q.set('minConfidence', args.minConfidence);
    if (args.origin !== undefined) {
      if (args.origin !== 'any' && !FIX_ORIGINS.includes(args.origin as FixOrigin))
        return { ok: false, code: 'invalid_argument', field: 'origin' };
      q.set('origin', args.origin);
    }
    if (args.grade !== undefined) {
      if (args.grade !== 'any' && !FIX_GRADES.includes(args.grade as FixGrade))
        return { ok: false, code: 'invalid_argument', field: 'grade' };
      q.set('grade', args.grade);
    }
    if (args.vuln !== undefined) {
      const id = normaliseEntryId(args.vuln);
      if (!ENTRY_ID.test(id))
        return { ok: false, code: 'invalid_argument', field: 'vuln', problem: 'not_an_id' };
      q.set('vuln', id);
    }
    const limit = args.limit ?? 25;
    if (args.cursor !== undefined) {
      const st = await openCursor(
        [deps.env.MCP_HMAC_SECRET, deps.env.MCP_HMAC_SECRET_NEXT],
        'mti_find_fixes',
        args as Record<string, unknown>,
        args.cursor,
        deps.identity.sub,
      );
      if (!st || !('c' in st)) return { ok: false, code: 'invalid_argument', field: 'cursor' };
      q.set('cursor', st.c);
    }

    const fetchPage = async (n: number) => {
      q.set('limit', String(n));
      const res = await apiJson<FixesResponse>(deps, { method: 'GET', path: `/v1/fixes?${q}` }, signal);
      if (!res.ok) return res;
      const api = rec(res.body);
      // An API from before fix-sources-cve ignores origin and grade: keep only what was asked for.
      const items = cleanFixItems(api.items, n).filter(
        (it) =>
          (args.origin === undefined || args.origin === 'any' || it.origin === args.origin) &&
          (args.grade === undefined || args.grade === 'any' || it.grade === args.grade),
      );
      return { ok: true as const, api, items };
    };
    const build = async (page: { api: Record<string, unknown>; items: ReturnType<typeof cleanFixItems> }) => {
      const notes: string[] = [];
      let nextCursor: string | null = null;
      if (page.api.cursor !== undefined && page.api.cursor !== null) {
        const apiCursor = matching(page.api.cursor, API_CURSOR);
        if (apiCursor && deps.env.MCP_HMAC_SECRET)
          nextCursor = await sealCursor(
            deps.env.MCP_HMAC_SECRET,
            'mti_find_fixes',
            args as Record<string, unknown>,
            { c: apiCursor },
            deps.identity.sub,
          );
        else notes.push(LONG_CURSOR_NOTE);
      }
      return fitToBudget(
        {
          asOf: asOfFrom(page.api.asOf, deps),
          credits: credits(page.api.credits),
          notes,
          items: page.items,
          truncated: notes.length > 0,
          nextCursor,
        },
        'items',
      );
    };

    let page = await fetchPage(limit);
    if (!page.ok) return { ok: false, code: page.code, retryAfter: page.retryAfter };
    let fit = await build(page);
    // Too big for one answer: ask again for only as many rows as fit, so the next cursor starts right after the
    // last item shown and nothing is skipped. The rows come back in the same order, so they fit too.
    if (fit.kept < page.items.length) {
      page = await fetchPage(Math.max(1, fit.kept));
      if (!page.ok) return { ok: false, code: page.code, retryAfter: page.retryAfter };
      fit = await build(page);
    }
    return { ok: true, data: fit.data, nIn: 1, nOut: fit.kept };
  },
};
