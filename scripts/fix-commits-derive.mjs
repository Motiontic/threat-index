// One-off backfill: derives `fix_commits` for `fix_refs` written without them. Until the fix of 19 Dec 2026 only the
// loader derived fix_commits; the collector's in-Worker steps wrote fix_refs and stopped. Dry run by default; `--apply`
// writes. Runs from a laptop where wrangler is logged in (like scripts/quiet-old-changes.mjs); not in a loop sandbox.
//
//   node scripts/fix-commits-derive.mjs --env staging|production [--confirm-production] [--source <id>]
//     [--exclude-source <id>]... [--apply]
//
// `--exclude-source` leaves out every vuln key that has a fix_refs row of that source (a derive reads all of a key's
// rows, so the other sources' rows of those keys wait too); the plan prints how many keys that skips.
// It runs the Workers' own derive (packages/db/src/fix-commits.ts: same guards, grading and D1 meter), bundled with
// esbuild, against the remote D1 through `wrangler d1 execute --remote` (packages/db/src/fix-commits-backfill.ts).
// The dry run reads every vuln key with fix_refs (or only those with a row of `--source`), plans each, and prints per
// source the keys whose fix_commits would change and the rows it would upsert and delete, plus the rough
// "fix_refs with no fix_commits row" count. `--apply` refuses a plan that would delete a row or lower a grade; otherwise it derives the planned keys, 20 at a time
// (each batch planned again first and refused on the same grounds), and plans them
// again (expect 0 left). A second run plans nothing. Every write is an idempotent upsert or delete by primary key, so
// a run that dies part way is simply run again. Production needs `--confirm-production` too, and the owner's approval.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { withRetry } from './lib/quiet-plan.mjs';
import { loadDotEnv, ROOT } from './wrangler-config.mjs';

const DATABASES = ['ti_control', 'ti_advisories'];

export function parseArgs(argv) {
  const out = { env: null, apply: false, confirmProduction: false, source: null, exclude: [] };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--apply') out.apply = true;
    else if (argv[i] === '--confirm-production') out.confirmProduction = true;
    else if (argv[i] === '--env') out.env = argv[++i] ?? null;
    else if (argv[i] === '--source') out.source = argv[++i] ?? null;
    else if (argv[i] === '--exclude-source') {
      const id = argv[++i];
      if (!id) throw new Error('--exclude-source needs a source id');
      out.exclude.push(id);
    } else throw new Error(`unknown argument ${argv[i]}`);
  }
  if (out.env !== 'staging' && out.env !== 'production')
    throw new Error(
      'usage: node scripts/fix-commits-derive.mjs --env staging|production [--confirm-production] [--source <id>] [--exclude-source <id>]... [--apply]',
    );
  if (out.env === 'production' && !out.confirmProduction)
    throw new Error("--env production needs --confirm-production (and the owner's approval)");
  return out;
}

/** Bundles the TypeScript backfill and its @ti imports with wrangler's esbuild, then imports it. */
async function loadBackfill() {
  const fromRoot = createRequire(join(ROOT, 'package.json'));
  const { build } = createRequire(fromRoot.resolve('wrangler/package.json'))('esbuild');
  const dir = mkdtempSync(join(tmpdir(), 'fix-commits-derive-'));
  const outfile = join(dir, 'backfill.mjs');
  try {
    await build({
      entryPoints: [join(ROOT, 'packages/db/src/fix-commits-backfill.ts')],
      outfile,
      bundle: true,
      platform: 'node',
      target: 'node22',
      format: 'esm',
      logLevel: 'warning',
    });
    return await import(pathToFileURL(outfile).href);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** `wrangler d1 execute <db> --remote --json --command <sql>`, retried when D1 is overloaded. */
function makeExec(target) {
  const suffix = target === 'staging' ? '_staging' : '';
  const once = (db, sql) =>
    new Promise((resolve, reject) => {
      const p = spawn(
        join(ROOT, 'node_modules', '.bin', 'wrangler'),
        ['d1', 'execute', db + suffix, '--remote', '--json', '--command', sql],
        { cwd: ROOT, env: { ...process.env, CI: process.env.CI ?? '1' }, stdio: ['ignore', 'pipe', 'pipe'] },
      );
      let out = '';
      let err = '';
      p.stdout.on('data', (d) => {
        out += d;
      });
      p.stderr.on('data', (d) => {
        err += d;
      });
      p.on('error', reject);
      p.on('close', (code) => {
        if (code !== 0)
          return reject(
            Object.assign(new Error(`wrangler d1 execute ${db}${suffix} exited ${code}`), {
              stdout: out,
              stderr: err,
            }),
          );
        try {
          resolve(JSON.parse(out));
        } catch (e) {
          reject(
            Object.assign(new Error(`wrangler gave no JSON: ${e.message}`), { stdout: out, stderr: err }),
          );
        }
      });
    });
  return (db, sql) =>
    withRetry(() => once(db, sql), {
      sleep: (ms) => {
        console.error(`D1 overloaded; waiting ${ms / 1000}s before retrying`);
        return new Promise((r) => setTimeout(r, ms));
      },
    });
}

function printCounts(label, plan) {
  console.log(
    `${label}: ${plan.keysRead} keys read, ${plan.keys.length} to derive; ${plan.upserts} upserts (${plan.newRows} new), ${plan.deletes} deletes; gold +${plan.gold}, silver +${plan.silver}, downgraded ${plan.downgraded}`,
  );
  console.log('source\tkeys\trefs_derived\tupserts\tnew_rows\tgold+\tsilver+\tdowngraded');
  for (const [s, c] of Object.entries(plan.bySource).sort(([a], [b]) => (a < b ? -1 : 1)))
    console.log(
      `${s}\t${c.keys}\t${c.refsDerived}\t${c.upserts}\t${c.newRows}\t${c.gold}\t${c.silver}\t${c.downgraded}`,
    );
}

async function printMissing(b, dbs, label) {
  const rows = (await dbs.ti_advisories.prepare(b.MISSING_BY_SOURCE_SQL).all()).results;
  console.log(`${label}: fix_refs rows with no fix_commits row (rough; some rightly derive none)`);
  console.log('source\tfix_refs\tno_commit');
  for (const r of rows) console.log(`${r.source}\t${r.refs}\t${r.no_commit}`);
}

async function main() {
  const { env: target, apply, source, exclude } = parseArgs(process.argv.slice(2));
  loadDotEnv();
  const b = await loadBackfill();
  const exec = makeExec(target);
  const dbs = Object.fromEntries(DATABASES.map((d) => [d, b.execD1(exec, d)]));
  const progress = (done, total) => {
    if (done % 100 === 0 || done === total) console.error(`planned ${done}/${total} parts`);
  };

  await printMissing(b, dbs, 'before');
  const keys = await b.fixRefKeys(dbs.ti_advisories, { source: source ?? undefined, exclude });
  if (exclude.length > 0) {
    const all = await b.fixRefKeys(dbs.ti_advisories, { source: source ?? undefined });
    console.log(
      `excluding ${exclude.join(', ')}: ${all.length - keys.length} of ${all.length} keys left out`,
    );
  }
  const plan = await b.planBackfill(dbs, keys, { progress });
  printCounts(`${target} plan`, plan);
  if (!apply) {
    console.log('dry run: nothing written. Add --apply to write.');
    return;
  }
  const blockers = b.applyBlockers(plan);
  if (blockers.length > 0) {
    console.error(`--apply refused: ${blockers.join('; ')}. The backfill only adds rows and raises grades.`);
    process.exitCode = 1;
    return;
  }
  const done = await b.applyBackfill(dbs, plan.keys, {
    progress: (n, total, r) =>
      console.error(`derived ${n}/${total} keys (+${r.upserts} -${r.deletes}, ${r.rounds} rounds)`),
  });
  console.log(
    `applied: ${done.keys} keys, ${done.upserts} upserts, ${done.deletes} deletes, ${done.rounds} rounds`,
  );
  const left = await b.planBackfill(dbs, plan.keys, { progress });
  printCounts('left after apply (expect 0)', left);
  await printMissing(b, dbs, 'after');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await main();
