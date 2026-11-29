import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';

interface Migration {
  name: string;
  queries: string[];
}
const all = env as unknown as { MIGRATIONS: Record<string, Migration[]>; DB_SIGNALS: D1Database };
const db = all.DB_SIGNALS;
const m5 = all.MIGRATIONS.DB_SIGNALS?.find((x) => x.name.startsWith('0005'));

const CREATE_0004 =
  "CREATE TABLE changes (id TEXT PRIMARY KEY, entity_key TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('newly_exploited','public_exploit','epss_band','fix_released','cvss_change','breach_notice','new_advisory')), old TEXT, new TEXT, at TEXT NOT NULL, source TEXT, event_at TEXT, quiet TEXT CHECK (quiet IN ('old','first_load','held'))) WITHOUT ROWID";

const row = (id: string, kind: string, extra: { quiet?: string; eventAt?: string } = {}) =>
  db
    .prepare(
      'INSERT INTO changes (id, entity_key, kind, old, new, at, source, event_at, quiet) VALUES (?1,?2,?3,NULL,?4,?5,?6,?7,?8)',
    )
    .bind(
      id,
      'CVE-2026-1',
      kind,
      'n',
      '2026-11-26T00:00:00Z',
      'osv',
      extra.eventAt ?? null,
      extra.quiet ?? null,
    );

describe('signals 0005_new_vuln', () => {
  it('keeps rows (with and without quiet and event_at) and both indexes, and allows new_vuln', async () => {
    expect(m5).toBeDefined();
    // Put `changes` back as 0004 left it.
    await db.exec('DROP TABLE changes');
    await db.exec(CREATE_0004);
    await db.exec('CREATE INDEX changes_by_time ON changes (at)');
    await db.exec('CREATE INDEX changes_alerts ON changes (at, id) WHERE quiet IS NULL');
    await db.batch([
      row('a', 'public_exploit'),
      row('b', 'new_advisory', { quiet: 'held', eventAt: '2026-11-25' }),
      row('c', 'newly_exploited', { eventAt: '2026-11-24' }),
    ]);
    await expect(row('x', 'new_vuln').run()).rejects.toThrow(/CHECK/i);

    await db.batch((m5?.queries ?? []).map((q) => db.prepare(q)));

    const rows = (await db.prepare('SELECT id, kind, event_at, quiet FROM changes ORDER BY id').all())
      .results;
    expect(rows).toEqual([
      { id: 'a', kind: 'public_exploit', event_at: null, quiet: null },
      { id: 'b', kind: 'new_advisory', event_at: '2026-11-25', quiet: 'held' },
      { id: 'c', kind: 'newly_exploited', event_at: '2026-11-24', quiet: null },
    ]);
    const idx = (
      await db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'changes'")
        .all<{ name: string }>()
    ).results;
    expect(idx.map((i) => i.name).sort()).toEqual(['changes_alerts', 'changes_by_time']);
    const sql = (
      await db.prepare("SELECT sql FROM sqlite_master WHERE name = 'changes_alerts'").first<{ sql: string }>()
    )?.sql;
    expect(sql).toContain('WHERE quiet IS NULL');
    expect(await db.prepare("SELECT name FROM sqlite_master WHERE name = 'changes_v5'").first()).toBeNull();

    await row('nv', 'new_vuln').run();
    await expect(row('bad', 'nonsense').run()).rejects.toThrow(/CHECK/i);
    await expect(row('badq', 'new_vuln', { quiet: 'nope' }).run()).rejects.toThrow(/CHECK/i);
  });
});
