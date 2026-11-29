import { beforeEach, describe, expect, it } from 'vitest';
import { collect } from '../src/collect';
import { matchAndQueue } from '../src/match';
import {
  E,
  MON_9,
  queueOf,
  reset,
  rows,
  seedAffected,
  seedChange,
  seedPkgWatch,
  seedSearch,
  seedUser,
  seedVuln,
  seedWatch,
  T,
} from './helpers';

beforeEach(reset);

describe('new_vuln changes', () => {
  it('queue nothing for a watched entry, a watched package or a saved search (no trigger list holds new_vuln)', async () => {
    const key = 'CVE-2026-4242';
    await seedVuln(key, 'Log4j style bug');
    await seedAffected('PyPI', 'langchain', 'github-advisory-db', 'GHSA-aaaa-bbbb-cccc', key, '0.2.5');
    await seedUser('u1');
    await seedWatch('u1', key);
    await seedPkgWatch('u1', 'PyPI', 'langchain');
    await seedSearch('u1', 's1', 'log4j', {});
    await seedChange('nv1', key, 'new_vuln', T('07:00'), 'cve-list');
    // Control: the same entry with a kind that is in the triggers does queue, so the setup does match.
    await seedChange('ctl', key, 'newly_exploited', T('07:01'), 'cisa-kev');

    const got = await collect(E, MON_9);
    expect(got.changes.map((c) => c.id).sort()).toEqual(['ctl', 'nv1']);
    await matchAndQueue(E, got.changes, got.cursor, MON_9);
    expect((await queueOf('u1')).map((r) => r.change_id)).toEqual(['ctl']);
    expect(await rows('SELECT * FROM alerts_sent')).toEqual([]);
  });
});
