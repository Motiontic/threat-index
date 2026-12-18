import type { AdvisoryRecord, VulnRecord } from '@ti/core/types';
import { SOURCE_BY_ID } from '@ti/sources/registry';
import { describe, expect, it } from 'vitest';
import { fixture } from '../../../test/fixtures';
import { fixesOfRepoAdvisory, parse } from '../src/github-repo-advisory';
import { loadParser } from '../src/load';

// protects=GHSA-only repository advisories as first-class entries (step 2-3) and their fix links (step 4);
// fails_when=a GHSA-only advisory gets no vuln record, an unconfirmed #N becomes a PR row, or a short SHA is stored.

const first = (file: string) => (JSON.parse(fixture('github-repo-advisories', file)) as unknown[])[0];
const advisory = (r: { records: unknown[] }) =>
  r.records.find((x) => 'sourceId' in (x as object)) as AdvisoryRecord;
const vuln = (r: { records: unknown[] }) =>
  r.records.find((x) => 'key' in (x as object)) as VulnRecord | undefined;
const SHA = 'e'.repeat(40);

describe('github-repo-advisory parser', () => {
  it('a GHSA-only advisory: a vuln record of its own id and an advisory record, packages for display only', () => {
    const out = parse({ repo: '0xJacky/nginx-ui', advisory: first('nginx-ui-commit-links.json') });
    expect(vuln(out)).toEqual({
      key: 'GHSA-c2cq-7453-7xpj',
      kind: 'ghsa',
      title: 'Read-only service tokens still receive stored secrets (incomplete fix of GHSA-pw4f-pq6v-x57r)',
      summary:
        'Read-only service tokens still receive stored secrets (incomplete fix of GHSA-pw4f-pq6v-x57r)',
      modified: '2026-11-20T02:48:44.000Z',
      published: '2026-11-20T02:48:44.000Z',
      cwe: ['CWE-200'],
      aliases: [],
      source: 'github-repo-advisories',
    });
    expect(advisory(out)).toEqual({
      source: 'github-repo-advisories',
      sourceId: 'GHSA-c2cq-7453-7xpj',
      vulnKey: null,
      status: 'active',
      modified: '2026-11-20T02:48:44.000Z',
      published: '2026-11-20T02:48:44.000Z',
      url: 'https://github.com/0xJacky/nginx-ui/security/advisories/GHSA-c2cq-7453-7xpj',
      affected: [{ ecosystem: 'Go', name: 'github.com/0xJacky/Nginx-UI', range: '< 2.9.2', fixed: '2.9.2' }],
      reviewed: false,
      summary:
        'Read-only service tokens still receive stored secrets (incomplete fix of GHSA-pw4f-pq6v-x57r)',
      severity: 'MEDIUM',
    });
    // Its commit links are 10-character SHAs: none is stored.
    expect(advisory(out).fixes).toBeUndefined();
    expect(out.unknownFields).toEqual([]);
  });

  it('a CVE id makes the CVE the key and gives no vuln record; ecosystems are spelled as OSV spells them', () => {
    const out = parse({ repo: 'superradcompany/microsandbox', advisory: first('with-cve.json') });
    expect(vuln(out)).toBeUndefined();
    expect(advisory(out)).toMatchObject({ vulnKey: 'CVE-2026-103034', status: 'active', severity: 'HIGH' });
    expect(advisory(out).affected?.map((a) => a.ecosystem)).toEqual(['crates.io', 'npm', 'PyPI']);
  });

  it('`owner/repo#N` is a fix only when the pattern read it as merged: the PR and its merge commit', () => {
    const a = first('frontmcp-pr-ref.json');
    expect(advisory(parse({ repo: 'agentfront/frontmcp', advisory: a })).fixes).toBeUndefined();
    const out = parse({ repo: 'agentfront/frontmcp', advisory: a, prMerges: [{ pr: 1665, sha: SHA }] });
    expect(advisory(out).fixes).toEqual([
      { repo: 'https://github.com/agentfront/frontmcp', sha: SHA, kind: 'ref_other' },
      { repo: 'https://github.com/agentfront/frontmcp', pr: 1665, kind: 'pr' },
    ]);
    expect(advisory(out).cveCount).toBe(0);
  });

  it('full commit and PR links in the text, in any repo; a withdrawn advisory gives no fixes', () => {
    const text = `Patched in https://github.com/Own/Tool/commit/${SHA}. Upstream: https://gitlab.com/g/p/-/merge_requests/7 and https://github.com/up/lib/pull/9.`;
    expect(fixesOfRepoAdvisory('own/tool', text, undefined)).toEqual([
      { repo: 'https://github.com/own/tool', sha: SHA, kind: 'ref_web' },
      { repo: 'https://gitlab.com/g/p', pr: 7, kind: 'pr' },
      { repo: 'https://github.com/up/lib', pr: 9, kind: 'pr' },
    ]);
    const withdrawn = parse({
      repo: 'own/tool',
      advisory: {
        ...(first('frontmcp-pr-ref.json') as object),
        withdrawn_at: '2026-12-04T00:00:00Z',
        description: text,
      },
    });
    expect(advisory(withdrawn)).toMatchObject({ status: 'withdrawn' });
    expect(advisory(withdrawn).fixes).toBeUndefined();
  });

  it('throws on a missing or unsafe repo or id', () => {
    const a = first('frontmcp-pr-ref.json') as Record<string, unknown>;
    expect(() => parse({ repo: '../x', advisory: a })).toThrow(/repo/);
    expect(() => parse({ repo: 'a/b', advisory: { ...a, ghsa_id: 'GHSA-xxxx' } })).toThrow(/ghsa_id/);
    expect(() => parse({ repo: 'a/b', advisory: { ...a, updated_at: 'never' } })).toThrow(/updated_at/);
  });

  it('wiring: loadParser resolves it and the registry entry uses it with the repo-advisories pattern', async () => {
    expect(typeof (await loadParser('github-repo-advisory')).parse).toBe('function');
    const s = SOURCE_BY_ID.get('github-repo-advisories');
    expect(s).toMatchObject({ parser: 'github-repo-advisory', pattern: 'repo-advisories', licence: 'ask' });
    expect(s?.pull?.repoAdvisories?.repos.length).toBe(225);
    expect(s?.pull?.repoAdvisories?.since).toBe('2024-01-01');
  });
});
