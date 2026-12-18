import { SOURCE_BY_ID } from '@ti/sources/registry';
import { describe, expect, it } from 'vitest';
import { fixture } from '../../../test/fixtures';
import { check, fetch } from '../../patterns/src/heavy';
import { makeCtx, ranged, route } from '../../patterns/test/helpers';
import { loadParser } from '../src/load';
import { parseMitAiRisk } from '../src/mit-ai-risk';

const CSV = fixture('mit-ai-risk', 'ai-risk-database-v5.csv');
const PAGE = fixture('mit-ai-risk', 'risks-page.html');
const SHEET = '1aWEXkzjCZhUZMy5OdPDs-cfyDWcrDHdOpw8vf3ghJro';
const LANDING = 'https://airisk.mit.edu/risks';
const source = SOURCE_BY_ID.get('mit-ai-risk');
if (!source) throw new Error('no mit-ai-risk source');

const HEADER =
  'entry_id,parent_entry_id,entry_type,name,is_leaf,is_risk,document_title,document_ref,document_id,description,description_page,evidence_text,evidence_quote,evidence_number,evidence_page,causal_entity,causal_intent,causal_timing,domain_code,domain_name,subdomain_code,subdomain_name';
const row = (cells: Partial<Record<string, string>>) =>
  HEADER.split(',')
    .map((h) => JSON.stringify(cells[h] ?? ''))
    .join(',');

describe('mit-ai-risk parser', () => {
  it('the real V5 rows: domains, subdomains, then risks; X codes give no parent', () => {
    const out = parseMitAiRisk(CSV);
    expect(out.unknownFields).toEqual([]);
    expect(out.skipped).toBe(0);
    expect(out.records).toEqual([
      { id: 'AIR-1', framework: 'airisk', name: 'Discrimination & Toxicity' },
      { id: 'AIR-2', framework: 'airisk', name: 'Privacy & Security' },
      { id: 'AIR-4', framework: 'airisk', name: 'Malicious Actors & Misuse' },
      { id: 'AIR-6', framework: 'airisk', name: 'Socioeconomic & Environmental' },
      { id: 'AIR-7', framework: 'airisk', name: 'AI System Safety, Failures, & Limitations' },
      {
        id: 'AIR-1.1',
        framework: 'airisk',
        name: 'Unfair discrimination and misrepresentation',
        parent: 'AIR-1',
      },
      { id: 'AIR-1.2', framework: 'airisk', name: 'Exposure to toxic content', parent: 'AIR-1' },
      {
        id: 'AIR-2.2',
        framework: 'airisk',
        name: 'AI system security vulnerabilities and attacks',
        parent: 'AIR-2',
      },
      {
        id: 'AIR-4.2',
        framework: 'airisk',
        name: 'Cyberattacks, weapon development or use, and mass harm',
        parent: 'AIR-4',
      },
      {
        id: 'AIR-4.X',
        framework: 'airisk',
        name: 'Malicious Actors & Misuse not elsewhere classified',
        parent: 'AIR-4',
      },
      { id: 'AIR-6.5', framework: 'airisk', name: 'Governance failure', parent: 'AIR-6' },
      { id: 'AIR-7.3', framework: 'airisk', name: 'Lack of capability or robustness', parent: 'AIR-7' },
      {
        id: 'AIR-01.01.00',
        framework: 'airisk',
        name: 'Type 1: Diffusion of responsibility',
        parent: 'AIR-6.5',
        summary:
          'Societal-scale harm can arise from AI built by a diffuse collection of creators, where no one is uniquely accountable for the technology\'s creation or use, as in a classic "tragedy of the commons".',
      },
      {
        id: 'AIR-02.01.01',
        framework: 'airisk',
        name: 'Bias',
        parent: 'AIR-1.1',
        summary:
          'The training datasets of LLMs may contain biased information that leads LLMs to generate outputs with social biases',
      },
      {
        id: 'AIR-02.01.02',
        framework: 'airisk',
        name: 'Toxicity',
        parent: 'AIR-1.2',
        summary:
          'Toxicity means the generated content contains rude, disrespectful, and even illegal information',
      },
      { id: 'AIR-02.11.01', framework: 'airisk', name: 'Insults' },
      {
        id: 'AIR-03.05.00',
        framework: 'airisk',
        name: 'Enabling malicious actors and harmful actions',
        parent: 'AIR-4.X',
        summary: expect.stringMatching(/^Some uses of AI have been deeply concerning, namely voice cloning/),
      },
      {
        id: 'AIR-78.01.01.01',
        framework: 'airisk',
        name: 'Instruction Manipulation (Direct Prompt Injection)',
        parent: 'AIR-2.2',
      },
      { id: 'AIR-02.11.02', framework: 'airisk', name: 'Crimes' },
      {
        id: 'AIR-01.02.00',
        framework: 'airisk',
        name: 'Type 2: Bigger than expected',
        parent: 'AIR-7.3',
        summary:
          'Harm can result from AI that was not expected to have a large impact at all, such as a lab leak, a surprisingly addictive open-source product, or an unexpected repurposing of a research prototype.',
      },
      {
        id: 'AIR-01.05.00',
        framework: 'airisk',
        name: 'Type 5: Criminal weaponization',
        parent: 'AIR-4.2',
        summary:
          'One or more criminal entities could create AI to intentionally inflict harms, such as for terrorism or combating law enforcement.',
      },
    ]);
    const long = out.records.find((r) => r.id === 'AIR-03.05.00');
    expect(long?.summary?.length).toBeLessThanOrEqual(300);
  });

  it('another tab (no entry_id header) is an error, so the run fails', () => {
    expect(() => parseMitAiRisk(',Included resources\n,Paper_ID,Title\n,1,A paper\n')).toThrow(
      /no AI Risk Database header/,
    );
    expect(() => parseMitAiRisk({ entry_id: '01.01.00' })).toThrow(/CSV text/);
  });

  it('skips bad ids, empty names and duplicates; a subdomain of another domain gives no parent', () => {
    const base = { entry_type: 'risk', is_risk: 'TRUE', domain_code: '2', domain_name: 'Privacy & Security' };
    const csv = [
      HEADER,
      row({ ...base, entry_id: '05.01.00', name: 'Leak', subdomain_code: '2.1', subdomain_name: 'Privacy' }),
      row({
        ...base,
        entry_id: '05.01.00',
        name: 'Leak again',
        subdomain_code: '2.1',
        subdomain_name: 'Privacy',
      }),
      row({ ...base, entry_id: 'bad', name: 'Bad id' }),
      row({
        ...base,
        entry_id: '101.01.02.03.04.05',
        name: 'Deep',
        subdomain_code: '2.1',
        subdomain_name: 'Privacy',
      }),
      row({ ...base, entry_id: '01.01.01.01.01.01.01', name: 'Too deep' }),
      row({ ...base, entry_id: '05.02.00', name: '   ' }),
      row({
        ...base,
        entry_id: '05.03.00',
        name: 'Mismatch',
        subdomain_code: '3.1',
        subdomain_name: 'False info',
      }),
      row({ ...base, entry_id: '05.04.00', name: 'A group', entry_type: 'group', is_risk: 'FALSE' }),
    ].join('\n');
    const out = parseMitAiRisk(csv);
    expect(out.skipped).toBe(4);
    expect(out.records.map((r) => [r.id, r.parent ?? null])).toEqual([
      ['AIR-2', null],
      ['AIR-2.1', 'AIR-2'],
      ['AIR-05.01.00', 'AIR-2.1'],
      ['AIR-101.01.02.03.04.05', 'AIR-2.1'],
      ['AIR-05.03.00', null],
    ]);
  });

  it('lists columns it does not know', () => {
    const csv = `${HEADER},new_column\n${row({ entry_id: '05.01.00', entry_type: 'risk', is_risk: 'TRUE', name: 'X' })},z`;
    expect(parseMitAiRisk(csv).unknownFields).toEqual(['new_column']);
  });

  it('loadParser finds it', async () => {
    expect((await loadParser('mit-ai-risk')).parse(CSV)).toMatchObject({ unknownFields: [] });
  });
});

describe('mit-ai-risk through the heavy pattern', () => {
  it('the version is the sheet id from the landing page; the job URL is built from it', async () => {
    const h = makeCtx({ source, routes: [route(LANDING, ranged(PAGE))] });
    const r = await fetch(h.ctx);
    expect(r.heavy).toMatchObject({
      kind: 'big-file',
      sourceId: 'mit-ai-risk',
      url: `https://docs.google.com/spreadsheets/d/${SHEET}/export?format=csv&gid=962737254`,
      reason: `none → ${SHEET}`,
    });
    expect(r.nextCursor).toMatchObject({ kind: 'version', value: SHEET });
    expect(h.requests[0]?.headers.range).toBe('bytes=0-65535');
  });

  it('the same sheet is unchanged', async () => {
    const cursor = { kind: 'version' as const, value: SHEET };
    expect(await check(makeCtx({ source, cursor, routes: [route(LANDING, ranged(PAGE))] }).ctx)).toBe(
      'unchanged',
    );
  });

  it('a page with no sheet link is a format error', async () => {
    const h = makeCtx({ source, routes: [route(LANDING, ranged('<html>moved</html>'))] });
    await expect(fetch(h.ctx)).rejects.toMatchObject({ code: 'format' });
  });
});
