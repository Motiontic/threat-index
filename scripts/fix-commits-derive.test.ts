import { describe, expect, it } from 'vitest';
import { parseArgs } from './fix-commits-derive.mjs';

describe('fix-commits-derive arguments', () => {
  it('staging needs no confirmation; production needs --confirm-production', () => {
    expect(parseArgs(['--env', 'staging'])).toMatchObject({ env: 'staging', apply: false });
    expect(() => parseArgs(['--env', 'production'])).toThrow(/--confirm-production/);
    expect(() => parseArgs(['--env', 'production', '--apply'])).toThrow(/--confirm-production/);
    expect(parseArgs(['--env', 'production', '--confirm-production'])).toMatchObject({ env: 'production' });
  });
  it('collects every --exclude-source and refuses unknown arguments', () => {
    expect(
      parseArgs(['--env', 'staging', '--exclude-source', 'a', '--exclude-source', 'b', '--apply']),
    ).toMatchObject({ exclude: ['a', 'b'], apply: true });
    expect(() => parseArgs(['--env', 'staging', '--force'])).toThrow(/unknown argument/);
    expect(() => parseArgs(['--env', 'dev'])).toThrow(/usage/);
  });
});
