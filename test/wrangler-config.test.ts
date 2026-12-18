// biome-ignore-all lint/suspicious/noTemplateCurlyInString: the tests are about ${VAR} placeholders
import { expect, it } from 'vitest';
// @ts-expect-error plain .mjs script without types
import { fillConfig } from '../scripts/wrangler-config.mjs';

const config = {
  name: 'app',
  kv: [{ binding: 'KV', id: '${KV_ID}' }],
  send_email: [{ name: 'OPS_EMAIL', destination_address: '${OPS?}' }],
  vars: { UA: 'x (${OPS?})', FROM: '${FROM?}', PLAIN: 'p' },
  env: {
    staging: {
      kv: [{ binding: 'KV', id: '${KV_ID_STAGING}' }],
      send_email: [{ name: 'S', destination_address: '${OPS?}' }],
      vars: { URL: '${URL_STAGING}' },
    },
  },
};
const quiet = () => {};

it('an unset required value throws and names it', () => {
  expect(() => fillConfig(config, 'production', {}, quiet)).toThrow(/KV_ID/);
  expect(() => fillConfig(config, 'staging', { KV_ID_STAGING: 'k' }, quiet)).toThrow(/URL_STAGING/);
});

it('unset optional values drop the binding element and the vars keys', () => {
  const logged: string[] = [];
  const out = fillConfig(config, 'production', { KV_ID: 'k1' }, (m: string) => logged.push(m));
  expect(out.kv).toEqual([{ binding: 'KV', id: 'k1' }]);
  expect('send_email' in out).toBe(false);
  expect(out.vars).toEqual({ PLAIN: 'p' });
  expect(logged.join('\n')).toMatch(/OPS/);
  expect(logged.join('\n')).toMatch(/FROM/);
});

it('set values fill in', () => {
  const out = fillConfig(config, 'production', { KV_ID: 'k1', OPS: 'ops@example.com', FROM: 'a@b.c' }, quiet);
  expect(out.send_email).toEqual([{ name: 'OPS_EMAIL', destination_address: 'ops@example.com' }]);
  expect(out.vars).toEqual({ UA: 'x (ops@example.com)', FROM: 'a@b.c', PLAIN: 'p' });
});

it('the other section is left alone', () => {
  const prod = fillConfig(config, 'production', { KV_ID: 'k1', OPS: 'o@x.y' }, quiet);
  expect(prod.env).toEqual(config.env);
  const stg = fillConfig(config, 'staging', { KV_ID_STAGING: 'k2', URL_STAGING: 'u' }, quiet);
  expect(stg.kv).toEqual(config.kv); // top level untouched, placeholders kept
  expect(stg.env.staging.kv).toEqual([{ binding: 'KV', id: 'k2' }]);
  expect(stg.env.staging.send_email).toBeUndefined();
  expect(stg.env.staging.vars).toEqual({ URL: 'u' });
});

it("ti-mcp's config fills a placeholder inside a longer string (the staging resource URL)", async () => {
  const { readFileSync } = await import('node:fs');
  const ts = (await import('typescript')).default;
  const file = new URL('../apps/mcp/wrangler.jsonc', import.meta.url);
  const parsed = ts.parseConfigFileTextToJson('wrangler.jsonc', readFileSync(file, 'utf8'));
  const vars = {
    TI_SETTINGS_KV_ID_STAGING: 'kv-staging',
    TI_APP_URL_STAGING: 'https://staging.example.test',
    TI_CLERK_ISSUER_STAGING: 'https://clerk.example.test',
  };
  const staging = fillConfig(parsed.config, 'staging', vars, quiet).env.staging;
  expect(staging.vars.MCP_RESOURCE_URL).toBe('https://staging.example.test/mcp');
  expect(staging.vars.CLERK_ISSUER).toBe('https://clerk.example.test');
  const prod = fillConfig(
    parsed.config,
    'production',
    { TI_SETTINGS_KV_ID: 'kv', TI_CLERK_ISSUER: 'https://c.test' },
    quiet,
  );
  expect(prod.vars.MCP_RESOURCE_URL).toBe('https://mti.motiontic.com/mcp');
  expect(prod.workers_dev).toBe(false);
  expect(prod.routes).toBeUndefined();
});

it("ti-loader's FIRST_LOAD_DAILY_CAP: never set for production, optional for staging", async () => {
  const { readFileSync } = await import('node:fs');
  const ts = (await import('typescript')).default;
  const file = new URL('../apps/loader/wrangler.jsonc', import.meta.url);
  const parsed = ts.parseConfigFileTextToJson('wrangler.jsonc', readFileSync(file, 'utf8'));
  const all = { TI_FIRST_LOAD_DAILY_CAP_STAGING: '3000000', TI_FIRST_LOAD_DAILY_CAP: '3000000' };
  const prod = fillConfig(parsed.config, 'production', all, quiet);
  expect(prod.vars?.FIRST_LOAD_DAILY_CAP).toBeUndefined();
  expect(fillConfig(parsed.config, 'staging', {}, quiet).env.staging.vars).toEqual({});
  expect(fillConfig(parsed.config, 'staging', all, quiet).env.staging.vars).toEqual({
    FIRST_LOAD_DAILY_CAP: '3000000',
  });
});

it("ti-api's AFFECTED_RECOVER_DAILY_CAP: optional in each environment, from that environment's own variable", async () => {
  // protects=the recovery pass's per-environment cap (owner: about 1,000,000 a day); fails_when=staging's value
  // reaches production or the reverse, or an unset value is stored as an empty var
  const { readFileSync } = await import('node:fs');
  const ts = (await import('typescript')).default;
  const file = new URL('../apps/api/wrangler.jsonc', import.meta.url);
  const text = readFileSync(file, 'utf8');
  const parsed = ts.parseConfigFileTextToJson('wrangler.jsonc', text);
  // Every required placeholder gets a dummy value; optional ones stay unset.
  const base = Object.fromEntries([...text.matchAll(/\$\{([A-Z0-9_]+)\}/g)].map(([, name]) => [name, 'x']));
  const prod = (env: Record<string, string>) =>
    fillConfig(parsed.config, 'production', { ...base, ...env }, quiet);
  const staging = (env: Record<string, string>) =>
    fillConfig(parsed.config, 'staging', { ...base, ...env }, quiet).env.staging.vars;
  expect(
    prod({ TI_AFFECTED_RECOVER_DAILY_CAP_STAGING: '1000000' }).vars?.AFFECTED_RECOVER_DAILY_CAP,
  ).toBeUndefined();
  expect(prod({ TI_AFFECTED_RECOVER_DAILY_CAP: '900000' }).vars?.AFFECTED_RECOVER_DAILY_CAP).toBe('900000');
  expect(staging({ TI_AFFECTED_RECOVER_DAILY_CAP: '900000' })?.AFFECTED_RECOVER_DAILY_CAP).toBeUndefined();
  expect(staging({ TI_AFFECTED_RECOVER_DAILY_CAP_STAGING: '1000000' })?.AFFECTED_RECOVER_DAILY_CAP).toBe(
    '1000000',
  );
});
