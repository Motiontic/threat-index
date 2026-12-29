import type { ComponentProps } from 'react';
import { renderToString } from 'react-dom/server';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import { moreLinks } from '../app/components/shell';

vi.mock('cloudflare:workers', () => ({ env: {} }));
vi.mock('../app/data/data.server', async () => {
  const { createSiteData } = await import('../app/data/api.server');
  const { fixtureApi } = await import('../app/data/fixture-api.server');
  const api = {
    fetch: (input: RequestInfo | URL, init?: RequestInit) =>
      fixtureApi(new Request(input as RequestInfo, init)),
  };
  return { getData: () => createSiteData(api, 'fixtures', { requestId: 'req-test-0001', ip: null }) };
});

import Products, { loader as productsLoader } from '../app/routes/products';
import Technique, { loader as techniqueLoader } from '../app/routes/technique';
import Techniques, { loader as techniquesLoader } from '../app/routes/techniques';

type Loader = (args: never) => Promise<unknown>;
async function page(path: string, loader: unknown, Page: unknown, params: Record<string, string> = {}) {
  const loaderData = await (loader as Loader)({
    request: new Request(`https://mti.test${path}`),
    params,
  } as never);
  const C = Page as (p: { loaderData: unknown }) => ComponentProps<'div'>['children'];
  // The search box is a <Form>, which needs a data router.
  const router = createMemoryRouter([{ path: '*', element: <C loaderData={loaderData} /> }], {
    initialEntries: [path],
  });
  return renderToString(<RouterProvider router={router} />);
}

describe('AI risks pages', () => {
  it('the list has its own heading, rows and credit; the techniques list has no AI risks', async () => {
    const html = await page('/techniques?framework=airisk', techniquesLoader, Techniques);
    expect(html).toContain('<h1>AI risks</h1>');
    expect(html).toContain('href="/technique/AIR-2.2"');
    expect(html).toContain('MIT AI Risk Repository');
    const all = await page('/techniques', techniquesLoader, Techniques);
    expect(all).toContain('<h1>Techniques and weaknesses</h1>');
    expect(all).not.toContain('/technique/AIR-');
    expect(all).toContain('aria-label="Filter"');
    expect(all).not.toContain('framework=airisk');
    expect(html).not.toContain('aria-label="Filter"');
  });

  it('a domain lists subdomains, a subdomain lists risks, and none shows an empty vulnerabilities panel', async () => {
    const domain = await page('/technique/AIR-2', techniqueLoader, Technique, { id: 'AIR-2' });
    expect(domain).toContain('Subdomains');
    expect(domain).not.toContain('Linked vulnerabilities');
    const sub = await page('/technique/AIR-2.2', techniqueLoader, Technique, { id: 'AIR-2.2' });
    expect(sub).toContain('>Risks<');
    expect(sub).toContain('href="/technique/AIR-02.01.03"');
    const attack = await page('/technique/T1195.001', techniqueLoader, Technique, { id: 'T1195.001' });
    expect(attack).toContain('Linked vulnerabilities');
  });
});

describe('Products page', () => {
  it('links each product to a search for its name and says a listing is not a finding', async () => {
    const html = await page('/products', productsLoader, Products);
    expect(html).toContain('href="/search?q=linux+kernel"');
    expect(html).toContain('may have no known');
    expect(html).toContain('not endorsed or certified by the NVD');
    expect(await page('/products?q=zzz', productsLoader, Products)).toContain('No matching products');
  });
});

describe('More menu', () => {
  const on = (path: string) => {
    const u = new URL(path, 'https://mti.test');
    return moreLinks(null)
      .filter((l) => l.current(u.pathname, u.searchParams))
      .map((l) => l.label);
  };
  it.each([
    ['/techniques?framework=airisk', 'AI risks'],
    ['/technique/AIR-2.2', 'AI risks'],
    ['/technique/T1190', 'Techniques'],
    ['/techniques?framework=cwe', 'Terms'],
    ['/products', 'Products'],
  ])('%s marks only %s', (path, label) => {
    expect(on(path)).toEqual([label]);
  });
});
