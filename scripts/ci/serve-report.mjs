// The Witness preview for threat-index: it serves the CI verdict that the build wrote, so a person can read
// it from the preview link. It starts only after the build passed (a failed build never boots), and it
// serves nothing but .witness-evidence/ci. No secrets are in the build, so none can be in these files.
//
//   PORT=8000 node scripts/ci/serve-report.mjs
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';

const DIR = new URL('../../.witness-evidence/ci/', import.meta.url);
const STEP = /^[a-z][a-z-]{0,39}$/;

async function text(name) {
  try {
    return await readFile(new URL(name, DIR), 'utf8');
  } catch {
    return null;
  }
}

const server = createServer(async (req, res) => {
  const path = new URL(req.url ?? '/', 'http://x').pathname;
  const send = (status, body) => {
    res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end(body);
  };
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(405, 'GET only\n');
  if (path === '/health') return send(200, 'ok\n');
  if (path === '/') {
    const summary = await text('summary.txt');
    return send(summary === null ? 503 : 200, summary ?? 'no CI summary was written\n');
  }
  const m = /^\/logs\/([^/]+)$/.exec(path);
  if (m && STEP.test(m[1])) {
    const log = await text(`${m[1]}.log`);
    if (log !== null) return send(200, log);
  }
  return send(404, 'not found\n');
});

server.listen(Number(process.env.PORT ?? 8000), () => {
  console.log(`ti-ci report on :${server.address().port}`);
});
