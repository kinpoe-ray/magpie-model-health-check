import { expect, test } from 'bun:test';
import { copyFile, mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { startServer } from '../src/server.js';
import { dubiasConclusion, dubiasSample, scoreDubias } from '../src/dubias.js';

const astra = 'codex/gpt-6.3-astra';
const glm = 'zcode/GLM-5.4';
const calls = (name) => Array.from({ length: 3 }, () => ({ actualModel: name }));
const replies = [{}, {}, {}];
const detector = {
  builtAt: '2026-12-30',
  analyze: () => ({
    decision: 'scored', used_outputs: 3, prediction: 'glm-5.4',
    results: [{ model: 'glm-5.4' }, { model: 'gpt-6.3-astra' }],
    evidence: { insufficient: true }, probability_status: 'unavailable',
  }),
};
const role = (name) => ({ calls: calls(name), dubias: scoreDubias(detector, replies, calls(name)) });

test('ranking is not authentication, even with a correct control', () => {
  const target = role(astra);
  expect(target.dubias.actualRank).toBe(2);
  expect(target.dubias.top[0].probability).toBeNull();
  expect(dubiasConclusion({ target }).level).toBe('unknown');
  expect(dubiasConclusion({ target, control: role(glm) }).level).toBe('warning');
  expect(dubiasConclusion({ target: role(glm), control: target }).level).toBe('unknown');
  expect(dubiasConclusion({ target: role(glm), control: role(glm) }).level).toBe('unknown');
});

test('mixed routes, missing candidates and incomplete replies have no usable ranking', () => {
  const mixed = calls(astra);
  mixed[1].actualModel = glm;
  expect(scoreDubias(detector, replies, mixed).rejectReason).toContain('不同模型');
  expect(role('vendor/missing').dubias.rejectReason).toContain('未收录');
  const short = dubiasSample({ text: '1 2 3' }, 300);
  expect(scoreDubias(detector, [short, {}, {}], calls(glm)).prediction).toBeUndefined();
  expect(dubiasSample({ text: '1 2 3', truncated: true }, 3).incomplete).toBe(true);
});

// The gateway is always local. No account, real model or real job directory is used.
async function withGateway(run, cache, delay = 0) {
  const dataDir = await mkdtemp(join(import.meta.dir, 'jobs-'));
  const requests = [];
  const gateway = Bun.serve({
    hostname: '127.0.0.1', port: 0,
    async fetch(request) {
      const path = new URL(request.url).pathname;
      if (path === '/v1/models') return Response.json({ data: [astra, glm, 'auto/gpt-6.3-astra'].map((id) => ({ id })) });
      if (path !== '/v1/chat/completions') return Response.json({});
      const body = await request.json();
      requests.push({ ...body, account: request.headers.get('x-magpie-account'), session: request.headers.get('x-magpie-session') });
      if (delay) await Bun.sleep(delay);
      const content = Array.from({ length: 355 }, (_, i) => 1 + (139 * i + requests.length) % 355).join(',');
      const model = body.model === glm ? glm : astra;
      if (model === glm) {
        const chunk = JSON.stringify({ model, choices: [{ delta: { content } }] });
        return new Response(`data: ${chunk}\n\ndata: [DONE]\n\n`, { headers: { 'content-type': 'text/event-stream' } });
      }
      return Response.json({ model, choices: [{ message: { content } }] });
    },
  });
  let server;
  try {
    if (cache) await copyFile(cache, join(dataDir, 'dubias.bin'));
    server = await startServer({ dataDir, port: 0, gateway: gateway.url.origin });
    const origin = `http://127.0.0.1:${server.port}`;
    const html = await (await fetch(origin)).text();
    const { token } = JSON.parse(html.match(/window\.__MODEL_HEALTH__=(.*?)<\/script>/)[1]);
    const api = (path, body) => fetch(`${origin}/api/${path}`, {
      method: body ? 'POST' : 'GET', headers: { authorization: `Bearer ${token}` }, body: body && JSON.stringify(body),
    });
    const check = async (mode) => {
      const response = await api('run', { mode, targetModel: 'auto/gpt-6.3-astra', controlModel: glm, account: 'target-only' });
      expect(response.status).toBe(202);
      let job = await response.json();
      while (['running', 'queued'].includes(job.state)) {
        await Bun.sleep(15);
        job = await (await api(`jobs/${job.id}`)).json();
      }
      expect(job.error).toBeNull();
      expect(job.state).toBe('completed');
      const exported = await (await api(`jobs/${job.id}/export`)).json();
      expect(exported.results).toEqual(job.results);
      expect(JSON.stringify(exported)).not.toContain('139,278');
      return job;
    };
    await run({ api, check, requests });
  } finally {
    await server?.close();
    gateway.stop(true);
    await rm(dataDir, { recursive: true, force: true });
  }
}

test('a missing Dubias bank fails before any model request', async () => {
  const previous = process.env.MAGPIE_MODEL_HEALTH_DUBIAS_DIR;
  process.env.MAGPIE_MODEL_HEALTH_DUBIAS_DIR = join(import.meta.dir, 'missing-dubias-bank');
  try {
    await withGateway(async ({ api, requests }) => {
      const response = await api('run', { mode: 'single', targetModel: astra });
      expect(response.status).toBe(202);
      let job = await response.json();
      while (['running', 'queued'].includes(job.state)) {
        await Bun.sleep(15);
        job = await (await api(`jobs/${job.id}`)).json();
      }
      expect(job.state).toBe('failed');
      expect(job.error).toContain('尚未发送模型请求');
      expect(requests).toHaveLength(0);
    });
  } finally {
    if (previous === undefined) delete process.env.MAGPIE_MODEL_HEALTH_DUBIAS_DIR;
    else process.env.MAGPIE_MODEL_HEALTH_DUBIAS_DIR = previous;
  }
});

test('stopping a check does not mark it completed', () => withGateway(async ({ api, requests }) => {
  const response = await api('run', { mode: 'quick', targetModel: astra, controlModel: glm });
  expect(response.status).toBe(202);
  const started = await response.json();
  await api(`jobs/${started.id}/cancel`, {});
  let job = started;
  while (['running', 'queued'].includes(job.state)) {
    await Bun.sleep(15);
    job = await (await api(`jobs/${job.id}`)).json();
  }
  expect(job.state).toBe('cancelled');
  expect(job.conclusion?.title).toBe('体检已取消');
  expect(requests.length).toBeLessThan(2);
}, undefined, 400));

test('invalid modes and same-model aliases are rejected before any probes', () => withGateway(async ({ api, requests }) => {
  for (const mode of ['compare', 'invalid']) {
    const response = await api('run', { mode, targetModel: astra, controlModel: 'auto/gpt-6.3-astra' });
    expect(response.status).toBe(400);
  }
  expect(requests).toHaveLength(0);
}));

for (const [mode, count] of [['quick', 2], ['full', 8], ['single', 3], ['compare', 6]]) {
  const dubias = mode === 'single' || mode === 'compare';
  const cache = dubias && process.env.DUBIAS_TEST_CACHE;
  test.skipIf(dubias && !cache)(`${mode}: ${count} local requests and a readable export`, () => withGateway(async ({ check, requests }) => {
    const job = await check(mode);
    expect(job.progress).toEqual({ role: 'done', index: count, total: count });
    expect(requests).toHaveLength(count);
    expect(new Set(requests.map((req) => req.session)).size).toBe(count);
    expect(job.results.target.calls[0].mismatch).toBe(false);
    expect(requests[0].account).toBe('target-only');
    if (mode === 'single') expect(job.results.control).toBeNull();
    else {
      expect(requests[count / 2].account).toBeNull();
      expect(requests[count / 2].messages).toEqual(requests[0].messages);
    }
    if (dubias) {
      expect(job.results.target.dubias.actualRank).toBeGreaterThan(0);
      if (mode === 'compare') expect(job.results.control.dubias.actualRank).toBeGreaterThan(0);
    } else expect(job.results.target.modeltrace).toBeDefined();
  }, cache), 15000);
}
