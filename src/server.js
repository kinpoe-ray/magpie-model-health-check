import { randomBytes } from 'node:crypto';
import { mkdir, readdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { extname, join, relative, resolve } from 'node:path';
import { identifyCodex, preparePairs48 } from '../assets/traceone/pairs48.js';
import { generateChallenges } from '../assets/modeltrace/challenge-browser.js';
import { analyzeGlobalOutputs } from '../assets/modeltrace/fingerprint-core.js';
import { dubiasChallenges, dubiasConclusion, dubiasSample, modelMatches, openDubias, scoreDubias } from './dubias.js';
import { version } from '../package.json';

const DEFAULT_PORT = 3489;
const DEFAULT_GATEWAY = 'http://127.0.0.1:3425';
const MAX_BODY = 64 * 1024;
const MAX_HISTORY = 100;
const TRACEONE_PROMPT = Bun.file(join(import.meta.dir, '../assets/traceone/identity-pairs48-v1.txt'));
const ASSET_ROOT = join(import.meta.dir, '../assets');
const WEB_ROOT = join(import.meta.dir, '../web');
const TRACEONE_DATA = join(ASSET_ROOT, 'traceone/data/pairs48-v1.json');
const TRACEONE_GATE = join(ASSET_ROOT, 'traceone/data/astra63-v1.json');
const MODELTRACE_BANK = join(ASSET_ROOT, 'modeltrace/data/unified_bank.json');

let scorersPromise;
async function loadScorers() {
  scorersPromise ??= (async () => {
    const model = preparePairs48(JSON.parse(await Bun.file(TRACEONE_DATA).text()));
    const gate = JSON.parse(await Bun.file(TRACEONE_GATE).text());
    return {
      traceone: (value) => identifyCodex(value, model, gate),
      modeltraceBank: JSON.parse(await Bun.file(MODELTRACE_BANK).text()),
    };
  })();
  return scorersPromise;
}

const text = (value) => (typeof value === 'string' ? value : '');
const errorText = (error) => (error instanceof Error ? error.message : String(error));
const json = (value, status = 200, headers = {}) =>
  Response.json(value, {
    status,
    headers: {
      'cache-control': 'no-store',
      ...headers,
    },
  });
const id = () => crypto.randomUUID();

function maskError(error, secret) {
  return errorText(error).replaceAll(secret || '\u0000', '[redacted]').slice(0, 800);
}

function decodeHeader(value) {
  if (!value) return undefined;
  if (/^[\x00-\x7f]*$/.test(value)) return value;
  const bytes = Uint8Array.from(value, (char) => char.charCodeAt(0));
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return value;
  }
}

function normalizeGateway(value) {
  const gateway = String(value || DEFAULT_GATEWAY).replace(/\/+$/, '');
  const url = new URL(gateway);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname)) {
    throw new Error('Gateway must be an HTTP(S) origin without credentials, path, query or fragment.');
  }
  return gateway;
}

function readOption(input, env, key, fallback) {
  return input?.[key] ?? env?.[key] ?? fallback;
}

function options(input = {}) {
  const env = process.env;
  const addr = env.MAGPIE_ADDR?.replace(/^(0\.0\.0\.0|\[::\]):/, '127.0.0.1:');
  const gateway = normalizeGateway(readOption(input, env, 'gateway', addr ? `http://${addr}` : (env.MAGPIE_MODEL_HEALTH_GATEWAY || DEFAULT_GATEWAY)));
  const port = Number(readOption(input, env, 'port', env.MAGPIE_MODEL_HEALTH_PORT || DEFAULT_PORT));
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid service port.');
  const dataDir = input?.dataDir || env.MAGPIE_MODEL_HEALTH_DATA_DIR || join(env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'magpie', 'model-health-check');
  return {
    port,
    gateway,
    apiKey: String(readOption(input, env, 'apiKey', env.MAGPIE_MODEL_HEALTH_API_KEY || '')),
    dataDir,
  };
}

function authHeaders(apiKey, extra = {}) {
  return {
    accept: 'application/json',
    ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {}),
    ...extra,
  };
}

async function readJsonBody(request) {
  const contentLength = Number(request.headers.get('content-length') || 0);
  if (contentLength > MAX_BODY) throw new Error('Request body is too large.');
  const reader = request.body?.getReader();
  if (!reader) return {};
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > MAX_BODY) {
        await reader.cancel();
        throw new Error('Request body is too large.');
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}

function extractText(message) {
  const content = message?.content;
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  return content
    .map((part) => (typeof part === 'string' ? part : text(part?.text)))
    .join('');
}

function extractRouteAccount(route) {
  if (!route || typeof route !== 'object') return undefined;
  for (const key of ['who', 'account', 'user', 'alias']) {
    if (typeof route[key] === 'string' && route[key]) return route[key];
  }
  for (const key of ['route', 'tries', 'order']) {
    const value = route[key];
    if (Array.isArray(value)) {
      for (const item of value) {
        const found = extractRouteAccount(item);
        if (found) return found;
      }
    } else if (value && typeof value === 'object') {
      const found = extractRouteAccount(value);
      if (found) return found;
    }
  }
  return undefined;
}

function parseSseEvent(payload) {
  const data = payload
    .split(/\r\n|\r|\n/)
    .filter((line) => line.startsWith('data:'))
    .map((line) => line.slice(5).replace(/^ /, ''))
    .join('\n');
  if (!data || data.trim() === '[DONE]') return null;
  try {
    return JSON.parse(data);
  } catch {
    return null;
  }
}

async function readCompletion(response, startedAt) {
  const contentType = response.headers.get('content-type') || '';
  let output = '';
  let usage;
  let responseModel;
  let truncated = false;
  if (!contentType.toLowerCase().includes('text/event-stream')) {
    const body = await response.json();
    if (body?.error) throw new Error(text(body.error.message) || 'Gateway returned an error.');
    responseModel = text(body.model) || undefined;
    usage = body.usage;
    output = extractText(body.choices?.[0]?.message);
    truncated = body.choices?.[0]?.finish_reason === 'length';
    return { output, usage, responseModel, truncated, seconds: Number(((Date.now() - startedAt) / 1000).toFixed(1)) };
  }
  if (!response.body) throw new Error('Gateway returned an empty stream.');
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      buffer += decoder.decode(part.value, { stream: true });
      let boundary;
      while ((boundary = buffer.search(/\r\n\r\n|\n\n|\r\r/)) >= 0) {
        const frame = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary).replace(/^\r\n\r\n|^\n\n|^\r\r/, '');
        const event = parseSseEvent(frame);
        if (!event) continue;
        if (event.error) throw new Error(text(event.error.message) || 'Gateway returned an error.');
        responseModel ||= text(event.model) || undefined;
        usage = event.usage ?? usage;
        const choice = event.choices?.[0];
        truncated ||= choice?.finish_reason === 'length';
        const delta = choice?.delta || {};
        if (typeof delta.content === 'string') output += delta.content;
      }
    }
  } finally {
    reader.releaseLock();
  }
  return { output, usage, responseModel, truncated, seconds: Number(((Date.now() - startedAt) / 1000).toFixed(1)) };
}

async function getRoute(gateway, apiKey, session) {
  try {
    const response = await fetch(`${gateway}/v1/magpie/route?session=${encodeURIComponent(session)}`, {
      headers: authHeaders(apiKey),
      signal: AbortSignal.timeout(3000),
      redirect: 'error',
    });
    if (!response.ok) return { error: `HTTP ${response.status}` };
    const value = await response.json();
    const route = value?.route || value;
    return {
      raw: value,
      model: text(route?.model) || text(value?.served) || undefined,
      provider: text(route?.provider) || text(value?.provider) || undefined,
      account: extractRouteAccount(value),
    };
  } catch (error) {
    return { error: errorText(error).slice(0, 300) };
  }
}

async function requestProbe({ gateway, apiKey, model, account, effort, prompt, signal }) {
  const session = `mhc-${id()}`;
  const headers = authHeaders(apiKey, {
    'content-type': 'application/json',
    accept: 'text/event-stream, application/json',
    'x-magpie-session': session,
  });
  if (account) headers['x-magpie-account'] = /^[\x20-\x7e]*$/.test(account) ? account : encodeURIComponent(account);
  const body = {
    model,
    messages: [{ role: 'user', content: prompt }],
    reasoning_effort: effort,
    stream: true,
    stream_options: { include_usage: true },
  };
  const startedAt = Date.now();
  const response = await fetch(`${gateway}/v1/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    signal: AbortSignal.any([signal, AbortSignal.timeout(120000)]),
    redirect: 'error',
  });
  if (!response.ok) {
    const detail = (await response.text()).slice(0, 500);
    throw new Error(`Magpie HTTP ${response.status}: ${detail}`);
  }
  const completion = await readCompletion(response, startedAt);
  const route = await getRoute(gateway, apiKey, session);
  const reported = [decodeHeader(response.headers.get('x-magpie-model')), route.model, completion.responseModel];
  const actualModel = reported.find((name) => name && !/^(group|auto)\//i.test(name)) || reported.find(Boolean);
  const provider = decodeHeader(response.headers.get('x-magpie-provider')) || route.provider;
  return {
    text: completion.output,
    truncated: completion.truncated,
    usage: completion.usage || null,
    seconds: completion.seconds,
    requestedModel: model,
    actualModel: actualModel || null,
    provider: provider || null,
    account: route.account || account || null,
    routeError: route.error || null,
    mismatch: Boolean(actualModel && !routeMatches(model, actualModel)),
  };
}

function routeMatches(requested, actual) {
  if (!requested || !actual) return false;
  if (String(requested).toLowerCase().startsWith('group/')) return true;
  return modelMatches(requested, actual);
}

function summarizeModelTrace(result, expectedModel) {
  const candidates = (result?.results || []).slice(0, 5).map((entry) => ({
    model: entry.model,
    probability: Number(entry.probability || 0),
  }));
  const accepted = result?.accepted_model || null;
  return {
    decision: result?.decision || 'error',
    acceptedModel: accepted,
    acceptedMatchesExpected: modelMatches(expectedModel, accepted),
    top: candidates,
    unknownProbability: Number(result?.unknown_probability || 0),
    usedOutputs: result?.used_outputs || 0,
    rejectReason: result?.reject_reason_zh || result?.reject_reason || null,
  };
}

function summarizeTraceOne(result, expectedModel) {
  return {
    label: result?.label || 'unknown',
    path: result?.path || 'invalid',
    used: result?.used || 0,
    support: typeof result?.support === 'number' ? result.support : null,
    threshold: typeof result?.threshold === 'number' ? result.threshold : null,
    labelMatchesExpected: modelMatches(expectedModel, result?.label),
  };
}

function shortUsage(usage) {
  if (!usage || typeof usage !== 'object') return null;
  return {
    outputTokens: usage.output_tokens ?? usage.completion_tokens ?? null,
    reasoningTokens: usage.reasoning_output_tokens ?? usage.completion_tokens_details?.reasoning_tokens ?? usage.output_tokens_details?.reasoning_tokens ?? null,
  };
}

async function runRole({ job, role, model, account, detector, gateway, apiKey, signal, save }) {
  const { effort, mode, engine } = job.config;
  const prompts = job.probePrompts;
  const outputs = [];
  const calls = [];
  const result = { model, account: account || null, calls };
  job.results[role] = result;
  job.progress.role = role;
  const ask = async (kind, prompt, level) => {
    signal.throwIfAborted();
    const probe = await requestProbe({ gateway, apiKey, model, account, effort: level, prompt, signal });
    const { text: reply, usage, ...metadata } = probe;
    const call = { ...metadata, kind, index: calls.length + 1, usage: shortUsage(usage), numbers: reply.match(/\b\d+\b/g)?.length || 0 };
    calls.push(call);
    job.progress.index += 1;
    await save(job);
    return probe;
  };
  for (let index = 0; index < prompts.length; index += 1) {
    const { prompt, expected_count } = prompts[index];
    const probe = await ask(engine, prompt, effort);
    if (detector) {
      const sample = dubiasSample(probe, expected_count);
      calls[index].numbers = sample.count;
      outputs.push(sample);
    } else {
      outputs.push({ text: probe.text, expected_count });
    }
  }
  signal.throwIfAborted();
  if (detector) {
    result.dubias = scoreDubias(detector, outputs, calls);
    return;
  }
  const scorers = await loadScorers();
  try {
    result.modeltrace = summarizeModelTrace(analyzeGlobalOutputs(outputs, scorers.modeltraceBank), model);
  } catch (error) {
    result.modeltrace = { decision: 'error', acceptedModel: null, acceptedMatchesExpected: false, top: [], unknownProbability: 1, usedOutputs: 0, rejectReason: errorText(error).slice(0, 400) };
  }
  result.traceone = null;
  if (mode === 'full') {
    const probe = await ask('traceone', await TRACEONE_PROMPT.text(), 'low');
    result.traceone = summarizeTraceOne(scorers.traceone(probe.text), model);
  }
}

function buildConclusion(job) {
  const { target, control } = job.results;
  if ([target, control].some((role) => role?.calls.some((call) => call.mismatch))) {
    return {
      level: 'warning',
      title: '网关返回的模型与请求不同',
      detail: '请先检查下方每次请求的实际路由和回退记录。指纹不能证明发生了换模。',
    };
  }
  if (job.config.engine === 'dubias') return dubiasConclusion(job.results);
  if (control.modeltrace?.decision !== 'accept' || !control.modeltrace.acceptedMatchesExpected) {
    return {
      level: 'unknown',
      title: '当前环境无法判别模型身份',
      detail: '对照模型没有被当前指纹工具稳定识别为自身。此次读数可以保留为行为记录，不能据此判断目标模型被替换。',
    };
  }
  if (target.modeltrace?.decision !== 'accept' || !target.modeltrace.acceptedModel) {
    return {
      level: 'unknown',
      title: '目标模型的指纹证据不足',
      detail: target.modeltrace?.rejectReason || '本次无法判断模型身份。',
    };
  }
  if (target.modeltrace?.acceptedModel && !target.modeltrace.acceptedMatchesExpected) {
    return {
      level: 'warning',
      title: '目标模型的行为指纹与请求模型不一致',
      detail: `对照模型通过了同一运行环境的校验，目标模型被分类为 ${target.modeltrace.acceptedModel}。这仍属于行为证据，不能单独证明后端权重发生替换。`,
    };
  }
  return {
    level: 'ok',
    title: '当前体检未发现明确的身份或路由异常',
    detail: '目标模型与对照模型在本次运行条件下没有出现可确认的身份偏差。需要长期对比时，请保留相同档位、账号和运行时。',
  };
}

function makeJob(config) {
  const mode = config.mode ?? (config.controlModel ? (config.engine === 'dubias' ? 'compare' : 'quick') : 'single');
  if (!['single', 'compare', 'quick', 'full'].includes(mode)) throw new Error('未知的检查方式。');
  const dubias = mode === 'single' || mode === 'compare';
  const engine = dubias ? 'dubias' : 'modeltrace';
  if (config.engine && config.engine !== engine) throw new Error('指纹引擎和检查方式不匹配。');
  const prompts = dubias ? dubiasChallenges() : generateChallenges(mode === 'full' ? 3 : 1);
  const total = (prompts.length + Number(mode === 'full')) * (mode === 'single' ? 1 : 2);
  return {
    id: id(),
    createdAt: new Date().toISOString(),
    state: 'queued',
    config: {
      targetModel: text(config.targetModel),
      controlModel: mode === 'single' ? '' : text(config.controlModel),
      effort: text(config.effort) || 'high',
      mode,
      engine,
      account: text(config.account) || '',
      controlAccount: mode === 'single' ? '' : text(config.controlAccount),
    },
    progress: { role: 'queued', index: 0, total },
    probePrompts: prompts,
    prompts: prompts.map(({ id: promptId, expected_count }) => ({ id: promptId, expected_count })),
    results: { target: null, control: null },
    conclusion: null,
    error: null,
  };
}

async function startJob(job, { gateway, apiKey, dataDir, save, active }) {
  const controller = new AbortController();
  active.set(job.id, controller);
  job.state = 'running';
  try {
    if (job.config.engine === 'dubias') job.progress.role = 'loading';
    await save(job);
    const detector = job.config.engine === 'dubias' ? await openDubias(dataDir) : null;
    const context = { job, gateway, apiKey, detector, save, signal: controller.signal };
    await runRole({ ...context, role: 'target', model: job.config.targetModel, account: job.config.account });
    if (job.config.controlModel) {
      await save(job);
      await runRole({ ...context, role: 'control', model: job.config.controlModel, account: job.config.controlAccount });
    }
    controller.signal.throwIfAborted();
    job.conclusion = buildConclusion(job);
    job.state = 'completed';
  } catch (error) {
    job.state = controller.signal.aborted ? 'cancelled' : 'failed';
    job.error = maskError(error, apiKey);
    if (job.state === 'cancelled') job.conclusion = { level: 'unknown', title: '体检已取消', detail: '本次结果没有完成，未用于身份判定。' };
  } finally {
    job.finishedAt = new Date().toISOString();
    if (job.state === 'completed') job.progress.role = 'done';
    active.delete(job.id);
    await save(job);
  }
}

async function loadHistory(dataDir) {
  const dir = join(dataDir, 'jobs');
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const jobs = new Map();
  for (const name of await readdir(dir)) {
    if (!/^[\w-]+\.json$/.test(name)) continue;
    try {
      const job = JSON.parse(await readFile(join(dir, name), 'utf8'));
      if (!job.id || name !== `${job.id}.json`) continue;
      if (job.state === 'running' || job.state === 'queued') {
        job.state = 'interrupted';
        job.error = '插件服务在体检完成前重启。';
        job.finishedAt = new Date().toISOString();
      }
      jobs.set(job.id, job);
      if (job.state === 'interrupted') await writeFile(join(dir, name), JSON.stringify(job, null, 2), 'utf8');
    } catch {
      // Leave damaged history untouched and keep the service usable.
    }
  }
  return { dir, jobs };
}

function sortedJobs(jobs) {
  return [...jobs.values()].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
}

async function saveJob(dir, job) {
  const file = join(dir, `${job.id}.json`);
  const temp = `${file}.tmp`;
  await writeFile(temp, JSON.stringify(job, null, 2), { encoding: 'utf8', mode: 0o600 });
  await rename(temp, file);
}

async function catalog(gateway, apiKey) {
  const response = await fetch(`${gateway}/v1/models`, {
    headers: authHeaders(apiKey),
    signal: AbortSignal.timeout(5000),
    redirect: 'error',
  });
  if (!response.ok) throw new Error(`Magpie model catalog returned HTTP ${response.status}.`);
  const body = await response.json();
  const models = (Array.isArray(body?.data) ? body.data : [])
    .filter((item) => typeof item?.id === 'string' && !/^(embedding|image|audio)(_|$)/i.test(item.type || ''))
    .map((item) => ({
      id: item.id,
      name: text(item.display_name) || text(item.name) || item.id,
      provider: item.id.split('/')[0],
      efforts: (Array.isArray(item.reasoning_levels) ? item.reasoning_levels : Array.isArray(item.supported_reasoning_levels) ? item.supported_reasoning_levels.map((value) => typeof value === 'string' ? value : value?.effort) : []).filter(Boolean),
    }))
    .sort((a, b) => a.id.localeCompare(b.id));
  let accounts = [];
  try {
    const quotas = await fetch(`${gateway}/v1/magpie/quotas?kept=1`, { headers: authHeaders(apiKey), signal: AbortSignal.timeout(2500), redirect: 'error' });
    if (quotas.ok) {
      const report = await quotas.json();
      accounts = (Array.isArray(report?.data) ? report.data : [])
        .filter((item) => item?.provider && item?.user)
        .map((item) => ({ provider: item.provider, id: item.user, name: item.alias || item.user }))
        .filter((item, index, list) => list.findIndex((candidate) => candidate.provider === item.provider && candidate.id === item.id) === index);
    }
  } catch {
    // Account listing is optional. The route still reports an account label when available.
  }
  return { models, accounts };
}

function safeAssetPath(root, pathname) {
  const decoded = decodeURIComponent(pathname);
  const file = resolve(root, `.${decoded}`);
  const inside = relative(resolve(root), file);
  if (!inside || inside.startsWith('..') || inside.includes('..') || inside.includes(':')) return null;
  return file;
}

function mime(file) {
  return {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.json': 'application/json',
  }[extname(file)] || 'application/octet-stream';
}

export async function startServer(input = {}) {
  const opt = options(input);
  const history = await loadHistory(opt.dataDir);
  const token = randomBytes(32).toString('hex');
  const active = new Map();
  let closed = false;
  const cors = {
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'authorization,content-type',
    'access-control-allow-methods': 'GET,POST,DELETE,OPTIONS',
  };
  const authorized = (request) => request.headers.get('authorization')?.replace(/^Bearer /, '') === token;
  const save = (job) => saveJob(history.dir, job);
  const server = Bun.serve({
    hostname: '127.0.0.1',
    port: opt.port,
    idleTimeout: 0,
    async fetch(request) {
      const url = new URL(request.url);
      if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
      try {
        if (url.pathname === '/_model-health/health' && request.method === 'GET') return json({ app: 'magpie-model-health-check', protocol: 1, port: server.port });
        if (url.pathname === '/' || url.pathname === '/index.html') {
          const source = await readFile(join(WEB_ROOT, 'index.html'), 'utf8');
          const boot = JSON.stringify({ token, gateway: opt.gateway }).replaceAll('<', '\\u003c');
          const html = source.replace('</head>', `<script>window.__MODEL_HEALTH__=${boot}</script></head>`);
          return new Response(html, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' } });
        }
        if (!url.pathname.startsWith('/api/')) {
          const file = safeAssetPath(WEB_ROOT, url.pathname);
          if (!file) return new Response('Not found', { status: 404 });
          const asset = Bun.file(file);
          if (!(await asset.exists())) return new Response('Not found', { status: 404 });
          return new Response(asset, { headers: { 'content-type': mime(file), 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
        }
        if (!authorized(request)) return json({ error: 'Unauthorized' }, 401, cors);
        const path = url.pathname;
        if (path === '/api/bootstrap' && request.method === 'GET') {
          let cat;
          try {
            cat = await catalog(opt.gateway, opt.apiKey);
          } catch (error) {
            cat = { models: [], accounts: [], error: maskError(error, opt.apiKey) };
          }
          return json({ version, ...cat, jobs: sortedJobs(history.jobs), gateway: { url: opt.gateway, reachable: !cat.error, error: cat.error || null } }, 200, cors);
        }
        if (path === '/api/models' && request.method === 'GET') return json(await catalog(opt.gateway, opt.apiKey), 200, cors);
        if (path === '/api/run' && request.method === 'POST') {
          if (active.size) return json({ error: '已有体检正在运行。' }, 409, cors);
          if (history.jobs.size >= MAX_HISTORY) return json({ error: `历史记录已达到 ${MAX_HISTORY} 条，请先导出或删除旧记录。` }, 409, cors);
          const config = await readJsonBody(request);
          const cat = await catalog(opt.gateway, opt.apiKey);
          const modelIds = new Set(cat.models.map((item) => item.id));
          const job = makeJob(config);
          if (!modelIds.has(job.config.targetModel) || (job.config.mode !== 'single' && !modelIds.has(job.config.controlModel))) return json({ error: '目标模型或对照模型不在 Magpie 模型目录中。' }, 400, cors);
          if (modelMatches(job.config.targetModel, job.config.controlModel)) return json({ error: '目标模型和对照模型需要选择不同模型。' }, 400, cors);
          if (active.size) return json({ error: '已有体检正在运行。' }, 409, cors);
          history.jobs.set(job.id, job);
          void startJob(job, { ...opt, save, active }).catch((error) => console.error('体检记录写入失败', error.message));
          return json(job, 202, cors);
        }
        const match = path.match(/^\/api\/jobs\/([\w-]+)(?:\/(cancel|export))?$/);
        if (!match) return json({ error: 'Not found' }, 404, cors);
        const job = history.jobs.get(match[1]);
        if (!job) return json({ error: 'Job not found' }, 404, cors);
        if (match[2] === 'cancel' && request.method === 'POST') {
          active.get(job.id)?.abort(new Error('Cancelled by user'));
          return json(job, 200, cors);
        }
        if (match[2] === 'export' && request.method === 'GET') {
          return new Response(JSON.stringify({ schema: 'magpie-model-health/v1', ...job }, null, 2), {
            headers: { ...cors, 'content-type': 'application/json', 'content-disposition': `attachment; filename="model-health-${job.id}.json"` },
          });
        }
        if (!match[2] && request.method === 'DELETE') {
          if (active.has(job.id)) return json({ error: '请先取消正在运行的体检。' }, 409, cors);
          history.jobs.delete(job.id);
          await unlink(join(history.dir, `${job.id}.json`)).catch(() => {});
          return json({ ok: true }, 200, cors);
        }
        if (!match[2] && request.method === 'GET') return json(job, 200, cors);
        return json({ error: 'Method not allowed' }, 405, cors);
      } catch (error) {
        return json({ error: maskError(error, opt.apiKey) }, 400, cors);
      }
    },
  });
  return {
    port: server.port,
    async close() {
      if (closed) return;
      closed = true;
      for (const controller of active.values()) controller.abort(new Error('Plugin service stopped'));
      server.stop(true);
    },
  };
}
