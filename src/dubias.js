import { join } from 'node:path';
import { generateChallenges, loadDetector, parseNumbers } from 'lmfpd-sdk';

export function modelLeaf(value) {
  return String(value || '').split('/').at(-1).split('#')[0].toLowerCase();
}

export function modelMatches(expected, observed) {
  return Boolean(modelLeaf(expected) && modelLeaf(expected) === modelLeaf(observed));
}

export const dubiasChallenges = () => generateChallenges(3);

// Load once per job: both roles see the same bank, even during a cache refresh.
export async function openDubias(dataDir) {
  try {
    const source = process.env.MAGPIE_MODEL_HEALTH_DUBIAS_DIR;
    if (source && /^https?:/i.test(source)) throw new Error('离线目录必须是本地路径。');
    return await loadDetector(source ? { source } : { cache: join(dataDir, 'dubias.bin') });
  } catch (error) {
    throw new Error(`Dubias 参考库加载失败，尚未发送模型请求。请检查网络或离线目录，也可以在高级选项切换到 ModelTrace。${error.message}`);
  }
}

export function dubiasSample(probe, expected) {
  const numbers = parseNumbers(probe.text).slice(0, expected);
  return {
    text: numbers.join(','),
    expected_count: expected,
    count: numbers.length,
    incomplete: probe.truncated || numbers.length < expected,
  };
}

export function scoreDubias(detector, outputs, calls) {
  const summary = { builtAt: detector.builtAt, decision: 'unscorable', usedOutputs: 0, top: [] };
  const skip = (rejectReason) => ({ ...summary, rejectReason });
  if (calls.some((call) => !call.actualModel || /^(group|auto)\//i.test(call.actualModel))) {
    return skip('部分请求没有返回具体服务模型，无法核对指纹。');
  }
  const actual = calls[0].actualModel;
  if (!calls.every((call) => modelMatches(actual, call.actualModel))) {
    return skip('三次请求由不同模型回答，不能合并评分。');
  }
  if (outputs.length !== 3 || outputs.some((output) => output.incomplete)) {
    return skip('未收到三份完整的数字回答，无法评分。');
  }
  const result = detector.analyze(outputs, { strict: true });
  summary.decision = result.decision;
  summary.usedOutputs = result.used_outputs;
  summary.evidence = result.evidence;
  summary.probabilityStatus = result.probability_status;
  if (result.decision !== 'scored' || result.used_outputs !== 3 || !result.prediction) {
    return skip(result.decision === 'not_model' ? '数字序列不符合参考样本的特征，未给出排名。' : '有效样本不足，未给出排名。');
  }
  const rank = result.results.findIndex(({ model }) => modelMatches(actual, model));
  if (rank < 0) return skip(`参考库未收录 ${actual}，不能用其他候选代替。`);
  return {
    ...summary,
    prediction: result.prediction,
    actualRank: rank + 1,
    top: result.results.slice(0, 5).map(({ model, probability }) => ({
      model,
      probability: result.probability_status === 'reference_calibrated' ? probability : null,
    })),
  };
}

export function dubiasConclusion({ target, control }) {
  const unknown = (title, detail) => ({ level: 'unknown', title, detail });
  if (control) {
    if (control.dubias.rejectReason) return unknown('对照无法评分', control.dubias.rejectReason);
    if (modelMatches(target.calls[0].actualModel, control.calls[0].actualModel)) {
      return unknown('两边实际用了同一个模型', '请选择其他模型作对照。');
    }
    if (control.dubias.actualRank !== 1) {
      return unknown('对照模型没有排在第一', '本次指纹未通过对照，不能据此判断目标模型被替换。');
    }
  }
  const score = target.dubias;
  if (score.rejectReason) return unknown('目标无法评分', score.rejectReason);
  const matches = score.actualRank === 1;
  const detail = `在参考库中，回答最像 ${score.prediction}。${control ? '对照结果一致' : '本次没有对照'}，仅凭排名不能确认真实身份或能力变化。`;
  if (!control) return unknown('单模型检查完成，仅供参考', detail);
  return {
    level: matches ? 'unknown' : 'warning',
    title: matches ? '指纹排名与网关记录一致' : '指纹排名与网关记录不同，建议复测',
    detail,
  };
}
