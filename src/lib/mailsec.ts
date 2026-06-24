import dns from 'dns';
import type { EmailSecurityCheck } from './types';

// 带超时的 TXT 解析（毫秒）
async function safeResolveTxt(host: string): Promise<string[]> {
  try {
    const records = await dns.promises.resolveTxt(host);
    return records.map((r) => r.join(''));
  } catch {
    return [];
  }
}

// 带超时的 TXT 解析（用于慢速子查询如 DKIM）
async function safeResolveTxtWithTimeout(host: string, timeoutMs = 3000): Promise<string[] | null> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), timeoutMs);
    dns.promises.resolveTxt(host)
      .then((records) => {
        clearTimeout(timer);
        resolve(records.map((r) => r.join('')));
      })
      .catch(() => {
        clearTimeout(timer);
        resolve(null);
      });
  });
}

// 解析 SPF 记录
function analyzeSPF(spf: string | null): {
  policy: string | null;
  includeCount: number;
  dnsLookups: number;
} {
  if (!spf) return { policy: null, includeCount: 0, dnsLookups: 0 };
  const lower = spf.toLowerCase();

  // 计算 include 机制数量（+ redirect 机制计一次）
  let includeCount = 0;
  const matches = lower.match(/include:/g);
  if (matches) includeCount = matches.length;

  // 估算 DNS 查询次数（粗略）：每个 include/redirect/a/mx/ptr/exists 都会产生一次查询
  const mechanismCount =
    (lower.match(/include:/g) || []).length +
    (lower.match(/redirect=/g) || []).length +
    (lower.match(/\ba:/g) || []).length +
    (lower.match(/\bmx:/g) || []).length +
    (lower.match(/ptr:/g) || []).length +
    (lower.match(/exists:/g) || []).length;

  // 判断 policy（最终机制）
  let policy: string | null = null;
  const tokens = lower.split(/\s+/);
  for (const tok of tokens) {
    if (tok === '-all' || tok === '~all' || tok === '?all' || tok === '+all') {
      policy = tok;
      break;
    }
  }
  if (!policy) policy = 'unknown';

  return { policy, includeCount, dnsLookups: mechanismCount };
}

// 解析 DMARC 记录
function analyzeDMARC(dmarcRaw: string | null): {
  policy: string | null;
  percent: number;
  hasReport: number;
} {
  if (!dmarcRaw) return { policy: null, percent: 0, hasReport: 0 };
  const lower = dmarcRaw.toLowerCase();
  let policy: string | null = null;
  let percent = 100;
  let hasReport = 0;

  const tokens = lower.split(';').map((t) => t.trim());
  for (const tok of tokens) {
    const [k, v] = tok.split('=').map((x) => (x || '').trim());
    if (k === 'p') policy = v;
    if (k === 'pct') {
      const n = parseInt(v, 10);
      if (!isNaN(n)) percent = n;
    }
    if (k === 'rua' || k === 'ruf') hasReport = 1;
  }

  return { policy, percent, hasReport };
}

// 检测常见 DKIM 选择器是否存在 —— 并行查询，3 秒超时/个
async function detectDKIM(domain: string): Promise<{ hasCandidates: number; selectorTest: string }> {
  const selectors = ['default', 'google', 'selector1', 'dkim', 'k1'];
  const dkimResults = await Promise.all(
    selectors.map((sel) =>
      safeResolveTxtWithTimeout(`${sel}._domainkey.${domain}`, 3000)
        .then((txt) => (txt && txt.length > 0 ? { sel, key: txt[0].substring(0, 80) } : null))
        .catch(() => null)
    )
  );
  const results: Record<string, string> = {};
  for (const r of dkimResults) {
    if (r) results[r.sel] = r.key;
  }
  return { hasCandidates: Object.keys(results).length > 0 ? 1 : 0, selectorTest: JSON.stringify(results) };
}

export async function analyzeEmailSecurity(
  domain: string,
  queryId: string
): Promise<EmailSecurityCheck | null> {
  try {
    // 1. SPF —— 查主域名的 TXT 记录
    const txtMain = await safeResolveTxt(domain);
    let spf: string | null = null;
    for (const txt of txtMain) {
      if (txt.toLowerCase().startsWith('v=spf1')) spf = txt;
    }
    const spfAnalysis = analyzeSPF(spf);

    // 2. DMARC —— 查 _dmarc.<domain> 的 TXT 记录
    const dmarcTxt = await safeResolveTxt(`_dmarc.${domain}`);
    let dmarc: string | null = null;
    if (dmarcTxt && dmarcTxt.length > 0) dmarc = dmarcTxt[0];
    const dmarcAnalysis = analyzeDMARC(dmarc);

    // 3. DKIM —— 尝试常见选择器
    const dkim = await detectDKIM(domain);

    return {
      query_id: queryId,
      domain,
      has_spf: spf ? 1 : 0,
      spf_record: spf,
      spf_policy: spfAnalysis.policy,
      spf_include_count: spfAnalysis.includeCount,
      spf_dns_lookups: spfAnalysis.dnsLookups,
      has_dmarc: dmarc ? 1 : 0,
      dmarc_record: dmarc,
      dmarc_policy: dmarcAnalysis.policy,
      dmarc_percent: dmarcAnalysis.percent,
      dmarc_has_report: dmarcAnalysis.hasReport,
      has_dkim_candidates: dkim.hasCandidates,
      dkim_selector_test: dkim.selectorTest,
      checked_at: new Date().toISOString(),
    };
  } catch (error) {
    return {
      query_id: queryId,
      domain,
      error_message: error instanceof Error ? error.message : String(error),
      has_spf: 0,
      has_dmarc: 0,
      has_dkim_candidates: 0,
    };
  }
}
