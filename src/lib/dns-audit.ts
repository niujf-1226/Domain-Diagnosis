import dns from 'dns';
import type { DNSRecordCheck } from './types';

// 常见 CDN/云厂商的典型标识（从 DNS 解析结果反推 CDN 类型）
// 基于 IP 前缀 / CNAME 域名字符串匹配
const CDN_RULES: Array<{ name: string; match: (ip: string, cnames?: string[]) => boolean }> = [
  {
    name: 'Cloudflare',
    match: (ip, cnames) => {
      // Cloudflare 常用 IP 前缀（仅覆盖最常见的 /16）
      const cfRanges = ['104.16.', '104.17.', '104.18.', '104.19.', '104.20.', '104.21.', '162.159.', '172.64.', '172.65.', '172.66.', '172.67.', '185.220.', '192.0.2.', '198.41.', '198.51.'];
      if (cfRanges.some((r) => ip.startsWith(r))) return true;
      if (cnames && cnames.some((c) => /cloudflare\.com|cf\d+\./i.test(c))) return true;
      return false;
    },
  },
  {
    name: 'AWS CloudFront',
    match: (ip, cnames) => {
      if (cnames && cnames.some((c) => /cloudfront\.net|awsstatic\.com|amazonaws\.com/i.test(c))) return true;
      const awsRanges = ['13.32.', '13.33.', '13.35.', '52.84.', '54.182.', '54.192.', '54.230.', '54.239.', '54.240.'];
      return awsRanges.some((r) => ip.startsWith(r));
    },
  },
  {
    name: '阿里云 CDN / 加速乐',
    match: (ip, cnames) => {
      if (cnames && cnames.some((c) => /alicdn\.com|aliyuncs\.com|kunlun\.com|taobaocdn\.com/i.test(c))) return true;
      // 部分阿里云常用 IP 前缀（近似，仅供参考，不作为精确判断）
      const aliyun = ['118.178.', '118.193.', '118.190.', '118.192.', '106.11.', '106.14.', '120.27.', '120.55.', '120.76.', '120.77.', '120.78.', '120.79.', '139.129.', '139.196.', '139.155.', '139.196.'];
      return aliyun.some((r) => ip.startsWith(r));
    },
  },
  {
    name: '腾讯云 CDN',
    match: (ip, cnames) => {
      if (cnames && cnames.some((c) => /tencentcdn\.com|qcloud\.com|myqcloud\.com|cloudtencent\.com|dnspod\.cn/i.test(c))) return true;
      const qcloud = ['101.32.', '118.193.', '118.194.', '119.28.', '119.29.', '140.143.', '150.109.', '150.138.', '180.76.', '203.205.', '111.230.', '111.231.', '113.44.', '123.206.', '123.207.', '124.156.', '125.39.', '140.143.', '183.192.', '183.193.', '183.232.', '221.194.', '111.67.'];
      return qcloud.some((r) => ip.startsWith(r));
    },
  },
  {
    name: 'Fastly',
    match: (_ip, cnames) => (cnames && cnames.some((c) => /fastly\.net/i.test(c))) || false,
  },
  {
    name: 'Akamai',
    match: (_ip, cnames) => (cnames && cnames.some((c) => /akamai|akadns|akamaitech/i.test(c))) || false,
  },
  {
    name: 'CloudFront (AWS)',
    match: (ip) => {
      const aws = ['34.', '52.', '54.', '35.'];
      // 仅做宽松的近似检测，避免误判；真实检测需要查 AWS IP ranges JSON
      return aws.some((r) => ip.startsWith(r));
    },
  },
];

// 检查单个 IP 是否属于保留/内网地址
function isPrivateIP(ip: string): boolean {
  const parts = ip.split('.').map((p) => parseInt(p, 10));
  if (parts.length !== 4 || parts.some((p) => isNaN(p))) return false;
  if (parts[0] === 10) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  if (parts[0] === 127) return true;
  if (parts[0] === 0) return true;
  return false;
}

function detectCDN(ipList: string[], cnameList: string[] = []): { isCdn: boolean; provider: string | null } {
  for (const ip of ipList) {
    for (const rule of CDN_RULES) {
      if (rule.match(ip, cnameList)) {
        return { isCdn: true, provider: rule.name };
      }
    }
  }
  return { isCdn: false, provider: null };
}

// DNS 查询函数集合（带超时保护）
function withTimeout<T>(fn: Promise<T>, ms: number): Promise<T | null> {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve(null), ms);
    fn.then((v) => {
      clearTimeout(t);
      resolve(v);
    }).catch(() => {
      clearTimeout(t);
      resolve(null);
    });
  });
}

async function safeResolve4(host: string): Promise<string[]> {
  try {
    return await dns.promises.resolve4(host);
  } catch {
    return [];
  }
}
async function safeResolve6(host: string): Promise<string[]> {
  try {
    return await dns.promises.resolve6(host);
  } catch {
    return [];
  }
}
async function safeResolveCname(host: string): Promise<string[]> {
  try {
    return await dns.promises.resolveCname(host);
  } catch {
    return [];
  }
}
async function safeResolveNs(host: string): Promise<string[]> {
  try {
    return await dns.promises.resolveNs(host);
  } catch {
    return [];
  }
}
async function safeResolveMx(host: string): Promise<string[]> {
  try {
    const records = await dns.promises.resolveMx(host);
    return records.map((r) => r.exchange);
  } catch {
    return [];
  }
}
async function safeResolveTxt(host: string): Promise<string[]> {
  try {
    const records = await dns.promises.resolveTxt(host);
    return records.map((r) => r.join(''));
  } catch {
    return [];
  }
}

// 带超时的 DNS TXT 查询（用于 DMARC/DKIM 等子查询）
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

// 主入口：对单个域名进行 DNS 记录审计
export async function auditDomainDNS(
  domain: string,
  queryId: string
): Promise<DNSRecordCheck | null> {
  try {
    // 并行发起主要查询（带超时）
    const [aRecs, aaaaRecs, cnameRecs, nsRecs, mxRecs, txtRecs] = await Promise.all([
      withTimeout(safeResolve4(domain), 4000),
      withTimeout(safeResolve6(domain), 4000),
      withTimeout(safeResolveCname(domain), 4000),
      withTimeout(safeResolveNs(domain), 4000),
      withTimeout(safeResolveMx(domain), 4000),
      withTimeout(safeResolveTxt(domain), 4000),
    ]);

    const aList = aRecs || [];
    const aaaaList = aaaaRecs || [];
    const cnameList = cnameRecs || [];
    const nsList = nsRecs || [];
    const mxList = mxRecs || [];
    const txtList = txtRecs || [];

    // CDN 识别
    const allIPs = [...aList, ...aaaaList];
    const cdn = detectCDN(allIPs, cnameList);
    const isCloudflare = cdn.provider === 'Cloudflare' ? 1 : 0;

    // 真实 IP 暴露判断：非 CDN 且至少有一个公网 IP
    const exposesRealIP = (() => {
      if (cdn.isCdn) return 0;
      const publicIPs = aList.filter((ip) => !isPrivateIP(ip));
      return publicIPs.length > 0 ? 1 : 0;
    })();

    // NS 服务商判断
    const nsLower = nsList.map((n) => n.toLowerCase());
    let nsProvider: string | null = null;
    if (nsLower.some((n) => /ns\d*\.dnsimple\.com/.test(n))) nsProvider = 'DNSimple';
    else if (nsLower.some((n) => /cloudflare\.com|ns\d*\.cloudflare/i.test(n))) nsProvider = 'Cloudflare';
    else if (nsLower.some((n) => /dnspod|dns\.v2ex/i.test(n))) nsProvider = 'DNSPod';
    else if (nsLower.some((n) => /alidns|alibaba/i.test(n))) nsProvider = '阿里云 DNS';
    else if (nsLower.some((n) => /ns\d*\.qcloud|dns\.qcloud/i.test(n))) nsProvider = '腾讯云 DNS';
    else if (nsLower.some((n) => /googledomains|google\.com/i.test(n))) nsProvider = 'Google Domains';
    else if (nsLower.some((n) => /amazonaws|awsdns/i.test(n))) nsProvider = 'AWS Route53';
    else if (nsLower.some((n) => /name\.com|namesilo|namecheap/i.test(n))) nsProvider = '第三方 DNS';
    else if (nsLower.length > 0) nsProvider = '自定义 NS';

    // SPF / DMARC 记录提取
    let spf: string | null = null;
    let dmarc: string | null = null;
    for (const txt of txtList) {
      if (txt.toLowerCase().startsWith('v=spf1')) spf = txt;
    }
    // DMARC 位于 _dmarc.<domain> 子域，带超时查询
    const dmarcResult = await safeResolveTxtWithTimeout(`_dmarc.${domain}`, 4000);
    if (dmarcResult && dmarcResult.length > 0) {
      dmarc = dmarcResult[0];
    }

    // DKIM 常见选择器尝试 —— 并行查询，最多 5 个，超时 3 秒/个
    let dkimSelector: string | null = null;
    let dkimPublicKey: string | null = null;
    const commonSelectors = ['default', 'dkim', 'google', 'selector1', 'k1'];
    const dkimResults = await Promise.all(
      commonSelectors.map((sel) =>
        safeResolveTxtWithTimeout(`${sel}._domainkey.${domain}`, 3000)
          .then((txt) => (txt && txt.length > 0 ? { sel, txt: txt[0] } : null))
          .catch(() => null)
      )
    );
    const foundDkim = dkimResults.find((r) => r !== null);
    if (foundDkim) {
      dkimSelector = foundDkim.sel;
      dkimPublicKey = foundDkim.txt;
    }

    return {
      query_id: queryId,
      domain,
      a_records: JSON.stringify(aList),
      aaaa_records: JSON.stringify(aaaaList),
      is_cloudflare: isCloudflare,
      is_cdn: cdn.isCdn ? 1 : 0,
      cdn_provider: cdn.provider,
      exposes_real_ip: exposesRealIP,
      ns_records: JSON.stringify(nsList),
      ns_provider: nsProvider,
      mx_records: JSON.stringify(mxList),
      has_mx: mxList.length > 0 ? 1 : 0,
      txt_spf: spf,
      txt_dmarc: dmarc,
      dkim_selector: dkimSelector,
      dkim_public_key: dkimPublicKey,
      dkim_ok: dkimPublicKey && dkimPublicKey.toLowerCase().includes('v=dkim1') ? 1 : 0,
      checked_at: new Date().toISOString(),
    };
  } catch (error) {
    return {
      query_id: queryId,
      domain,
      error_message: error instanceof Error ? error.message : String(error),
    };
  }
}

// 批量 DNS 审计：主域名 + HTTPS 子域名（最多 10 个，避免对大量子域名重复查 DNS）
export async function batchAuditDNS(
  mainDomain: string,
  subdomains: string[],
  queryId: string
): Promise<DNSRecordCheck[]> {
  // 只对主域名 + HTTPS 子域名做审计，每个域名最多 3 个并行
  const httpsSubs = subdomains.slice(0, 9); // 最多 9 个子域名
  const targets = [mainDomain, ...httpsSubs];
  const results: DNSRecordCheck[] = [];
  const batchSize = 3;
  for (let i = 0; i < targets.length; i += batchSize) {
    const batch = targets.slice(i, i + batchSize);
    const promises = batch.map((d) => auditDomainDNS(d, queryId));
    const batchResults = await Promise.all(promises);
    for (const r of batchResults) {
      if (r) results.push(r);
    }
  }
  return results;
}
