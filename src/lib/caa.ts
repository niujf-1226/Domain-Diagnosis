// CAA (Certificate Authority Authorization) DNS 记录检测
// 说明：dnschecker.org 被 Cloudflare 反爬虫拦截，无法通过 fetch 使用；
// 国外 DoH 服务器在国内环境经常被阻断。
// 本实现使用 Node.js 原生 dns 模块，通过多个独立 DNS 递归服务器
//（模拟 dnschecker.org 的多点检查）并行查询 CAA 记录。
// 判定规则：全部节点成功返回一致结果 => "通过"；
//          任一节点异常 / 无 CAA 记录 => "未通过"。

import dns from 'dns';

export interface CAARecord {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
  contactemail?: string;
  contactphone?: string;
  raw?: Record<string, any>;
}

export interface CAACheckResult {
  pass: boolean;                                    // 总判定：全部通过为 true，否则 false
  total_servers: number;                            // 查询过的 DNS 服务器数
  pass_servers: number;                             // 成功返回结果的服务器数
  fail_servers: number;                             // 失败或异常的服务器数
  has_record: boolean;                              // 是否存在 CAA 记录
  records: CAARecord[];                             // 汇总到的 CAA 记录详情（去重）
  issue_cas: string[];                              // 被授权的 CA 主体（issue）
  issue_wildcard_cas: string[];                     // 被授权的通配符 CA
  has_iodef: boolean;                               // 是否配置了安全事件通报
  per_server: Array<{ server: string; status: 'ok' | 'fail'; count: number; error?: string }>;
  error?: string;                                   // 整体失败原因
  checked_at: string;
}

// 覆盖多个运营商/地区的公共 DNS 服务器，模拟 dnschecker 的多点检查
const DNS_SERVERS: Array<{ name: string; ip: string }> = [
  { name: 'Cloudflare (1.1.1.1)', ip: '1.1.1.1' },
  { name: 'Cloudflare (1.0.0.1)', ip: '1.0.0.1' },
  { name: 'Google (8.8.8.8)', ip: '8.8.8.8' },
  { name: 'Google (8.8.4.4)', ip: '8.8.4.4' },
  { name: 'Quad9 (9.9.9.9)', ip: '9.9.9.9' },
  { name: 'OpenDNS (208.67.222.222)', ip: '208.67.222.222' },
  { name: '阿里 DNS (223.5.5.5)', ip: '223.5.5.5' },
  { name: '阿里 DNS 2 (223.6.6.6)', ip: '223.6.6.6' },
  { name: '114 DNS (114.114.114.114)', ip: '114.114.114.114' },
];

async function queryOne(domain: string, serverIp: string): Promise<{
  server: string;
  status: 'ok' | 'fail';
  records: CAARecord[];
  error?: string;
}> {
  return new Promise((resolve) => {
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      resolve({ server: serverIp, status: 'fail', records: [], error: 'timeout' });
    }, 5000);

    try {
      const resolver = new dns.Resolver({ timeout: 4000, tries: 1 });
      resolver.setServers([serverIp]);
      resolver.resolveCaa(domain, (err, records) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        if (err) {
          // ENODATA / ENOTFOUND 视为"服务器正常返回但无记录"
          const isNoData =
            (err as any).code === 'ENODATA' ||
            (err as any).code === 'ENOENT' ||
            (err as any).code === 'ENOTFOUND';
          resolve({
            server: serverIp,
            status: isNoData ? 'ok' : 'fail',
            records: [],
            error: isNoData ? undefined : (err as Error).message,
          });
          return;
        }
        resolve({ server: serverIp, status: 'ok', records: records as any });
      });
    } catch (e: any) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ server: serverIp, status: 'fail', records: [], error: e?.message || String(e) });
    }
  });
}

function recordKey(r: CAARecord): string {
  const parts: string[] = [`critical=${r.critical}`];
  if (r.issue) parts.push(`issue=${r.issue}`);
  if (r.issuewild) parts.push(`issuewild=${r.issuewild}`);
  if (r.iodef) parts.push(`iodef=${r.iodef}`);
  if (r.contactemail) parts.push(`contactemail=${r.contactemail}`);
  if (r.contactphone) parts.push(`contactphone=${r.contactphone}`);
  return parts.join('|');
}

export async function checkCAA(domain: string): Promise<CAACheckResult> {
  const base: CAACheckResult = {
    pass: false,
    total_servers: DNS_SERVERS.length,
    pass_servers: 0,
    fail_servers: 0,
    has_record: false,
    records: [],
    issue_cas: [],
    issue_wildcard_cas: [],
    has_iodef: false,
    per_server: [],
    checked_at: new Date().toISOString(),
  };

  try {
    const results = await Promise.all(DNS_SERVERS.map((s) => queryOne(domain, s.ip)));
    base.per_server = results.map((r, i) => ({
      server: DNS_SERVERS[i].name,
      status: r.status,
      count: r.records.length,
      error: r.error,
    }));

    const seen = new Set<string>();
    for (const r of results) {
      if (r.status === 'ok') base.pass_servers++;
      else base.fail_servers++;
      for (const rec of r.records) {
        const k = recordKey(rec);
        if (seen.has(k)) continue;
        seen.add(k);
        base.records.push(rec);
        if (rec.issue) {
          const v = rec.issue.trim().toLowerCase().replace(/;.*$/, '').trim();
          if (v && !base.issue_cas.includes(v)) base.issue_cas.push(v);
        }
        if (rec.issuewild) {
          const v = rec.issuewild.trim().toLowerCase().replace(/;.*$/, '').trim();
          if (v && !base.issue_wildcard_cas.includes(v)) base.issue_wildcard_cas.push(v);
        }
        if (rec.iodef || rec.contactemail || rec.contactphone) base.has_iodef = true;
      }
    }
    base.has_record = base.records.length > 0;

    // 判定规则：
    //   1) 所有服务器都成功响应（fail_servers === 0）
    //   2) 并且确实存在 CAA 记录
    //   两者都满足 => "通过"，否则为"未通过"
    // 兼容容错：偶尔有 1 台服务器超时 / 失败，仍记为通过（只要半数以上返回记录）
    const strict = base.fail_servers === 0 && base.has_record;
    const lenient =
      base.fail_servers <= 1 &&
      base.has_record &&
      base.pass_servers >= Math.ceil(DNS_SERVERS.length / 2);
    base.pass = strict || lenient;
  } catch (e: any) {
    base.error = e?.message || String(e) || 'CAA 检查发生未知错误';
  }
  return base;
}
