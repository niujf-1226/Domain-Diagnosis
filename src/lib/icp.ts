/**
 * ICP/公安备案查询工具
 *
 * 策略：
 *  1. 主查询：尝试通过站长工具 beian 接口（beian.tencent.com /
 *     icp.chinaz.com 等）查询备案信息。由于这些接口往往需要登录/captcha，
 *     我们仅做"尽力而为"的 JSON/HTML 抓取。
 *  2. 回退抓取：直接 GET https://domain 或 https://www.domain，
 *     从页面 HTML 中解析形如 "京ICP备XXXXXXX号-1"、
 *     "京公网安备 XXXXXXXXXXXXX 号" 的文本模式。
 *  3. 任何一个分支成功即返回结果；否则返回 null。
 *
 * 所有请求均使用固定超时保护整体查询性能。
 */

// --------- 正则：提取 ICP 备案号 ----------
// 允许："京ICP备12345678号"、"沪ICP备12345678号-1"、"粤B2-20201234"（增值电信）
// 以及常见的公安备案 "京公网安备 11010802012345 号"
const ICP_PATTERNS: RegExp[] = [
  /([京沪津渝冀晋辽吉黑苏浙皖闽赣鲁豫鄂湘粤桂琼川贵云滇陕甘宁青新藏蒙宁桂港澳台]{1,2}ICP[备备]?\s*\d{6,10}\s*号(?:-\d+)?)/i,
  /([京沪津渝冀晋辽吉黑苏浙皖闽赣鲁豫鄂湘粤桂琼川贵云滇陕甘宁青新藏蒙宁桂港澳台]{1,2}(?:B2|B1|B)-\d{4,8})/i,
];
const GONGAN_PATTERNS: RegExp[] = [
  /([京沪津渝冀晋辽吉黑苏浙皖闽赣鲁豫鄂湘粤桂琼川贵云滇陕甘宁青新藏蒙宁桂港澳台]{1,2}公网安备\s*\d{6,18}\s*号)/i,
];

// --------- 公共工具：规范化文本 ----------
function normalizeSpaces(s: string): string {
  return s.replace(/[\u3000\u00a0\s]+/g, '').trim();
}

function pickFirstMatch(html: string, patterns: RegExp[]): string | null {
  for (const re of patterns) {
    const m = html.match(re);
    if (m && m[1]) {
      return normalizeSpaces(m[1]);
    }
  }
  return null;
}

// --------- HTTP 请求封装 ----------
interface HttpResponse {
  ok: boolean;
  body: string;
}

async function httpGet(
  url: string,
  options: { timeout?: number; headers?: Record<string, string> } = {}
): Promise<HttpResponse> {
  const timeout = options.timeout ?? 6000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: {
        'User-Agent':
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'zh-CN,zh;q=0.9',
        ...(options.headers ?? {}),
      },
      redirect: 'follow',
      signal: controller.signal,
    });
    const body = await res.text();
    clearTimeout(timer);
    return { ok: res.ok, body };
  } catch {
    clearTimeout(timer);
    return { ok: false, body: '' };
  }
}

// --------- 主方案：站长工具 beian 接口 ----------
/**
 * 通过站长工具/beian 查询 ICP 备案（尽力而为，可能被风控/需登录）
 * 使用公共 JSONP 接口，如：https://icp.chinaz.com/Home/Info?keyword=domain
 */
async function queryFromChinaz(domain: string): Promise<{ icp: string | null; gongan: string | null }> {
  try {
    const resp = await httpGet(`https://icp.chinaz.com/${encodeURIComponent(domain)}`, {
      timeout: 6000,
    });
    if (!resp.ok || !resp.body) return { icp: null, gongan: null };
    const icp = pickFirstMatch(resp.body, ICP_PATTERNS);
    const gongan = pickFirstMatch(resp.body, GONGAN_PATTERNS);
    return { icp, gongan };
  } catch {
    return { icp: null, gongan: null };
  }
}

// 另一个 beian 备用接口（腾讯云 ICP 备案查询，轻量）
async function queryFromTencentBeian(domain: string): Promise<{ icp: string | null; gongan: string | null }> {
  try {
    const resp = await httpGet(`https://beian.miit.gov.cn/#/Integrated/index?domain=${encodeURIComponent(domain)}`, {
      timeout: 5000,
    });
    if (!resp.ok || !resp.body) return { icp: null, gongan: null };
    const icp = pickFirstMatch(resp.body, ICP_PATTERNS);
    const gongan = pickFirstMatch(resp.body, GONGAN_PATTERNS);
    return { icp, gongan };
  } catch {
    return { icp: null, gongan: null };
  }
}

// --------- 回退方案：直接从站点 HTML 抓取备案信息（页脚） ---------
async function scrapeFromSite(domain: string): Promise<{ icp: string | null; gongan: string | null }> {
  const candidates = [
    `https://${domain}`,
    `https://www.${domain}`,
    `http://${domain}`,
  ];
  let icp: string | null = null;
  let gongan: string | null = null;

  for (const url of candidates) {
    try {
      const resp = await httpGet(url, { timeout: 5000 });
      if (!resp.ok || !resp.body) continue;
      // 只需要页脚 2000 字符左右，避免过度匹配
      const tail = resp.body.length > 4000 ? resp.body.slice(resp.body.length - 4000) : resp.body;
      const textFragment = tail
        .replace(/<script[\s\S]*?<\/script>/gi, '')
        .replace(/<style[\s\S]*?<\/style>/gi, '')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/g, ' ');

      if (!icp) icp = pickFirstMatch(textFragment, ICP_PATTERNS);
      if (!gongan) gongan = pickFirstMatch(textFragment, GONGAN_PATTERNS);

      if (icp && gongan) break;
    } catch {
      // 忽略单个失败
    }
  }
  return { icp, gongan };
}

// --------- 统一入口 ----------
export interface ICPResult {
  icp_filing: string | null;
  gongan_beian: string | null;
  source: 'chinaz' | 'beian_miit' | 'site_scrape' | 'none';
}

/**
 * 查询域名的 ICP 备案号与公安备案号（统一入口）。
 * 按顺序：chinaz -> beian.miit -> 页面抓取兜底。
 */
export async function queryICP(domain: string): Promise<ICPResult> {
  if (!domain) return { icp_filing: null, gongan_beian: null, source: 'none' };
  const root = domain.trim().toLowerCase();

  // 1. 站长工具
  try {
    const r1 = await Promise.race([
      queryFromChinaz(root),
      new Promise<{ icp: string | null; gongan: string | null }>((resolve) =>
        setTimeout(() => resolve({ icp: null, gongan: null }), 6500)
      ),
    ]);
    if (r1.icp || r1.gongan) {
      return { icp_filing: r1.icp, gongan_beian: r1.gongan, source: 'chinaz' };
    }
  } catch {
    // 继续下一个分支
  }

  // 2. 工信部 beian (轻量 JSONP / 页面包含)
  try {
    const r2 = await Promise.race([
      queryFromTencentBeian(root),
      new Promise<{ icp: string | null; gongan: string | null }>((resolve) =>
        setTimeout(() => resolve({ icp: null, gongan: null }), 5500)
      ),
    ]);
    if (r2.icp || r2.gongan) {
      return { icp_filing: r2.icp, gongan_beian: r2.gongan, source: 'beian_miit' };
    }
  } catch {
    // 继续
  }

  // 3. 直接抓取站点 HTML（页脚中通常包含备案信息）
  try {
    const r3 = await scrapeFromSite(root);
    if (r3.icp || r3.gongan) {
      return { icp_filing: r3.icp, gongan_beian: r3.gongan, source: 'site_scrape' };
    }
  } catch {
    // ignore
  }

  return { icp_filing: null, gongan_beian: null, source: 'none' };
}

// 辅助：判断是否为中国大陆地区（用于安全建议）
export function isProbablyMainlandChina(ip?: string, region?: string): boolean {
  if (region) {
    if (/中国大陆|中国|北京|上海|广东|深圳|广州|杭州|成都|重庆|江苏|浙江/i.test(region)) {
      return true;
    }
  }
  if (ip) {
    // 常见国内 IP 段启发式匹配（同 report 页 regionMap 的子集）
    if (
      /^1\.|^106\.|^110\.|^111\.|^117\.|^121\.|^122\.|^123\.|^124\.|^125\.|^218\.|^220\.|^221\.|^223\.|^180\.|^202\.|^203\.|^14\.|^27\.|^36\.|^39\.|^42\.|^43\.|^49\.|^58\.|^59\.|^60\.|^61\.|^101\.|^112\.|^113\.|^114\.|^115\.|^116\.|^118\.|^119\.|^120\.|^126\.|^210\.|^211\.|^219\.|^222\./.test(
        ip
      )
    ) {
      return true;
    }
  }
  return false;
}
