import https from 'https';
import type { SecurityHeaderCheck } from './types';

// 对单个子域名进行安全响应头检测
export async function checkSecurityHeaders(host: string, queryId: string): Promise<SecurityHeaderCheck | null> {
  return new Promise((resolve) => {
    let resolved = false;
    const timeout = setTimeout(() => {
      if (!resolved) {
        resolved = true;
        resolve(null);
      }
    }, 8000);

    try {
      const req = https.request(
        {
          host,
          port: 443,
          method: 'HEAD',
          path: '/',
          servername: host,
          rejectUnauthorized: false,
          timeout: 8000,
          headers: {
            'User-Agent':
              'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 SecurityAnalyzer/1.0',
          },
        },
        (res) => {
          if (resolved) return;
          const headers = res.headers;

          // —— HSTS
          const hstsRaw = headers['strict-transport-security'];
          const hsts = typeof hstsRaw === 'string' ? hstsRaw : null;
          const hstsOk = (() => {
            if (!hsts) return 0;
            const m = hsts.toLowerCase().match(/max-age\s*=\s*(\d+)/);
            if (!m) return 0;
            return parseInt(m[1], 10) >= 31536000 ? 1 : 0; // 至少一年
          })();

          // —— Content-Security-Policy
          const cspRaw = headers['content-security-policy'] || headers['content-security-policy-report-only'];
          const csp = typeof cspRaw === 'string' ? cspRaw : null;
          const cspOk = csp && csp.trim().length > 0 ? 1 : 0;

          // —— X-Frame-Options
          const xFrameRaw = headers['x-frame-options'];
          const xFrame = typeof xFrameRaw === 'string' ? xFrameRaw : null;
          const xFrameOk = (() => {
            if (!xFrame) return 0;
            const up = xFrame.toUpperCase().trim();
            return up.startsWith('DENY') || up.startsWith('SAMEORIGIN') ? 1 : 0;
          })();

          // —— X-Content-Type-Options
          const xctoRaw = headers['x-content-type-options'];
          const xcto = typeof xctoRaw === 'string' ? xctoRaw : null;
          const xctoOk = xcto && xcto.toLowerCase().includes('nosniff') ? 1 : 0;

          // —— Referrer-Policy
          const refPolRaw = headers['referrer-policy'];
          const refPol = typeof refPolRaw === 'string' ? refPolRaw : null;
          const refPolOk = refPol ? 1 : 0;

          // —— Permissions-Policy
          const ppRaw = headers['permissions-policy'] || headers['feature-policy'];
          const pp = typeof ppRaw === 'string' ? ppRaw : null;
          const ppOk = pp ? 1 : 0;

          // —— Set-Cookie 属性检测
          const cookiesRaw = headers['set-cookie'];
          const cookieList = Array.isArray(cookiesRaw)
            ? cookiesRaw
            : typeof cookiesRaw === 'string'
              ? [cookiesRaw]
              : [];
          let cookieSecure = 0;
          let cookieHttpOnly = 0;
          let cookieSameSite = 0;
          if (cookieList.length > 0) {
            const upper = cookieList.map((c) => c.toLowerCase());
            cookieSecure = upper.some((c) => c.includes('secure')) ? 1 : 0;
            cookieHttpOnly = upper.some((c) => c.includes('httponly')) ? 1 : 0;
            cookieSameSite = upper.some((c) => /samesite\s*=/.test(c)) ? 1 : 0;
          }

          // —— X-XSS-Protection (已废弃但仍有很多站点设置）
          const xssRaw = headers['x-xss-protection'];
          const xXssProtection = typeof xssRaw === 'string' ? xssRaw : null;

          const totalHeadersFound =
            (hsts ? 1 : 0) +
            (csp ? 1 : 0) +
            (xFrame ? 1 : 0) +
            (xcto ? 1 : 0) +
            (refPol ? 1 : 0) +
            (pp ? 1 : 0);

          resolved = true;
          clearTimeout(timeout);

          resolve({
            query_id: queryId,
            subdomain: host,
            hsts,
            hsts_ok: hstsOk,
            csp,
            csp_ok: cspOk,
            x_frame_options: xFrame,
            x_frame_ok: xFrameOk,
            x_content_type_options: xcto,
            x_content_type_ok: xctoOk,
            referrer_policy: refPol,
            referrer_policy_ok: refPolOk,
            permissions_policy: pp,
            permissions_policy_ok: ppOk,
            cookie_secure: cookieSecure,
            cookie_httponly: cookieHttpOnly,
            cookie_samesite: cookieSameSite,
            x_xss_protection: xXssProtection,
            total_headers_found: totalHeadersFound,
            checked_at: new Date().toISOString(),
          });
        }
      );
      req.on('error', () => {
        if (resolved) return;
        resolved = true;
        clearTimeout(timeout);
        resolve(null);
      });
      req.on('timeout', () => {
        if (resolved) return;
        resolved = true;
        clearTimeout(timeout);
        resolve(null);
      });
      req.end();
    } catch {
      if (!resolved) {
        resolved = true;
        clearTimeout(timeout);
        resolve(null);
      }
    }
  });
}

// 批量检测：对发现的所有 HTTPS 子域名进行响应头检测
// 为避免请求堆积，限制并发 <= 5，同时限制最多检测 20 个子域名
export async function batchCheckSecurityHeaders(
  subdomains: string[],
  queryId: string
): Promise<SecurityHeaderCheck[]> {
  const hosts = subdomains.slice(0, 20);
  const results: SecurityHeaderCheck[] = [];
  const batchSize = 5;
  for (let i = 0; i < hosts.length; i += batchSize) {
    const batch = hosts.slice(i, i + batchSize);
    const promises = batch.map((h) => checkSecurityHeaders(h, queryId));
    const batchResults = await Promise.all(promises);
    for (const r of batchResults) {
      if (r) results.push(r);
    }
  }
  return results;
}
