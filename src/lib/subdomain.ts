import { lookup } from 'dns/promises';
import { Subdomain } from './types';
import tls from 'tls';
import net from 'net';

const COMMON_PREFIXES = [
  'www', 'mail', 'smtp', 'pop', 'ns1', 'webmail', 'ssh', 'ftp', 'localhost', 'webdisk',
  'ns', 'cdn', 'mail2', 'new', 'mysql', 'old', 'lists', 'forums', 'news', 'vote',
  'blog', 'pop3', 'dev', 'www2', 'admin', 'forum', 'news1', 'secure', 'mra',
  'exchange', 'test', 'ts2', 'ns2', 'email', 'live', 'mobile', 'mx', 'static',
  'docs', 'beta', 'shop', 'sql', 'cdn1', 'www1', 'server', 'mx1',
  'api', 'app', 'm', 'staging', 'prod', 'production',
  'stage', 'demo', 'try', 'support', 'help', 'careers', 'jobs', 'store',
  'status', 'monitor', 'ping', 'health', 'o365', 'outlook', 'autodiscover', 'lync',
  'imap', 'calendar', 'drive', 'files', 'backup', 'vpn',
  'git', 'gitlab', 'github', 'jenkins', 'harbor',
  'k8s', 'kubernetes', 'registry', 'nexus', 'grafana',
  'prometheus', 'kibana', 'elastic', 'elk', 'splunk',
  'assets', 'media', 'upload', 'images', 'img', 'static2',
  'lb', 'loadbalancer', 'proxy', 'nginx', 'apache',
];

const CONCURRENCY = 15;

// ---------------- 服务器环境指纹识别 ----------------
// 基于响应头 Server/X-Powered-By 等综合推断，并尽量提取版本号。
// 支持识别：Nginx、Apache、IIS、Cloudflare、OpenLiteSpeed、Tomcat、Jetty、Node.js、Caddy、Tengine、Envoy 等。

interface ServerFingerprint {
  env: string | null;
  version: string | null;
}

// 正则规则：[匹配正则, 标准化后名称, 可选版本提取分组名]
const SERVER_FINGERPRINT_RULES: Array<{
  test: RegExp;
  name: string;
  versionPattern?: RegExp; // 优先匹配版本
}> = [
  { test: /\bcloudflare\b/i, name: 'Cloudflare', versionPattern: /cloudflare[- ]?([\d.]+)?/i },
  { test: /\btengine\b/i, name: 'Tengine', versionPattern: /tengine\/([\d.]+)/i },
  { test: /\bnginx\b/i, name: 'Nginx', versionPattern: /nginx\/([\d.]+(?:[-\w]*))/i },
  { test: /\bopenresty\b/i, name: 'OpenResty', versionPattern: /openresty\/([\d.]+)/i },
  { test: /\blitespeed\b/i, name: 'LiteSpeed', versionPattern: /litespeed\/([\d.]+)/i },
  { test: /\bopenlitespeed\b/i, name: 'OpenLiteSpeed', versionPattern: /openlitespeed\/([\d.]+)/i },
  { test: /\bapache\b/i, name: 'Apache', versionPattern: /apache\/([\d.]+(?:\s*\([^)]*\))?)/i },
  { test: /\biis\b/i, name: 'IIS', versionPattern: /microsoft-iis\/([\d.]+)|IIS\/([\d.]+)/i },
  { test: /\bcaddy\b/i, name: 'Caddy', versionPattern: /caddy\/([\d.]+)/i },
  { test: /\benvoy\b/i, name: 'Envoy', versionPattern: /envoy\/([\d.]+)/i },
  { test: /\btomcat\b/i, name: 'Tomcat', versionPattern: /apache-coyote\/([\d.]+)|tomcat\/([\d.]+)/i },
  { test: /\bjetty\b/i, name: 'Jetty', versionPattern: /jetty\/([\d.]+)/i },
  { test: /\bnode\.js\b|\bnodejs\b/i, name: 'Node.js', versionPattern: /(?:node\.js|nodejs)\/([\d.]+)/i },
  { test: /\bexpress\b/i, name: 'Express', versionPattern: /express\/([\d.]+)/i },
  { test: /\bvarnish\b/i, name: 'Varnish', versionPattern: /varnish\/([\d.]+)/i },
  { test: /\bhaproxy\b/i, name: 'HAProxy', versionPattern: /haproxy\/([\d.]+)/i },
  { test: /\bfastly\b/i, name: 'Fastly', versionPattern: /fastly\/([\d.]+)/i },
  { test: /\bgunicorn\b/i, name: 'Gunicorn', versionPattern: /gunicorn\/([\d.]+)/i },
  { test: /\buwsgi\b/i, name: 'uWSGI', versionPattern: /uwsgi\/([\d.]+)/i },
  { test: /\bpython\b/i, name: 'Python', versionPattern: /python\/([\d.]+)/i },
  { test: /\bphp\b/i, name: 'PHP', versionPattern: /php\/([\d.]+)/i },
  { test: /\bwebrick\b/i, name: 'WEBrick', versionPattern: /webrick\/([\d.]+)/i },
  { test: /\bwerkzeug\b/i, name: 'Werkzeug', versionPattern: /werkzeug\/([\d.]+)/i },
  { test: /\bgo\s*-?http/i, name: 'Go net/http', versionPattern: /go-http\/([\d.]+)/i },
];

function extractVersion(headerValue: string, versionPattern?: RegExp): string | null {
  if (!versionPattern) {
    // 尝试从形如 Foo/1.2.3 的通用模式
    const m = headerValue.match(/\/([\d.]+(?:[-\w]*))/);
    return m ? m[1] : null;
  }
  const m = headerValue.match(versionPattern);
  return m ? (m[1] || m[2] || null) : null;
}

function extractServerFromHeaders(headers: Headers): ServerFingerprint {
  // 优先读 Server
  const serverRaw = headers.get('server') || headers.get('Server') || '';
  const poweredBy = headers.get('x-powered-by') || headers.get('X-Powered-By') || '';
  const via = headers.get('via') || headers.get('Via') || '';

  // 组合起来判断（顺序：Server → X-Powered-By → Via）
  const combined = [serverRaw, poweredBy, via].filter(Boolean).join(' ');

  // 先检测 Server 头
  if (serverRaw) {
    for (const rule of SERVER_FINGERPRINT_RULES) {
      if (rule.test.test(serverRaw)) {
        return {
          env: rule.name,
          version: extractVersion(serverRaw, rule.versionPattern) || extractVersion(serverRaw),
        };
      }
    }
  }

  // 再检测 X-Powered-By
  if (poweredBy) {
    for (const rule of SERVER_FINGERPRINT_RULES) {
      if (rule.test.test(poweredBy)) {
        return {
          env: rule.name,
          version: extractVersion(poweredBy, rule.versionPattern) || extractVersion(poweredBy),
        };
      }
    }
  }

  // 再检测 Via（通常出现于代理/CDN）
  if (via) {
    if (/cloudflare/i.test(via)) return { env: 'Cloudflare', version: null };
    if (/fastly/i.test(via)) return { env: 'Fastly', version: null };
  }

  // 结合响应头中其它关键字的兜底
  if (combined) {
    for (const rule of SERVER_FINGERPRINT_RULES) {
      if (rule.test.test(combined)) {
        return {
          env: rule.name,
          version: extractVersion(combined, rule.versionPattern) || extractVersion(combined),
        };
      }
    }
  }

  // 非标准：若存在 server 但未能识别，返回"其它"并保留原始字符串
  if (serverRaw) {
    return { env: serverRaw.trim().length <= 32 ? serverRaw.trim() : '其它 Web Server', version: null };
  }

  return { env: null, version: null };
}

// 探测：对 host 发起 HTTPS 请求，读取响应头判断服务器环境
async function detectServerEnv(host: string): Promise<ServerFingerprint> {
  try {
    // 使用 Response Headers 的方式，避免真正拉取页面
    const controller = new AbortController();
    const signal = controller.signal;
    let resp: Response;
    try {
      resp = await fetch(`https://${host}`, {
        method: 'GET',
        signal: AbortSignal.timeout(4000),
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        mode: 'no-cors' as any,
        redirect: 'manual',
        headers: {
          // 明确指定 User-Agent 以便被识别为友好探测
          'User-Agent': 'Mozilla/5.0 (compatible; CertScan/1.0)',
          Accept: '*/*',
        },
      });
    } catch {
      // 尝试 http（无 TLS 但仍可读头）
      resp = await fetch(`http://${host}`, {
        method: 'GET',
        signal: AbortSignal.timeout(3000),
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        mode: 'no-cors' as any,
        redirect: 'manual',
        headers: { 'User-Agent': 'Mozilla/5.0 (compatible; CertScan/1.0)', Accept: '*/*' },
      });
    }

    if (resp && resp.headers) {
      return extractServerFromHeaders(resp.headers);
    }
    // 即使是 opaque 响应（no-cors），headers 仍可能被过滤，但 Server 等头会被屏蔽；
    // 所以这里我们尝试直接用 tls 连接拿到 HTTP 响应头：
    return { env: null, version: null };
  } catch {
    return { env: null, version: null };
  }
}

// 检测 SSLv3 是否支持
function checkSSLv3(host: string): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    const timeout = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
        resolve(false);
      }
    }, 3000);

    socket.connect(443, host, () => {
      // 构建 SSLv3 ClientHello
      // Record: ContentType(1) + Version(2) + Length(2) + Payload
      // Handshake: Type(1) + Length(3) + ClientVersion(2) + Random(32) + SessionID(1+N) + CipherSuitesLen(2) + CipherSuites + CompressionMethodsLen(1) + CompressionMethods
      const random = Buffer.alloc(32);
      random.fill(0x00);

      const cipherSuites = Buffer.from([
        0x00, 0x39, 0xc0, 0x14, 0xc0, 0x13, // DHE-RSA-AES256-SHA / ECDHE-RSA-AES256-SHA / ECDHE-RSA-AES128-SHA
        0x00, 0x35, 0x00, 0x2f, 0x00, 0x0a, 0x00, 0x16, 0x00, 0x13, // AES256-SHA / AES128-SHA / DES-CBC3-SHA / RC4-SHA / RC4-MD5
      ]);
      const cipherSuitesLen = Buffer.alloc(2);
      cipherSuitesLen.writeUInt16BE(cipherSuites.length, 0);

      const compression = Buffer.from([0x01, 0x00]); // 1 种压缩方法: null
      const sessionIdLen = Buffer.from([0x00]);

      const handshakeBody = Buffer.concat([
        Buffer.from([0x03, 0x00]), // Client 声明的版本: SSL 3.0
        random,
        sessionIdLen,
        cipherSuitesLen,
        cipherSuites,
        compression, // 包含 length + methods
      ]);

      const handshakeLenBuf = Buffer.alloc(3);
      handshakeLenBuf[0] = (handshakeBody.length >> 16) & 0xff;
      handshakeLenBuf[1] = (handshakeBody.length >> 8) & 0xff;
      handshakeLenBuf[2] = handshakeBody.length & 0xff;

      const handshake = Buffer.concat([
        Buffer.from([0x01]), // ClientHello
        handshakeLenBuf,
        handshakeBody,
      ]);

      const recordLen = Buffer.alloc(2);
      recordLen.writeUInt16BE(handshake.length, 0);

      const record = Buffer.concat([
        Buffer.from([0x16]), // ContentType = Handshake
        Buffer.from([0x03, 0x00]), // 声明版本 = SSL 3.0
        recordLen,
        handshake,
      ]);

      socket.write(record);

      socket.once('data', (data) => {
        if (!settled) {
          settled = true;
          clearTimeout(timeout);
          socket.destroy();
          // 判断规则:
          // - 收到 0x16 (Handshake) 且版本 == 0x0300 -> 真正支持 SSLv3
          // - 收到 0x16 但版本更高 -> 服务器降级回复了更高协议 (算不支持 SSLv3)
          // - 收到 0x15 (Alert) -> 服务器拒绝了 SSLv3
          // - 其他情况 -> 不支持
          if (data.length >= 5 && data[0] === 0x16 && data[1] === 0x03 && data[2] === 0x00) {
            resolve(true);
          } else {
            resolve(false);
          }
        }
      });
    });

    socket.on('error', () => {
      if (!settled) {
        settled = true;
        clearTimeout(timeout);
        socket.destroy();
        resolve(false);
      }
    });

    socket.on('timeout', () => {
      if (!settled) {
        settled = true;
        socket.destroy();
        resolve(false);
      }
    });
  });
}

// 检查某个 TLS 版本是否被支持
function checkTLSVersion(host: string, version: 'TLSv1' | 'TLSv1.1' | 'TLSv1.2' | 'TLSv1.3'): Promise<boolean> {
  return new Promise((resolve) => {
    try {
      const socket = tls.connect(
        {
          host,
          port: 443,
          servername: host,
          rejectUnauthorized: false,
          minVersion: version,
          maxVersion: version,
          timeout: 2500,
        },
        () => {
          socket.end();
          socket.destroy();
          resolve(true);
        }
      );
      socket.on('error', () => {
        socket.destroy();
        resolve(false);
      });
      socket.on('timeout', () => {
        socket.destroy();
        resolve(false);
      });
    } catch {
      resolve(false);
    }
  });
}

// 同时检查 HTTPS 和各 TLS 版本
async function checkHTTPSAndTLSVersions(host: string): Promise<{
  has_https: boolean;
  sslv3: boolean;
  tls_1_0: boolean;
  tls_1_1: boolean;
  tls_1_2: boolean;
  tls_1_3: boolean;
}> {
  // 并行检查所有版本
  const [sslv3, v12, v13, v10, v11] = await Promise.all([
    checkSSLv3(host),
    checkTLSVersion(host, 'TLSv1.2'),
    checkTLSVersion(host, 'TLSv1.3'),
    checkTLSVersion(host, 'TLSv1'),
    checkTLSVersion(host, 'TLSv1.1'),
  ]);

  return {
    has_https: v10 || v11 || v12 || v13,
    sslv3,
    tls_1_0: v10,
    tls_1_1: v11,
    tls_1_2: v12,
    tls_1_3: v13,
  };
}

// 检查响应时间（毫秒）
async function checkResponseTime(host: string): Promise<number> {
  const start = Date.now();
  try {
    await fetch(`https://${host}`, { 
      signal: AbortSignal.timeout(5000),
      mode: 'no-cors'
    });
  } catch {
    // 超时或失败也计算时间
  }
  return Date.now() - start;
}

async function checkSubdomain(prefix: string, baseDomain: string): Promise<Subdomain | null> {
  const subdomain = `${prefix}.${baseDomain}`;
  try {
    const results = await lookup(subdomain, { family: 4 });
    if (results.address) {
      const tlsInfo = await checkHTTPSAndTLSVersions(subdomain);
      const responseTime = tlsInfo.has_https ? await checkResponseTime(subdomain) : undefined;
      // 对支持 HTTP/HTTPS 的主机探测服务器环境（不阻塞超时）
      let serverEnv: string | undefined;
      let serverVersion: string | undefined;
      try {
        const fp = await Promise.race([
          detectServerEnv(subdomain),
          new Promise<{ env: string | null; version: string | null }>((resolve) =>
            setTimeout(() => resolve({ env: null, version: null }), 4000)
          ),
        ]);
        if (fp.env) serverEnv = fp.env;
        if (fp.version) serverVersion = fp.version;
      } catch {
        // 忽略失败
      }
      return {
        query_id: '',
        subdomain,
        has_https: tlsInfo.has_https,
        ip_address: results.address,
        response_time: responseTime,
        sslv3: tlsInfo.sslv3,
        tls_1_0: tlsInfo.tls_1_0,
        tls_1_1: tlsInfo.tls_1_1,
        tls_1_2: tlsInfo.tls_1_2,
        tls_1_3: tlsInfo.tls_1_3,
        server_env: serverEnv,
        server_version: serverVersion,
      };
    }
  } catch {
    // DNS查询失败
  }
  return null;
}

export async function bruteforceSubdomains(domain: string): Promise<Subdomain[]> {
  const results: Subdomain[] = [];

  for (let i = 0; i < COMMON_PREFIXES.length; i += CONCURRENCY) {
    const batch = COMMON_PREFIXES.slice(i, i + CONCURRENCY);
    const promises = batch.map((prefix) => checkSubdomain(prefix, domain));
    const batchResults = await Promise.all(promises);

    for (const result of batchResults) {
      if (result) {
        results.push(result);
      }
    }
  }

  return results;
}

export async function checkMainDomain(domain: string): Promise<Subdomain | null> {
  try {
    const results = await lookup(domain, { family: 4 });
    if (results.address) {
      const tlsInfo = await checkHTTPSAndTLSVersions(domain);
      const responseTime = tlsInfo.has_https ? await checkResponseTime(domain) : undefined;
      let serverEnv: string | undefined;
      let serverVersion: string | undefined;
      try {
        const fp = await Promise.race([
          detectServerEnv(domain),
          new Promise<{ env: string | null; version: string | null }>((resolve) =>
            setTimeout(() => resolve({ env: null, version: null }), 4000)
          ),
        ]);
        if (fp.env) serverEnv = fp.env;
        if (fp.version) serverVersion = fp.version;
      } catch {
        // 忽略
      }
      return {
        query_id: '',
        subdomain: domain,
        has_https: tlsInfo.has_https,
        ip_address: results.address,
        response_time: responseTime,
        tls_1_0: tlsInfo.tls_1_0,
        tls_1_1: tlsInfo.tls_1_1,
        tls_1_2: tlsInfo.tls_1_2,
        tls_1_3: tlsInfo.tls_1_3,
        server_env: serverEnv,
        server_version: serverVersion,
      };
    }
  } catch {
    // DNS查询失败
  }
  return null;
}
