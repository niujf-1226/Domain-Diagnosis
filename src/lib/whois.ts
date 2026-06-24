import net from 'net';
import { WhoisInfo } from './types';

// 按 TLD 映射到对应的 WHOIS 服务器
const WHOIS_SERVERS: Record<string, string> = {
  com: 'whois.verisign-grs.com',
  net: 'whois.verisign-grs.com',
  org: 'whois.pir.org',
  info: 'whois.afilias.net',
  io: 'whois.nic.io',
  co: 'whois.nic.co',
  cn: 'whois.cnnic.cn',
  'com.cn': 'whois.cnnic.cn',
  'net.cn': 'whois.cnnic.cn',
  'org.cn': 'whois.cnnic.cn',
  name: 'whois.nic.name',
  me: 'whois.nic.me',
  cc: 'ccwhois.verisign-grs.com',
  tv: 'tvwhois.verisign-grs.com',
  mobi: 'whois.mobiregistry.net',
  biz: 'whois.biz',
  us: 'whois.nic.us',
  uk: 'whois.nic.uk',
  'co.uk': 'whois.nic.uk',
  'org.uk': 'whois.nic.uk',
  in: 'whois.inregistry.net',
  au: 'whois.audns.net.au',
  jp: 'whois.jprs.jp',
  kr: 'whois.kr',
  fr: 'whois.nic.fr',
  de: 'whois.denic.de',
  ru: 'whois.tcinet.ru',
};

function parseRawWhois(raw: string): Partial<WhoisInfo> {
  const result: Partial<WhoisInfo> = {};
  const lines = raw.split(/\r?\n/);

  // 标准化 key：value 格式
  for (const line of lines) {
    if (!line.includes(':') || line.startsWith('>>>') || line.startsWith('URL')) continue;
    const idx = line.indexOf(':');
    const key = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    if (!value) continue;

    // 注册商名称（需排除 "Registrar WHOIS Server" 这种地址字段）
    if (key.includes('registrar') && key.includes('name')) {
      result.registrar = value;
    } else if (key === 'registrar' && !result.registrar && !value.startsWith('http')) {
      result.registrar = value;
    } else if (key === 'registrar' && !result.registrar) {
      result.registrar = value;
    }
    // 注册人（只保留实际的注册人，避免地址占位）
    if ((key.includes('registrant') && key.includes('name')) && !result.registrant) {
      if (!value.includes('http') && value.length > 3) {
        result.registrant = value;
      }
    }
    // 创建日期（避免把 Registrar 的时间当成创建时间）
    if ((key === 'created' || key.includes('creation date')) && !result.creation_date) {
      result.creation_date = value;
    }
    // 到期日期
    if ((key.includes('expir') || key.includes('registry expiry')) && !result.expiration_date) {
      result.expiration_date = value;
    }
    // 状态
    if (key.includes('domain status') || (key.includes('status') && !result.status && !key.includes('registrar'))) {
      if (value && !value.startsWith('http') && !value.includes('server')) {
        result.status = value.replace(/\s+https?:\/\/.*/, '').split(/\s+/)[0] || value;
      }
    }
    // DNS 服务器（按行累积）
    if (key.includes('name server') || key === 'nserver' || key.startsWith('nameserver')) {
      const ns = (result.name_servers as string[] | undefined) || [];
      ns.push(value.toLowerCase());
      result.name_servers = [...new Set(ns)].slice(0, 12);
    }
  }

  return result;
}

async function sendRawWhoisQuery(domain: string, server: string): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = '';
    let timeout: NodeJS.Timeout | null = null;

    const socket = net.connect(43, server, () => {
      socket.write(`${domain}\r\n`);
    });

    socket.setEncoding('utf-8');

    timeout = setTimeout(() => {
      try { socket.destroy(); } catch {}
      resolve(data);
    }, 15000);

    socket.on('data', (chunk) => {
      data += chunk;
    });

    socket.on('end', () => {
      if (timeout) clearTimeout(timeout);
      resolve(data);
    });

    socket.on('error', (err) => {
      if (timeout) clearTimeout(timeout);
      reject(err);
    });
  });
}

export async function queryWhois(domain: string): Promise<WhoisInfo | null> {
  try {
    const parts = domain.toLowerCase().split('.');
    if (parts.length < 2) return null;

    // 尝试匹配更具体的 TLD（如 co.uk, com.cn）
    let tld = parts.slice(-1)[0];
    let server = WHOIS_SERVERS[tld];

    // 也尝试二级 TLD
    if (parts.length >= 3) {
      const twoPartTld = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
      if (WHOIS_SERVERS[twoPartTld]) {
        server = WHOIS_SERVERS[twoPartTld];
        tld = twoPartTld;
      }
    }

    // 没有匹配的 WHOIS 服务器时，回退到 IANA WHOIS 服务器
    if (!server) {
      server = 'whois.iana.org';
    }

    const raw = await sendRawWhoisQuery(domain, server);

    // 有些 WHOIS 服务器会返回另一个 WHOIS 的引用，解析它
    let parsed = parseRawWhois(raw);

    // 解析结果：若原始 WHOIS 只返回 referral（指向具体注册商 WHOIS），再次查询
    const referralMatch = raw.match(/Registrar WHOIS Server:\s*(.+)/i) || raw.match(/Whois:\s*(.+)/i);
    if (referralMatch && !parsed.registrar && referralMatch[1] && referralMatch[1] !== server) {
      try {
        const secondRaw = await sendRawWhoisQuery(domain, referralMatch[1].trim());
        const secondParsed = parseRawWhois(secondRaw);
        parsed = { ...parsed, ...secondParsed };
      } catch {
        // 忽略，返回已有结果
      }
    }

    // 合并注册状态信息
    if (raw.toLowerCase().includes('no match for') || raw.toLowerCase().includes('not found') || raw.toLowerCase().includes('domain not found')) {
      parsed.status = '未注册';
    }

    // 判断注册商查询失败原因
    let registrar_error: string | undefined;
    if (!parsed.registrar) {
      if (!raw || raw.length < 100) {
        registrar_error = 'WHOIS 服务器无响应';
      } else if (parsed.status === '未注册') {
        registrar_error = '域名未注册';
      } else if (raw.includes('Domain Privacy') || raw.includes('WHOIS Privacy')) {
        registrar_error = '隐私保护，注册商信息被隐藏';
      } else {
        registrar_error = 'WHOIS 数据格式无法解析';
      }
    }

    return {
      query_id: '',
      domain,
      registrar: parsed.registrar || undefined,
      registrar_error,
      registrant: parsed.registrant || undefined,
      name_servers: parsed.name_servers || [],
      creation_date: parsed.creation_date || undefined,
      expiration_date: parsed.expiration_date || undefined,
      status: parsed.status || undefined,
    };
  } catch (error) {
    // 静默失败，让上层决定如何处理
    return null;
  }
}

export function formatWhoisDate(dateStr?: string): string {
  if (!dateStr) return '未知';
  try {
    const date = new Date(dateStr);
    return date.toLocaleString('zh-CN', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return dateStr;
  }
}
