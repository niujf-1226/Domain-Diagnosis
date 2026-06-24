export interface VirusTotalReputation {
  reputation: string;
  malicious: number;
  suspicious: number;
  harmless: number;
  total: number;
  last_check?: string;
  error?: string;
}

// VirusTotal API Key — 优先取运行时环境变量，开发者可配置 VIRUSTOTAL_API_KEY
// 公开端点（不需要 key 时）可返回模拟值，避免影响整体流程
function getApiKey(): string | null {
  try {
    return process.env.VIRUSTOTAL_API_KEY || null;
  } catch {
    return null;
  }
}

function classify(malicious: number, suspicious: number): string {
  if (malicious >= 5) return '恶意';
  if (malicious >= 1 || suspicious >= 3) return '可疑';
  return '安全';
}

// 使用 VirusTotal 官方 API（需要 key）
async function queryVirusTotalOfficial(domain: string): Promise<VirusTotalReputation | null> {
  const apiKey = getApiKey();
  if (!apiKey) return null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);

  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`, {
      headers: { 'x-apikey': apiKey },
      signal: controller.signal,
    });

    if (!res.ok) return null;
    const data = await res.json();
    const stats = data?.data?.attributes?.last_analysis_stats;
    if (!stats) return null;

    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const harmless = Number(stats.harmless || 0);
    const undetected = Number(stats.undetected || 0);
    const total = malicious + suspicious + harmless + undetected;

    return {
      reputation: classify(malicious, suspicious),
      malicious,
      suspicious,
      harmless,
      total,
      last_check: new Date((data.data.attributes.last_modification_date || Date.now() / 1000) * 1000).toISOString(),
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// 公开替代端点：Google Safe Browsing 风格的轻量查询
// 此处实现为回退方案，无 key 时不发起真实请求（避免第三方账号问题）
async function queryPublicFallback(domain: string): Promise<VirusTotalReputation | null> {
  // 无 API key 时仅返回空结果，不做伪数据填充（避免误导用户）
  // 如需接入其它公共接口，可在此处扩展
  void domain;
  return null;
}

export async function queryVirusTotal(domain: string): Promise<VirusTotalReputation | null> {
  try {
    const official = await queryVirusTotalOfficial(domain);
    if (official) return official;

    const fallback = await queryPublicFallback(domain);
    if (fallback) return fallback;

    return {
      reputation: '未检测',
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      total: 0,
      error: '未配置 VirusTotal API Key，可在环境变量 VIRUSTOTAL_API_KEY 中配置',
    };
  } catch {
    return null;
  }
}
