import axios from 'axios';
import { SSLCertificate } from './types';

interface CTLogEntry {
  issuer_ca_id?: number;
  issuer_name?: string;
  name_value?: string;
  not_before?: string;
  not_after?: string;
  serial_number?: string;
  subject_name?: string;
  subject_alt_names?: string[];
}

interface CTLogResponse {
  results?: CTLogEntry[];
}

/** 解析 DN (Distinguished Name) 字符串，如 "C=CN, O=Xin Net Technology Corp., CN=XinNet DV TLS CA" */
function parseDN(dn: string): { cn?: string; o?: string; raw: string } {
  if (!dn) return { raw: dn || '' };
  const fields: Record<string, string> = {};

  // 处理包含引号的字段，如 O="Company, Inc."
  let buffer = '';
  let inQuote = false;
  const segments: string[] = [];

  for (let i = 0; i < dn.length; i++) {
    const ch = dn[i];
    if (ch === '"') {
      inQuote = !inQuote;
      buffer += ch;
      continue;
    }
    if (ch === ',' && !inQuote) {
      segments.push(buffer.trim());
      buffer = '';
    } else {
      buffer += ch;
    }
  }
  if (buffer.trim()) segments.push(buffer.trim());

  for (const seg of segments) {
    const eqIdx = seg.indexOf('=');
    if (eqIdx > 0) {
      const key = seg.substring(0, eqIdx).trim().toUpperCase();
      let value = seg.substring(eqIdx + 1).trim();
      // 去掉外围的引号
      if (value.startsWith('"') && value.endsWith('"')) {
        value = value.substring(1, value.length - 1);
      }
      fields[key] = value;
    }
  }

  return {
    cn: fields.CN,
    o: fields.O,
    raw: dn,
  };
}

/** 从 issuer DN 中识别品牌和证书类型 */
function analyzeIssuer(dn: string): {
  brand?: string;
  certificate_type: 'DV' | 'OV' | 'EV';
  isGM: boolean;
  displayName: string;
  organization: string;
} {
  const { cn, o, raw } = parseDN(dn);
  const lowerRaw = (raw || '').toLowerCase();
  const lowerCN = (cn || '').toLowerCase();
  const lowerO = (o || '').toLowerCase();

  // 国密识别
  const isGM =
    lowerRaw.includes('sm2') ||
    lowerRaw.includes('1.2.156') ||
    lowerRaw.includes('gmssl') ||
    lowerRaw.includes('cfca') ||
    lowerRaw.includes('shenzhen') ||
    lowerRaw.includes('wosign') ||
    lowerRaw.includes('guomi') ||
    lowerCN.includes('sm2') ||
    lowerO.includes('国密') ||
    lowerO.includes('xin net');

  // 品牌识别（基于 CN 和 O 的组合）
  let brand: string | undefined;
  const haystack = `${cn || ''} ${o || ''} ${raw}`;

  if (lowerO.includes('xin net') || lowerCN.includes('xinnet')) {
    brand = 'XinNet 新网';
  } else if (lowerRaw.includes('digicert')) {
    brand = 'DigiCert';
  } else if (lowerRaw.includes('globalsign')) {
    brand = 'GlobalSign';
  } else if (lowerRaw.includes('sectigo') || lowerRaw.includes('comodo')) {
    brand = 'Sectigo';
  } else if (lowerRaw.includes("let's encrypt") || lowerRaw.includes('letsencrypt') || lowerCN === 'r3' || lowerCN === 'e1') {
    brand = "Let's Encrypt";
  } else if (lowerRaw.includes('cloudflare')) {
    brand = 'Cloudflare';
  } else if (lowerRaw.includes('amazon')) {
    brand = 'AWS';
  } else if (lowerRaw.includes('google')) {
    brand = 'Google';
  } else if (lowerRaw.includes('ssltrus') || lowerRaw.includes('racent')) {
    brand = 'sslTrus 锐安信';
  } else if (lowerRaw.includes('cfca') || lowerRaw.includes('china financial')) {
    brand = 'CFCA';
  } else if (lowerRaw.includes('shenzhen') || lowerRaw.includes('szca')) {
    brand = '深圳CA';
  } else if (lowerRaw.includes('wosign')) {
    brand = 'WoSign';
  } else if (lowerRaw.includes('cnnic')) {
    brand = 'CNNIC';
  } else if (lowerRaw.includes('geotrust')) {
    brand = 'GeoTrust';
  } else if (lowerRaw.includes('thawte')) {
    brand = 'Thawte';
  } else if (lowerRaw.includes('certum')) {
    brand = 'Certum';
  } else if (lowerRaw.includes('symantec')) {
    brand = 'Symantec';
  } else if (lowerRaw.includes('verisign')) {
    brand = 'VeriSign';
  }

  // 证书类型识别（基于 DN 中的关键字）
  let certificate_type: 'DV' | 'OV' | 'EV' = 'DV';
  if (lowerCN.includes('extended') || lowerCN.includes('ev ') || lowerCN.includes(' ev')) {
    certificate_type = 'EV';
  } else if (lowerCN.includes('organization') || lowerCN.includes('ov ') || lowerCN.includes(' ov')) {
    certificate_type = 'OV';
  }

  // 显示名称：CN (O)
  const organization = o || cn || '';
  const displayName = cn ? (o && !cn.includes(o) ? `${cn} (${o})` : cn) : raw;

  return {
    brand,
    certificate_type,
    isGM,
    displayName,
    organization,
  };
}

// crt.sh - 主CT日志源
async function queryCrtSH(domain: string): Promise<SSLCertificate[]> {
  const certificates: SSLCertificate[] = [];
  try {
    const encodedDomain = encodeURIComponent(`%.${domain}`);
    const response = await axios.get<CTLogEntry[]>(
      `https://crt.sh/?q=${encodedDomain}&output=json`,
      {
        timeout: 30000,
      }
    );

    if (response.data && Array.isArray(response.data)) {
      for (const entry of response.data) {
        const sans: string[] = [];
        if (entry.name_value) {
          sans.push(...entry.name_value.split('\n').filter((d) => d.trim()));
        }

        const cleanDomains = [...new Set(sans.filter((d) => d && !/^\d+\.\d+\.\d+\.\d+$/.test(d)))];
        if (cleanDomains.length === 0) continue;

        const isExpired = entry.not_after ? new Date(entry.not_after) < new Date() : false;
        const issuerInfo = analyzeIssuer(entry.issuer_name || '');

        // 判断加密算法 — CT日志没有直接返回算法，默认RSA
        const encryption_algorithm: 'RSA' | 'ECDSA' | 'SM2' = issuerInfo.isGM ? 'SM2' : 'RSA';

        for (const certDomain of cleanDomains) {
          let domain_type: 'single' | 'wildcard' | 'multi' = 'single';
          if (certDomain.startsWith('*.')) domain_type = 'wildcard';
          else if (cleanDomains.length > 1) domain_type = 'multi';

          certificates.push({
            query_id: '',
            subdomain: certDomain,
            source: 'ctlog',
            brand: issuerInfo.brand,
            encryption_algorithm,
            certificate_type: issuerInfo.certificate_type,
            domain_type,
            expiration_date: entry.not_after,
            organization_name: issuerInfo.organization,
            issuer: issuerInfo.displayName,
            serial_number: entry.serial_number,
            subject_alternative_names: cleanDomains.length > 1 ? cleanDomains : undefined,
            created_at: entry.not_before,
            is_expired: isExpired,
            is_gm_cert: issuerInfo.isGM,
          });
        }
      }
    }
  } catch {
    // 出错返回空
  }
  return certificates;
}

// 锐安信 CT 日志
async function queryRacent(domain: string): Promise<SSLCertificate[]> {
  const certificates: SSLCertificate[] = [];
  try {
    const response = await axios.get(
      `https://api.racent.com/ctlog/api/v1/ct/query`,
      {
        params: { domain: `*.${domain}` },
        timeout: 15000,
      }
    );

    let dataArray: Array<Record<string, unknown>> = [];
    if (Array.isArray(response.data)) {
      dataArray = response.data as Array<Record<string, unknown>>;
    } else if (response.data && Array.isArray(response.data.data)) {
      dataArray = response.data.data as Array<Record<string, unknown>>;
    } else if (response.data && response.data.results && Array.isArray(response.data.results)) {
      dataArray = response.data.results as Array<Record<string, unknown>>;
    }

    for (const entry of dataArray) {
      const sans: string[] = [];
      const nameValue = entry.name_value as string | undefined;
      if (nameValue) {
        sans.push(...nameValue.split('\n').filter((d) => d.trim()));
      }

      const cleanDomains = [...new Set(sans.filter((d) => d && !/^\d+\.\d+\.\d+\.\d+$/.test(d)))];
      if (cleanDomains.length === 0) continue;

      const notAfter = entry.not_after as string | undefined;
      const isExpired = notAfter ? new Date(notAfter) < new Date() : false;
      const issuerInfo = analyzeIssuer((entry.issuer_name as string) || '');

      for (const certDomain of cleanDomains) {
        certificates.push({
          query_id: '',
          subdomain: certDomain,
          source: 'ctlog',
          brand: issuerInfo.brand,
          encryption_algorithm: issuerInfo.isGM ? 'SM2' : 'RSA',
          certificate_type: issuerInfo.certificate_type,
          domain_type: cleanDomains.some((d) => d.startsWith('*.'))
            ? 'wildcard'
            : cleanDomains.length > 1
              ? 'multi'
              : 'single',
          expiration_date: notAfter,
          organization_name: issuerInfo.organization,
          issuer: issuerInfo.displayName,
          serial_number: entry.serial_number as string | undefined,
          subject_alternative_names: cleanDomains.length > 1 ? cleanDomains : undefined,
          created_at: entry.not_before as string | undefined,
          is_expired: isExpired,
          is_gm_cert: issuerInfo.isGM,
        });
      }
    }
  } catch {
    // 出错返回空
  }
  return certificates;
}

// 主查询入口
export async function queryCTLogs(domain: string): Promise<SSLCertificate[]> {
  const results: SSLCertificate[] = [];

  try {
    const [crtResults, racentResults] = await Promise.allSettled([
      queryCrtSH(domain),
      queryRacent(domain),
    ]);

    if (crtResults.status === 'fulfilled') {
      for (const cert of crtResults.value) {
        results.push(cert);
      }
    }

    if (racentResults.status === 'fulfilled') {
      for (const cert of racentResults.value) {
        results.push(cert);
      }
    }

    // 去重：serial_number + subdomain 作为唯一键
    const uniqueCerts = new Map<string, SSLCertificate>();
    for (const cert of results) {
      const key = `${cert.serial_number || ''}-${cert.subdomain}`;
      if (!key || !uniqueCerts.has(key)) {
        uniqueCerts.set(key, cert);
      } else {
        const existing = uniqueCerts.get(key);
        if (!existing?.brand && cert.brand) {
          uniqueCerts.set(key, cert);
        }
      }
    }

    return Array.from(uniqueCerts.values());
  } catch (error) {
    console.error('CT logs query error:', error);
    return results;
  }
}
