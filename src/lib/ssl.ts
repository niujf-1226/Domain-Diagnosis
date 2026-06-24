import { SSLCertificate } from './types';
import tls from 'tls';
import { lookup } from 'dns/promises';

// 探测指定域名对 TLS 各版本的支持
export async function checkTLSVersions(host: string): Promise<{
  tls_1_0: boolean;
  tls_1_1: boolean;
  tls_1_2: boolean;
  tls_1_3: boolean;
}> {
  const versions: Array<['tls_1_0' | 'tls_1_1' | 'tls_1_2' | 'tls_1_3', 'TLSv1' | 'TLSv1.1' | 'TLSv1.2' | 'TLSv1.3']> = [
    ['tls_1_0', 'TLSv1'],
    ['tls_1_1', 'TLSv1.1'],
    ['tls_1_2', 'TLSv1.2'],
    ['tls_1_3', 'TLSv1.3'],
  ];

  const results: Record<string, boolean> = {};

  for (const [key, version] of versions) {
    try {
      const supported = await new Promise<boolean>((resolve) => {
        let done = false;
        const timeout = setTimeout(() => {
          done = true;
          resolve(false);
        }, 3000);

        try {
          const socket = tls.connect(
            {
              host,
              port: 443,
              servername: host,
              rejectUnauthorized: false,
              minVersion: version,
              maxVersion: version,
            },
            () => {
              if (done) return;
              done = true;
              clearTimeout(timeout);
              socket.destroy();
              resolve(true);
            }
          );
          socket.on('error', () => {
            if (done) return;
            done = true;
            clearTimeout(timeout);
            resolve(false);
          });
        } catch {
          if (!done) {
            done = true;
            clearTimeout(timeout);
            resolve(false);
          }
        }
      });
      results[key] = supported;
    } catch {
      results[key] = false;
    }
  }

  return {
    tls_1_0: results.tls_1_0 || false,
    tls_1_1: results.tls_1_1 || false,
    tls_1_2: results.tls_1_2 || false,
    tls_1_3: results.tls_1_3 || false,
  };
}

function extractCertInfo(subjectOrIssuer: any): { cn?: string; o?: string; displayName: string } {
  if (!subjectOrIssuer) return { displayName: '' };
  if (typeof subjectOrIssuer === 'object') {
    const keys = Object.keys(subjectOrIssuer);
    const cnKey = keys.find((k) => k.toUpperCase() === 'CN');
    const oKey = keys.find((k) => k.toUpperCase() === 'O');
    const cn = cnKey ? subjectOrIssuer[cnKey] : undefined;
    const o = oKey ? subjectOrIssuer[oKey] : undefined;
    const displayName = cn ? (o && !cn.includes(o) ? `${cn} (${o})` : cn) : o || '';
    return { cn, o, displayName };
  }
  if (typeof subjectOrIssuer === 'string') {
    const cnMatch = subjectOrIssuer.match(/CN=([^,\n]+)/);
    const oMatch = subjectOrIssuer.match(/O=([^,\n]+)/);
    const cn = cnMatch ? cnMatch[1].trim() : undefined;
    const o = oMatch ? oMatch[1].trim() : undefined;
    const displayName = cn ? (o && !cn.includes(o) ? `${cn} (${o})` : cn) : o || subjectOrIssuer;
    return { cn, o, displayName };
  }
  return { displayName: '' };
}

function analyzeBrandAndType(issuerCN: string, issuerO: string): {
  brand?: string;
  certificate_type: 'DV' | 'OV' | 'EV';
  isGM: boolean;
  algorithm: 'RSA' | 'ECDSA' | 'SM2';
} {
  const combined = `${issuerCN || ''} ${issuerO || ''}`.toLowerCase();
  const isGM =
    combined.includes('sm2') ||
    combined.includes('gmssl') ||
    combined.includes('cfca') ||
    combined.includes('shenzhen') ||
    combined.includes('wosign') ||
    combined.includes('guomi') ||
    combined.includes('1.2.156');

  let brand: string | undefined;
  if (combined.includes('xin net') || combined.includes('xinnet')) brand = 'XinNet 新网';
  else if (combined.includes('digicert')) brand = 'DigiCert';
  else if (combined.includes('globalsign')) brand = 'GlobalSign';
  else if (combined.includes('sectigo') || combined.includes('comodo')) brand = 'Sectigo';
  else if (combined.includes("let's encrypt") || combined.includes('letsencrypt') || issuerCN === 'R3' || issuerCN === 'E1') brand = "Let's Encrypt";
  else if (combined.includes('cloudflare')) brand = 'Cloudflare';
  else if (combined.includes('amazon')) brand = 'AWS';
  else if (combined.includes('google')) brand = 'Google';
  else if (combined.includes('ssltrus') || combined.includes('racent')) brand = 'sslTrus 锐安信';
  else if (combined.includes('cfca') || combined.includes('china financial')) brand = 'CFCA';
  else if (combined.includes('shenzhen') || combined.includes('szca')) brand = '深圳CA';
  else if (combined.includes('wosign')) brand = 'WoSign';
  else if (combined.includes('cnnic')) brand = 'CNNIC';
  else if (combined.includes('geotrust')) brand = 'GeoTrust';
  else if (combined.includes('thawte')) brand = 'Thawte';
  else if (combined.includes('certum')) brand = 'Certum';
  else if (combined.includes('symantec')) brand = 'Symantec';

  let certificate_type: 'DV' | 'OV' | 'EV' = 'DV';
  const cnLower = (issuerCN || '').toLowerCase();
  if (cnLower.includes('extended') || cnLower.includes('ev ') || cnLower.includes(' ev')) {
    certificate_type = 'EV';
  } else if (cnLower.includes('organization') || cnLower.includes('ov ') || cnLower.includes(' ov')) {
    certificate_type = 'OV';
  }

  const algorithm: 'RSA' | 'ECDSA' | 'SM2' = isGM ? 'SM2' : 'RSA';
  return { brand, certificate_type, isGM, algorithm };
}

export async function getSSLInfo(host: string, port: number = 443): Promise<SSLCertificate | null> {
  return new Promise((resolve) => {
    let resolved = false;
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: 5000 });
    const cleanup = (result: SSLCertificate | null) => {
      if (resolved) return;
      resolved = true;
      try { socket.end(); socket.destroy(); } catch { /* ignore */ }
      resolve(result);
    };
    const timeoutHandle = setTimeout(() => cleanup(null), 5000);

    socket.on('secureConnect', () => {
      clearTimeout(timeoutHandle);
      try {
        const cert = socket.getPeerCertificate(true);
        if (!cert || Object.keys(cert).length === 0) { cleanup(null); return; }

        const sans: string[] = [];
        if (cert.subjectaltname) {
          const matches = cert.subjectaltname.match(/DNS:([^\s,]+)/g);
          if (matches) matches.forEach((m) => sans.push(m.replace('DNS:', '').trim()));
        }

        const subjectInfo = extractCertInfo(cert.subject);
        const issuerInfo = extractCertInfo(cert.issuer);
        const analysis = analyzeBrandAndType(issuerInfo.cn || '', issuerInfo.o || '');
        const isExpired = cert.valid_to ? new Date(cert.valid_to) < new Date() : false;

        // —— 证书链完整性：检查 cert.subject 与 issuer 是否匹配，判断自签名
        const subjectCN = subjectInfo.cn || '';
        const issuerCN = issuerInfo.cn || '';
        const selfSigned = subjectCN === issuerCN && subjectCN.length > 0;

        // —— 密钥长度检测（从 cert.pubkey 或 cert.bits 提取，兼容 Node 版本差异）
        let keySize: number | undefined;
        try {
          const anyCert = cert as any;
          if (typeof anyCert.bits === 'number') keySize = anyCert.bits;
          else if (anyCert.pubkey && typeof anyCert.pubkey.asymmetricKeySize === 'number') {
            keySize = anyCert.pubkey.asymmetricKeySize;
          } else if (anyCert.modulus) {
            // modulus 是 hex 字符串，字节数 * 8 近似密钥长度
            const hex = String(anyCert.modulus).replace(/[:\s]/g, '');
            const bits = Math.floor((hex.length * 4) / 10) * 8;
            keySize = bits;
          }
        } catch {
          // ignore
        }

        // —— 签名算法
        const sigAlg = (cert as any).sigalgOid || (cert as any).signatureAlgorithm || null;
        let sigAlgName = '';
        if (sigAlg) {
          const s = String(sigAlg).toLowerCase();
          if (s.includes('sha256')) sigAlgName = 'sha256WithRSAEncryption';
          else if (s.includes('sha384')) sigAlgName = 'sha384WithRSAEncryption';
          else if (s.includes('sha512')) sigAlgName = 'sha512WithRSAEncryption';
          else if (s.includes('sha1')) sigAlgName = 'sha1WithRSAEncryption';
          else if (s.includes('sm3')) sigAlgName = 'sm3WithSM2Encryption';
          else if (s.includes('ecdsa')) sigAlgName = 'ecdsa';
          else if (s.includes('1.2.840.113549')) sigAlgName = 'sha256WithRSAEncryption';
          else sigAlgName = String(sigAlg);
        } else {
          sigAlgName = analysis.isGM ? 'sm3WithSM2Encryption' : 'sha256WithRSAEncryption';
        }

        // —— 证书链：Node 提供了 cert.issuerCertificate 用于追溯链
        let chainComplete = 0;
        try {
          const anyCert = cert as any;
          if (anyCert.issuerCertificate && Object.keys(anyCert.issuerCertificate).length > 0) {
            // 至少有一个中间 CA 或根 CA
            chainComplete = 1;
          }
        } catch {
          // ignore
        }

        // —— 证书有效期时长判断：是否超过 398 天（主流浏览器新规）
        let validTooLong = 0;
        if (cert.valid_from && cert.valid_to) {
          try {
            const from = new Date(cert.valid_from);
            const to = new Date(cert.valid_to);
            const days = Math.floor((to.getTime() - from.getTime()) / (1000 * 60 * 60 * 24));
            if (days > 398) validTooLong = 1;
          } catch {
            // ignore
          }
        }

        // —— 实际协商的密码套件（Node.js 提供 socket.getCipher()）
        let cipherSuite: string | undefined;
        try {
          const cipher = socket.getCipher();
          if (cipher && cipher.name) {
            cipherSuite = cipher.name;
          }
        } catch {
          // ignore
        }

        // —— 弱密码套件检测
        let weakCipherFound = 0;
        if (cipherSuite) {
          const cs = cipherSuite.toUpperCase();
          const weakPatterns = ['RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'IDEA', 'MD5', 'AES-CBC', 'CAMELLIA'];
          for (const w of weakPatterns) {
            if (cs.includes(w)) {
              weakCipherFound = 1;
              break;
            }
          }
        }

        // —— 前向保密支持（ECDHE/DHE）
        let forwardSecrecy = 0;
        if (cipherSuite) {
          const cs = cipherSuite.toUpperCase();
          if (cs.includes('ECDHE') || cs.includes('DHE') || cs.includes('TLS_AES') || cs.includes('TLS_CHACHA')) {
            forwardSecrecy = 1;
          }
        }

        cleanup({
          query_id: '',
          subdomain: host,
          ip_address: undefined,
          source: 'direct',
          brand: analysis.brand,
          encryption_algorithm: analysis.algorithm,
          certificate_type: analysis.certificate_type,
          domain_type: sans.some((s) => s.startsWith('*.')) ? 'wildcard' : sans.length > 1 ? 'multi' : 'single',
          expiration_date: cert.valid_to,
          organization_name: subjectInfo.o || '',
          issuer: issuerInfo.displayName,
          serial_number: cert.serialNumber,
          subject_alternative_names: sans.length > 0 ? sans : undefined,
          created_at: cert.valid_from,
          is_expired: isExpired,
          is_gm_cert: analysis.isGM,
          key_size: keySize,
          signature_algorithm: sigAlgName,
          has_forward_secrecy: forwardSecrecy,
          weak_cipher_found: weakCipherFound,
          cipher_suites: cipherSuite,
          chain_complete: chainComplete,
          chain_trusted: 0,
          self_signed: selfSigned ? 1 : 0,
          cert_valid_too_long: validTooLong,
        });
      } catch {
        cleanup(null);
      }
    });
    socket.on('error', () => cleanup(null));
    socket.on('timeout', () => cleanup(null));
  });
}

export async function getIPFromDomain(domain: string): Promise<string | null> {
  try {
    const results = await lookup(domain, { family: 4 });
    return results.address;
  } catch {
    return null;
  }
}

export async function checkHTTPS(domain: string): Promise<{ hasHTTPS: boolean; ip?: string; cert?: SSLCertificate }> {
  try {
    const ip = await getIPFromDomain(domain);
    if (!ip) return { hasHTTPS: false };
    const cert = await getSSLInfo(domain);
    return { hasHTTPS: !!cert, ip, cert: cert || undefined };
  } catch {
    return { hasHTTPS: false };
  }
}
