import db from './db';
import { queryWhois } from './whois';
import { bruteforceSubdomains, checkMainDomain } from './subdomain';
import { getSSLInfo } from './ssl';
import { queryCTLogs } from './ctlogs';
import { searchCompany } from './company';
import { generateSecurityAdvice } from './security-advice';
import { queryICP } from './icp';
import { queryVirusTotal } from './virustotal';
import { checkCAA } from './caa';
import { batchCheckSecurityHeaders } from './security-headers';
import { batchAuditDNS } from './dns-audit';
import { analyzeEmailSecurity } from './mailsec';
import type {
  StepKey,
  SSLCertificate,
  Subdomain,
  SecurityHeaderCheck,
  DNSRecordCheck,
  EmailSecurityCheck,
} from './types';

// 进度更新函数
function updateProgress(
  queryId: string,
  step: StepKey,
  status: 'processing' | 'completed' | 'failed' | 'skipped',
  message?: string,
  itemsFound?: number
) {
  db.prepare(`
    UPDATE query_progress 
    SET status = ?, message = ?, items_found = ?, updated_at = datetime('now')
    WHERE query_id = ? AND step = ?
  `).run(status, message || null, itemsFound || 0, queryId, step);
}

// 步骤1: WHOIS查询 + VirusTotal 域名信誉 + CAA 记录检查
export async function stepWhois(queryId: string, domain: string): Promise<boolean> {
  updateProgress(queryId, 'whois', 'processing', '正在查询WHOIS信息、域名信誉与CAA记录...', 0);

  try {
    const whoisPromise = queryWhois(domain);
    const vtPromise = queryVirusTotal(domain);
    const caaPromise = checkCAA(domain);

    // 并行等待
    const [whois, vt, caa] = await Promise.all([
      whoisPromise,
      vtPromise.catch(() => null),
      caaPromise.catch(() => null),
    ]);

    if (whois) {
      db.prepare(`
        INSERT INTO whois_info (query_id, domain, registrar, registrar_error, registrant, name_servers, creation_date, expiration_date, status, 备案信息, vt_reputation, vt_malicious, vt_suspicious, vt_harmless, vt_total, vt_last_check, caa_pass, caa_has_record, caa_total_servers, caa_pass_servers, caa_fail_servers, caa_issue_cas, caa_issue_wildcard_cas, caa_has_iodef, caa_checked_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        queryId,
        whois.domain,
        whois.registrar || null,
        whois.registrar_error || null,
        whois.registrant || null,
        JSON.stringify(whois.name_servers || []),
        whois.creation_date || null,
        whois.expiration_date || null,
        whois.status || null,
        whois['备案信息'] || null,
        vt?.reputation || null,
        vt?.malicious ?? null,
        vt?.suspicious ?? null,
        vt?.harmless ?? null,
        vt?.total ?? null,
        vt?.last_check || null,
        caa?.pass ? 1 : 0,
        caa?.has_record ? 1 : 0,
        caa?.total_servers ?? 0,
        caa?.pass_servers ?? 0,
        caa?.fail_servers ?? 0,
        caa?.issue_cas?.length ? JSON.stringify(caa.issue_cas) : null,
        caa?.issue_wildcard_cas?.length ? JSON.stringify(caa.issue_wildcard_cas) : null,
        caa?.has_iodef ? 1 : 0,
        caa?.checked_at || null,
      );
      updateProgress(queryId, 'whois', 'completed', 'WHOIS信息、域名信誉与CAA记录已获取', 1);
      return true;
    }
    updateProgress(queryId, 'whois', 'failed', '未查询到WHOIS信息', 0);
    return false;
  } catch (error) {
    const msg = error instanceof Error ? error.message : '查询失败';
    updateProgress(queryId, 'whois', 'failed', msg, 0);
    return false;
  }
}

// 步骤2: 子域名爆破
export async function stepSubdomains(queryId: string, domain: string): Promise<Subdomain[]> {
  updateProgress(queryId, 'subdomains', 'processing', '正在扫描子域名...', 0);

  try {
    const found: Subdomain[] = [];

    // 检查主域名
    const mainDomain = await checkMainDomain(domain);
    if (mainDomain) {
      mainDomain.query_id = queryId;
      found.push(mainDomain);
    }

    // 子域名爆破
    const subdomains = await bruteforceSubdomains(domain);
    for (const sd of subdomains) {
      sd.query_id = queryId;
      found.push(sd);
    }

    // 保存子域名
    for (const sd of found) {
      db.prepare(`
        INSERT INTO subdomains (query_id, subdomain, has_https, ip_address, response_time, sslv3, tls_1_0, tls_1_1, tls_1_2, tls_1_3, server_env, server_version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        queryId,
        sd.subdomain,
        sd.has_https ? 1 : 0,
        sd.ip_address || null,
        sd.response_time || null,
        sd.sslv3 ? 1 : 0,
        sd.tls_1_0 ? 1 : 0,
        sd.tls_1_1 ? 1 : 0,
        sd.tls_1_2 ? 1 : 0,
        sd.tls_1_3 ? 1 : 0,
        sd.server_env || null,
        sd.server_version || null,
      );
    }

    updateProgress(
      queryId,
      'subdomains',
      'completed',
      `发现 ${found.length} 个子域名`,
      found.length
    );
    return found;
  } catch (error) {
    const msg = error instanceof Error ? error.message : '查询失败';
    updateProgress(queryId, 'subdomains', 'failed', msg, 0);
    return [];
  }
}

// 步骤3: SSL证书查询（对所有子域名）
export async function stepSSL(queryId: string, subdomains: Subdomain[], ip?: string, input?: string): Promise<SSLCertificate[]> {
  updateProgress(queryId, 'ssl', 'processing', '正在查询SSL证书信息...', 0);

  try {
    const certificates: SSLCertificate[] = [];

    // 对域名：检查所有发现的子域名
    if (subdomains.length > 0) {
      const allDomains = [...new Set(subdomains.map((s) => s.subdomain))];
      // 限制最多检查20个域名，避免超时
      const toCheck = allDomains.slice(0, 20);
      for (const domain of toCheck) {
        const cert = await getSSLInfo(domain);
        if (cert) {
          cert.query_id = queryId;
          certificates.push(cert);
        }
      }
    } else if (ip) {
      // IP地址直接查询
      const cert = await getSSLInfo(ip);
      if (cert) {
        cert.query_id = queryId;
        certificates.push(cert);
      }
    } else if (input) {
      const cert = await getSSLInfo(input);
      if (cert) {
        cert.query_id = queryId;
        certificates.push(cert);
      }
    }

    // 保存SSL证书
    for (const cert of certificates) {
      db.prepare(`
        INSERT INTO ssl_certificates (query_id, subdomain, ip_address, source, brand, encryption_algorithm, certificate_type, domain_type, expiration_date, organization_name, issuer, serial_number, subject_alternative_names, created_at, is_expired, is_gm_cert, key_size, signature_algorithm, has_forward_secrecy, weak_cipher_found, cipher_suites, chain_complete, chain_trusted, self_signed, cert_valid_too_long)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        queryId,
        cert.subdomain,
        cert.ip_address || null,
        cert.source,
        cert.brand || null,
        cert.encryption_algorithm || null,
        cert.certificate_type || null,
        cert.domain_type || null,
        cert.expiration_date || null,
        cert.organization_name || null,
        cert.issuer || null,
        cert.serial_number || null,
        JSON.stringify(cert.subject_alternative_names || []),
        cert.created_at || null,
        cert.is_expired ? 1 : 0,
        cert.is_gm_cert ? 1 : 0,
        cert.key_size ?? null,
        cert.signature_algorithm || null,
        cert.has_forward_secrecy ?? 0,
        cert.weak_cipher_found ?? 0,
        cert.cipher_suites || null,
        cert.chain_complete ?? 0,
        cert.chain_trusted ?? 0,
        cert.self_signed ?? 0,
        cert.cert_valid_too_long ?? 0
      );
    }

    updateProgress(
      queryId,
      'ssl',
      'completed',
      `查询到 ${certificates.length} 张证书`,
      certificates.length
    );
    return certificates;
  } catch (error) {
    const msg = error instanceof Error ? error.message : '查询失败';
    updateProgress(queryId, 'ssl', 'failed', msg, 0);
    return [];
  }
}

// 步骤4: CT日志扫描
export async function stepCTLogs(queryId: string, domain: string): Promise<SSLCertificate[]> {
  updateProgress(queryId, 'ctlogs', 'processing', '正在扫描证书透明度日志...', 0);

  try {
    const ctCerts = await queryCTLogs(domain);
    const savedCerts: SSLCertificate[] = [];

    // 获取现有证书的serial_number用于去重
    const existingSerials = new Set<string>();
    const existing = db.prepare(`
      SELECT serial_number FROM ssl_certificates WHERE query_id = ? AND source = 'direct'
    `).all(queryId) as { serial_number?: string }[];
    existing.forEach((e) => {
      if (e.serial_number) existingSerials.add(e.serial_number);
    });

    for (const cert of ctCerts) {
      // 去重：如果已存在同序列号+子域名的证书，则跳过
      if (cert.serial_number && existingSerials.has(cert.serial_number)) continue;

      cert.query_id = queryId;
      savedCerts.push(cert);

      db.prepare(`
        INSERT INTO ssl_certificates (query_id, subdomain, ip_address, source, brand, encryption_algorithm, certificate_type, domain_type, expiration_date, organization_name, issuer, serial_number, subject_alternative_names, created_at, is_expired, is_gm_cert)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        queryId,
        cert.subdomain,
        cert.ip_address || null,
        'ctlog',
        cert.brand || null,
        cert.encryption_algorithm || null,
        cert.certificate_type || null,
        cert.domain_type || null,
        cert.expiration_date || null,
        cert.organization_name || null,
        cert.issuer || null,
        cert.serial_number || null,
        JSON.stringify(cert.subject_alternative_names || []),
        cert.created_at || null,
        cert.is_expired ? 1 : 0,
        cert.is_gm_cert ? 1 : 0
      );
    }

    updateProgress(
      queryId,
      'ctlogs',
      'completed',
      `扫描到 ${savedCerts.length} 条证书记录`,
      savedCerts.length
    );
    return savedCerts;
  } catch (error) {
    const msg = error instanceof Error ? error.message : '查询失败';
    updateProgress(queryId, 'ctlogs', 'failed', msg, 0);
    return [];
  }
}

// 步骤5: 企业工商信息 + ICP备案
export async function stepCompany(
  queryId: string,
  certificates: SSLCertificate[],
  domain?: string
): Promise<{ companyInserted: boolean; icp?: { filing: string | null; gongan: string | null } }> {
  updateProgress(queryId, 'company', 'processing', '正在查询企业工商信息与备案信息...', 0);

  let icpFiling: string | null = null;
  let gonganFiling: string | null = null;

  try {
    // 优先对域名进行 ICP 备案查询（并行发起，后面再 await）
    const icpPromise = domain
      ? queryICP(domain)
      : Promise.resolve({ icp_filing: null, gongan_beian: null, source: 'none' as const });

    // 从证书中提取组织名称
    const orgNames = new Set<string>();
    for (const cert of certificates) {
      if (
        cert.organization_name &&
        cert.organization_name.length > 2 &&
        !cert.organization_name.includes('localhost') &&
        !cert.organization_name.includes('Internal') &&
        !cert.organization_name.startsWith('CN=')
      ) {
        orgNames.add(cert.organization_name);
      }
    }

    let companyInserted = false;
    for (const orgName of orgNames) {
      const company = await searchCompany(orgName);
      if (company) {
        db.prepare(`
          INSERT INTO companies (query_id, name, source, unified_social_credit_code, legal_person, registered_capital, establishment_date, business_status, address, icp_filing, gongan_beian, crm_synced)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          queryId,
          company.name || orgName,
          company.source,
          company.unified_social_credit_code || null,
          company.legal_person || null,
          company.registered_capital || null,
          company.establishment_date || null,
          company.business_status || null,
          company.address || null,
          null, // 先占位 icp_filing
          null, // 先占位 gongan_beian
          company.crm_synced ? 1 : 0
        );
        companyInserted = true;
        break;
      }
    }

    // 等待 ICP 查询完成（带超时保护）
    const t = setTimeout(() => {
      // 占位：避免 icpPromise 无限挂起
    }, 12000);
    try {
      const icpResult = await Promise.race([
        icpPromise,
        new Promise<{ icp_filing: string | null; gongan_beian: string | null; source: string }>((resolve) =>
          setTimeout(() => resolve({ icp_filing: null, gongan_beian: null, source: 'none' }), 12000)
        ),
      ]);
      icpFiling = icpResult.icp_filing;
      gonganFiling = icpResult.gongan_beian;
    } catch {
      // ignore
    } finally {
      clearTimeout(t);
    }

    // 若有域名，单独再为 companies 表更新 ICP 字段
    if ((icpFiling || gonganFiling) && companyInserted) {
      try {
        db.prepare(
          `UPDATE companies SET icp_filing = ?, gongan_beian = ? WHERE query_id = ? AND id = (SELECT MAX(id) FROM companies WHERE query_id = ?)`
        ).run(icpFiling, gonganFiling, queryId, queryId);
      } catch {
        // 忽略更新失败
      }
    } else if ((icpFiling || gonganFiling) && !companyInserted) {
      // 虽然没查到企业信息，但查到备案；在 companies 中插入一条仅含 icp 字段
      try {
        db.prepare(`
          INSERT INTO companies (query_id, name, source, unified_social_credit_code, legal_person, registered_capital, establishment_date, business_status, address, icp_filing, gongan_beian, crm_synced)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          queryId,
          null,
          'qcc',
          null,
          null,
          null,
          null,
          null,
          null,
          icpFiling,
          gonganFiling,
          0
        );
        companyInserted = true;
      } catch {
        // ignore
      }
    }

    if (companyInserted) {
      updateProgress(queryId, 'company', 'completed', '企业工商信息/备案信息已获取', 1);
    } else {
      updateProgress(queryId, 'company', 'failed', '未找到相关企业信息或备案信息', 0);
    }
    return {
      companyInserted,
      icp: { filing: icpFiling, gongan: gonganFiling },
    };
  } catch (error) {
    const msg = error instanceof Error ? error.message : '查询失败';
    updateProgress(queryId, 'company', 'failed', msg, 0);
    return { companyInserted: false, icp: { filing: icpFiling, gongan: gonganFiling } };
  }
}

// 步骤6: 安全建议
export async function stepSecurityAdvice(
  queryId: string,
  domain: string,
  subdomains: Subdomain[],
  certificates: SSLCertificate[]
): Promise<number> {
  updateProgress(queryId, 'advice', 'processing', '正在生成安全优化建议...', 0);

  try {
    // 从数据库加载whois信息（包含新增的 CAA/域名信誉字段）
    const whoisRow = db.prepare('SELECT * FROM whois_info WHERE query_id = ?').get(queryId) as
      | {
          domain: string;
          name_servers?: string;
          registrar?: string;
          registrar_error?: string;
          registrant?: string;
          creation_date?: string;
          expiration_date?: string;
          status?: string;
          vt_reputation?: string;
          vt_malicious?: number;
          vt_suspicious?: number;
          vt_harmless?: number;
          vt_total?: number;
          vt_last_check?: string;
          caa_pass?: number;
          caa_has_record?: number;
          caa_total_servers?: number;
          caa_pass_servers?: number;
          caa_fail_servers?: number;
          caa_issue_cas?: string;
          caa_issue_wildcard_cas?: string;
          caa_has_iodef?: number;
          caa_checked_at?: string;
        }
      | undefined;

    const whois = {
      query_id: queryId,
      domain: whoisRow?.domain || '',
      registrar: whoisRow?.registrar,
      registrar_error: whoisRow?.registrar_error,
      registrant: whoisRow?.registrant,
      name_servers: whoisRow?.name_servers ? JSON.parse(whoisRow.name_servers) : [],
      creation_date: whoisRow?.creation_date,
      expiration_date: whoisRow?.expiration_date,
      status: whoisRow?.status,
      vt_reputation: whoisRow?.vt_reputation,
      vt_malicious: whoisRow?.vt_malicious,
      vt_suspicious: whoisRow?.vt_suspicious,
      vt_harmless: whoisRow?.vt_harmless,
      vt_total: whoisRow?.vt_total,
      vt_last_check: whoisRow?.vt_last_check,
      caa_pass: whoisRow?.caa_pass,
      caa_has_record: whoisRow?.caa_has_record,
      caa_total_servers: whoisRow?.caa_total_servers,
      caa_pass_servers: whoisRow?.caa_pass_servers,
      caa_fail_servers: whoisRow?.caa_fail_servers,
      caa_issue_cas: whoisRow?.caa_issue_cas,
      caa_issue_wildcard_cas: whoisRow?.caa_issue_wildcard_cas,
      caa_has_iodef: whoisRow?.caa_has_iodef,
      caa_checked_at: whoisRow?.caa_checked_at,
    };

    // —— 新增：从数据库加载新模块数据用于分析
    // HTTP 安全响应头
    const headersRow = db
      .prepare('SELECT * FROM security_header_checks WHERE query_id = ?')
      .all(queryId) as SecurityHeaderCheck[];

    // DNS 记录审计
    const dnsRows = db
      .prepare('SELECT * FROM dns_record_checks WHERE query_id = ?')
      .all(queryId) as DNSRecordCheck[];

    // 邮件安全（SPF/DMARC）
    const mailRow = db
      .prepare('SELECT * FROM email_security_checks WHERE query_id = ? LIMIT 1')
      .get(queryId) as EmailSecurityCheck | undefined;

    // 企业工商信息（用于行业分析和备案判断）
    const companyRow = db
      .prepare('SELECT * FROM companies WHERE query_id = ? LIMIT 1')
      .get(queryId) as
      | {
          name?: string;
          source?: string;
          unified_social_credit_code?: string;
          legal_person?: string;
          registered_capital?: string;
          establishment_date?: string;
          business_status?: string;
          address?: string;
          industry_code?: string;
          industry?: string;
          region?: string;
          website?: string;
          icp_filing?: string;
          gongan_beian?: string;
          phone?: string;
          email?: string;
          crm_synced?: number;
        }
      | undefined;

    const advice = generateSecurityAdvice({
      query_id: queryId,
      domain,
      certificates,
      subdomains,
      whois,
      companyName: companyRow?.name,
      companyIndustry: companyRow?.industry,
      icp_filing: companyRow?.icp_filing,
      gongan_beian: companyRow?.gongan_beian,
      // 新增：直接传 VirusTotal/CAA 数据
      vt_reputation: whoisRow?.vt_reputation,
      vt_malicious: whoisRow?.vt_malicious,
      vt_suspicious: whoisRow?.vt_suspicious,
      vt_harmless: whoisRow?.vt_harmless,
      vt_total: whoisRow?.vt_total,
      vt_last_check: whoisRow?.vt_last_check,
      caa_pass: whoisRow?.caa_pass,
      caa_has_record: whoisRow?.caa_has_record,
      caa_total_servers: whoisRow?.caa_total_servers,
      caa_pass_servers: whoisRow?.caa_pass_servers,
      caa_fail_servers: whoisRow?.caa_fail_servers,
      caa_issue_cas: whoisRow?.caa_issue_cas,
      caa_issue_wildcard_cas: whoisRow?.caa_issue_wildcard_cas,
      caa_has_iodef: whoisRow?.caa_has_iodef,
      caa_checked_at: whoisRow?.caa_checked_at,
      // 新增：HTTP 安全响应头检测数据
      security_headers: headersRow.map((h) => ({
        subdomain: h.subdomain,
        hsts: h.hsts,
        hsts_ok: h.hsts_ok ?? 0,
        csp: h.csp,
        csp_ok: h.csp_ok ?? 0,
        x_frame_options: h.x_frame_options,
        x_frame_ok: h.x_frame_ok ?? 0,
        x_content_type_options: h.x_content_type_options,
        x_content_type_ok: h.x_content_type_ok ?? 0,
        referrer_policy: h.referrer_policy,
        referrer_policy_ok: h.referrer_policy_ok ?? 0,
        permissions_policy: h.permissions_policy,
        permissions_policy_ok: h.permissions_policy_ok ?? 0,
        cookie_secure: h.cookie_secure ?? 0,
        cookie_httponly: h.cookie_httponly ?? 0,
        cookie_samesite: h.cookie_samesite ?? 0,
        total_headers_found: h.total_headers_found ?? 0,
        checked_at: h.checked_at,
      })),
      // 新增：DNS 记录审计数据
      dns_audit: dnsRows.map((d) => ({
        domain: d.domain,
        a_records: d.a_records,
        is_cloudflare: d.is_cloudflare ?? 0,
        is_cdn: d.is_cdn ?? 0,
        cdn_provider: d.cdn_provider,
        exposes_real_ip: d.exposes_real_ip ?? 0,
        ns_records: d.ns_records,
        ns_provider: d.ns_provider,
        has_mx: d.has_mx ?? 0,
        txt_spf: d.txt_spf,
        txt_dmarc: d.txt_dmarc,
        dkim_selector: d.dkim_selector,
        dkim_public_key: d.dkim_public_key,
        dkim_ok: d.dkim_ok ?? 0,
        error_message: d.error_message,
        checked_at: d.checked_at,
      })),
      // 新增：邮件安全（SPF/DMARC）
      mail_sec: mailRow
        ? {
            has_spf: mailRow.has_spf ?? 0,
            spf_record: mailRow.spf_record,
            spf_policy: mailRow.spf_policy,
            spf_include_count: mailRow.spf_include_count,
            spf_dns_lookups: mailRow.spf_dns_lookups,
            has_dmarc: mailRow.has_dmarc ?? 0,
            dmarc_record: mailRow.dmarc_record,
            dmarc_policy: mailRow.dmarc_policy,
            dmarc_percent: mailRow.dmarc_percent,
            dmarc_has_report: mailRow.dmarc_has_report ?? 0,
            has_dkim_candidates: mailRow.has_dkim_candidates ?? 0,
            dkim_selector_test: mailRow.dkim_selector_test,
            domain: mailRow.domain,
            checked_at: mailRow.checked_at,
          }
        : undefined,
    });

    for (const a of advice) {
      db.prepare(`
        INSERT INTO security_advice (query_id, category, title, content, priority)
        VALUES (?, ?, ?, ?, ?)
      `).run(queryId, a.category, a.title, a.content, a.priority);
    }

    updateProgress(queryId, 'advice', 'completed', `生成 ${advice.length} 条安全建议`, advice.length);
    return advice.length;
  } catch (error) {
    const msg = error instanceof Error ? error.message : '查询失败';
    updateProgress(queryId, 'advice', 'failed', msg, 0);
    return 0;
  }
}

// 新增步骤7: HTTP 安全响应头检测
export async function stepSecurityHeaders(
  queryId: string,
  subdomains: Subdomain[]
): Promise<SecurityHeaderCheck[]> {
  updateProgress(queryId, 'security_headers', 'processing', '正在检测HTTP安全响应头...', 0);

  try {
    // 取前20个有HTTPS的子域名做检测
    const httpsSubdomains = subdomains.filter((s) => s.has_https).map((s) => s.subdomain);
    const results = await batchCheckSecurityHeaders(httpsSubdomains, queryId);

    for (const h of results) {
      db.prepare(`
        INSERT INTO security_header_checks (
          query_id, subdomain, hsts, hsts_ok, csp, csp_ok, x_frame_options, x_frame_ok,
          x_content_type_options, x_content_type_ok, referrer_policy, referrer_policy_ok,
          permissions_policy, permissions_policy_ok, cookie_secure, cookie_httponly,
          cookie_samesite, x_xss_protection, total_headers_found, checked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        queryId,
        h.subdomain,
        h.hsts || null,
        h.hsts_ok ?? 0,
        h.csp || null,
        h.csp_ok ?? 0,
        h.x_frame_options || null,
        h.x_frame_ok ?? 0,
        h.x_content_type_options || null,
        h.x_content_type_ok ?? 0,
        h.referrer_policy || null,
        h.referrer_policy_ok ?? 0,
        h.permissions_policy || null,
        h.permissions_policy_ok ?? 0,
        h.cookie_secure ?? 0,
        h.cookie_httponly ?? 0,
        h.cookie_samesite ?? 0,
        h.x_xss_protection || null,
        h.total_headers_found,
        h.checked_at || null
      );
    }

    updateProgress(
      queryId,
      'security_headers',
      'completed',
      `已检测 ${results.length} 个HTTPS子域名的安全响应头`,
      results.length
    );
    return results;
  } catch (error) {
    const msg = error instanceof Error ? error.message : '检测失败';
    updateProgress(queryId, 'security_headers', 'failed', msg, 0);
    return [];
  }
}

// 新增步骤8: DNS 记录审计
export async function stepDNSAudit(
  queryId: string,
  mainDomain: string,
  subdomains: Subdomain[]
): Promise<DNSRecordCheck[]> {
  updateProgress(queryId, 'dns_audit', 'processing', '正在审计DNS记录...', 0);

  try {
    const sdStrings = subdomains.map((s) => s.subdomain);
    const results = await batchAuditDNS(mainDomain, sdStrings, queryId);

    for (const d of results) {
      db.prepare(`
        INSERT INTO dns_record_checks (
          query_id, domain, a_records, aaaa_records, is_cloudflare, is_cdn, cdn_provider,
          exposes_real_ip, ns_records, ns_provider, mx_records, has_mx, txt_spf, txt_dmarc,
          dkim_selector, dkim_public_key, dkim_ok, error_message, checked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        queryId,
        d.domain,
        d.a_records || null,
        d.aaaa_records || null,
        d.is_cloudflare ?? 0,
        d.is_cdn ?? 0,
        d.cdn_provider || null,
        d.exposes_real_ip ?? 0,
        d.ns_records || null,
        d.ns_provider || null,
        d.mx_records || null,
        d.has_mx ?? 0,
        d.txt_spf || null,
        d.txt_dmarc || null,
        d.dkim_selector || null,
        d.dkim_public_key || null,
        d.dkim_ok ?? 0,
        d.error_message || null,
        d.checked_at || null
      );
    }

    updateProgress(
      queryId,
      'dns_audit',
      'completed',
      `已审计 ${results.length} 个DNS记录`,
      results.length
    );
    return results;
  } catch (error) {
    const msg = error instanceof Error ? error.message : '检测失败';
    updateProgress(queryId, 'dns_audit', 'failed', msg, 0);
    return [];
  }
}

// 新增步骤9: 邮件安全（SPF/DMARC/DKIM）
export async function stepMailSecurity(
  queryId: string,
  domain: string
): Promise<EmailSecurityCheck | null> {
  updateProgress(queryId, 'mailsec', 'processing', '正在检测邮件安全配置（SPF/DMARC）...', 0);

  try {
    const result = await analyzeEmailSecurity(domain, queryId);
    if (result) {
      db.prepare(`
        INSERT INTO email_security_checks (
          query_id, domain, has_spf, spf_record, spf_policy, spf_include_count, spf_dns_lookups,
          has_dmarc, dmarc_record, dmarc_policy, dmarc_percent, dmarc_has_report,
          has_dkim_candidates, dkim_selector_test, error_message, checked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        queryId,
        result.domain,
        result.has_spf ?? 0,
        result.spf_record || null,
        result.spf_policy || null,
        result.spf_include_count ?? 0,
        result.spf_dns_lookups ?? 0,
        result.has_dmarc ?? 0,
        result.dmarc_record || null,
        result.dmarc_policy || null,
        result.dmarc_percent ?? 0,
        result.dmarc_has_report ?? 0,
        result.has_dkim_candidates ?? 0,
        result.dkim_selector_test || null,
        result.error_message || null,
        result.checked_at || null
      );
      updateProgress(queryId, 'mailsec', 'completed', '邮件安全配置检测完成', 1);
    } else {
      updateProgress(queryId, 'mailsec', 'failed', '邮件安全配置检测失败', 0);
    }
    return result;
  } catch (error) {
    const msg = error instanceof Error ? error.message : '检测失败';
    updateProgress(queryId, 'mailsec', 'failed', msg, 0);
    return null;
  }
}

// 主处理函数：分步处理查询
export async function processQuery(queryId: string, input: string, inputType: 'domain' | 'ip') {
  // 设置初始进度
  const steps: StepKey[] = inputType === 'domain'
    ? ['whois', 'subdomains', 'ssl', 'ctlogs', 'company', 'security_headers', 'dns_audit', 'mailsec', 'advice']
    : ['ssl', 'security_headers', 'company', 'advice'];

  // 初始化所有步骤
  for (const step of steps) {
    db.prepare(`
      INSERT INTO query_progress (query_id, step, status)
      VALUES (?, ?, 'pending')
    `).run(queryId, step);
  }

  // 更新查询状态
  db.prepare('UPDATE queries SET status = ? WHERE id = ?').run('processing', queryId);

  try {
    let subdomains: Subdomain[] = [];
    let certificates: SSLCertificate[] = [];

    if (inputType === 'domain') {
      // 步骤1: WHOIS
      await stepWhois(queryId, input);

      // 步骤2: 子域名
      subdomains = await stepSubdomains(queryId, input);

      // 步骤3: SSL证书（含密钥长度、密码套件、证书链完整性）
      certificates = await stepSSL(queryId, subdomains);

      // 步骤4: CT日志
      const ctCerts = await stepCTLogs(queryId, input);
      certificates = [...certificates, ...ctCerts];

      // 步骤5: 企业信息 + ICP 备案
      await stepCompany(queryId, certificates, input);

      // 新增步骤A: HTTP安全响应头检测
      await stepSecurityHeaders(queryId, subdomains);

      // 新增步骤B: DNS记录审计
      await stepDNSAudit(queryId, input, subdomains);

      // 新增步骤C: 邮件安全（SPF/DMARC/DKIM）
      await stepMailSecurity(queryId, input);

      // 步骤6（原最后一步）: 安全建议
      await stepSecurityAdvice(queryId, input, subdomains, certificates);
    } else {
      // IP查询流程
      certificates = await stepSSL(queryId, [], input, input);
      await stepSecurityHeaders(queryId, subdomains);
      await stepCompany(queryId, certificates, input);
      await stepSecurityAdvice(queryId, input, subdomains, certificates);
    }

    // 完成
    db.prepare('UPDATE queries SET status = ?, completed_at = datetime(\'now\') WHERE id = ?').run(
      'completed',
      queryId
    );
  } catch (error) {
    console.error('Query processing error:', error);
    db.prepare('UPDATE queries SET status = ?, error_message = ? WHERE id = ?').run(
      'failed',
      (error as Error).message,
      queryId
    );
  }
}
