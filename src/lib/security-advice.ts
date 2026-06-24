import { SSLCertificate, Subdomain, SecurityAdvice, WhoisInfo, AdviceData } from './types';

interface AnalysisContext {
  query_id: string;
  domain: string;
  certificates: SSLCertificate[];
  subdomains: Subdomain[];
  whois?: WhoisInfo;
  companyName?: string;
  companyIndustry?: string;
  icp_filing?: string | null;
  gongan_beian?: string | null;
  // VirusTotal 域名信誉（来自 whois.vt_*）
  vt_reputation?: string | null;
  vt_malicious?: number | null;
  vt_suspicious?: number | null;
  vt_harmless?: number | null;
  vt_total?: number | null;
  vt_last_check?: string | null;
  // CAA 记录检查结果（来自 whois.caa_*）
  caa_pass?: number | null;
  caa_has_record?: number | null;
  caa_total_servers?: number | null;
  caa_pass_servers?: number | null;
  caa_fail_servers?: number | null;
  caa_issue_cas?: string | null;
  caa_issue_wildcard_cas?: string | null;
  caa_has_iodef?: number | null;
  caa_checked_at?: string | null;

  // —— 以下为新增检测项 ——
  // HTTP 安全响应头（来自 security_header_checks 表，每个子域名一条）
  security_headers?: Array<{
    subdomain: string;
    hsts?: string | null;
    hsts_ok?: number;
    csp?: string | null;
    csp_ok?: number;
    x_frame_options?: string | null;
    x_frame_ok?: number;
    x_content_type_options?: string | null;
    x_content_type_ok?: number;
    referrer_policy?: string | null;
    referrer_policy_ok?: number;
    permissions_policy?: string | null;
    permissions_policy_ok?: number;
    cookie_secure?: number;
    cookie_httponly?: number;
    cookie_samesite?: number;
    total_headers_found: number;
    checked_at?: string | null;
  }>;

  // DNS 记录审计（来自 dns_record_checks 表）
  dns_audit?: Array<{
    domain: string;
    a_records?: string | null;
    is_cdn?: number;
    cdn_provider?: string | null;
    exposes_real_ip?: number;
    ns_provider?: string | null;
    has_mx?: number;
    txt_spf?: string | null;
    txt_dmarc?: string | null;
    dkim_selector?: string | null;
  }>;

  // 邮件安全检查（来自 email_security_checks 表）
  mail_sec?: {
    has_spf?: number;
    spf_record?: string | null;
    spf_policy?: string | null;
    spf_include_count?: number;
    spf_dns_lookups?: number;
    has_dmarc?: number;
    dmarc_record?: string | null;
    dmarc_policy?: string | null;
    dmarc_percent?: number;
    dmarc_has_report?: number;
    has_dkim_candidates?: number;
    dkim_selector_test?: string | null;
    domain?: string;
    checked_at?: string | null;
  };
}

// 行业分类：根据文本推断
const INDUSTRY_RULES: Array<{ name: string; keywords: string[]; category: string }> = [
  { name: '政府机关', keywords: ['gov', '政府', '政务', '人大', '政协', '部', '局'], category: '高敏感行业' },
  { name: '事业单位', keywords: ['edu', '学校', '大学', '学院', '研究院', '科研', '医院', '卫生'], category: '高敏感行业' },
  { name: '金融保险', keywords: ['bank', '金融', '保险', '证券', '基金', '信托', 'insurance', 'banking'], category: '高敏感行业' },
  { name: '能源电力', keywords: ['energy', '电力', '能源', '石油', '石化', 'power', '电网', 'sinopec', 'petrochina'], category: '关键信息基础设施' },
  { name: '医疗卫生', keywords: ['hospital', 'health', 'medical', '医药', '医疗', '医院'], category: '关键信息基础设施' },
  { name: '交通运输', keywords: ['logistics', 'express', '物流', '快递', '航空', '铁路', '交通'], category: '关键信息基础设施' },
  { name: '电子商务', keywords: ['shop', 'mall', 'store', '电商', '购物', 'tmall', 'jd', 'taobao'], category: '高并发行业' },
  { name: '互联网/信息技术', keywords: ['tech', '科技', 'software', '软件', 'cloud', '云', '互联网', 'it', 'information'], category: '高并发行业' },
  { name: '文化传媒', keywords: ['media', 'news', '新闻', '视频', 'tv', '广播', '传媒'], category: '内容传播行业' },
  { name: '制造业', keywords: ['manufacturing', '制造', '工业', 'factory', '工厂'], category: '传统行业' },
];

function inferIndustry(ctx: AnalysisContext): { name: string; category: string } {
  const haystack = [ctx.companyIndustry || '', ctx.companyName || '', ctx.domain || ''].join(' ').toLowerCase();
  for (const r of INDUSTRY_RULES) {
    if (r.keywords.some((k) => haystack.includes(k.toLowerCase()))) {
      return { name: r.name, category: r.category };
    }
  }
  return { name: '综合类企业', category: '一般行业' };
}

// 子域名业务类型推断
function getSubdomainBusinessType(subdomain: string, mainDomain: string): string {
  const lower = subdomain.toLowerCase();
  // 主域名
  if (lower === mainDomain.toLowerCase()) {
    return '门户网站';
  }
  // www. 二级域名
  if (lower.startsWith('www.')) {
    return '门户网站';
  }
  // pc. 二级域名
  if (lower.startsWith('pc.')) {
    return '门户网站';
  }
  // mail. 二级域名
  if (lower.startsWith('mail.')) {
    return '邮箱';
  }
  // webmail. 二级域名
  if (lower.startsWith('webmail.')) {
    return '邮箱';
  }
  // support. 二级域名
  if (lower.startsWith('support.')) {
    return '业务系统';
  }
  // 默认返回其他
  return '其他';
}

// 证书类型统计（用于行业建议）
function countCertTypes(certificates: SSLCertificate[]) {
  let dv = 0, ov = 0, ev = 0, wildcard = 0, multi = 0;
  for (const cert of certificates) {
    const t = (cert.certificate_type || 'DV').toUpperCase();
    if (t === 'DV') dv++;
    else if (t === 'OV') ov++;
    else if (t === 'EV') ev++;
    if (cert.domain_type === 'wildcard') wildcard++;
    else if (cert.domain_type === 'multi') multi++;
  }
  return { dv, ov, ev, wildcard, multi, total: certificates.length };
}

/**
 * 生成综合安全建议 - 专业的安全态势分析报告
 * 返回结构化数据，支持图表+表格+文字说明
 */
export function generateSecurityAdvice(ctx: AnalysisContext): SecurityAdvice[] {
  const advice: SecurityAdvice[] = [];
  const now = new Date();

  // ========== 统计数据 ==========
  let expiredCount = 0;
  let within30DaysCount = 0;
  let gmCertCount = 0;
  let httpsEnabled = 0;
  let slowResponseCount = 0;
  let tls13Support = 0;
  let tls12Support = 0;
  let tls11Support = 0;
  let tls10Support = 0;
  let totalResponseTime = 0;
  let responseCount = 0;
  let minResponseTime = Infinity;
  let maxResponseTime = 0;
  const caBrands: Record<string, number> = {};
  const certTypes: Record<string, number> = {};
  const algoTypes: Record<string, number> = {};

  // —— 新增：SSL/TLS 增强统计 ——
  let weakCipherCount = 0;
  let forwardSecrecyCount = 0;
  let selfSignedCount = 0;
  let chainCompleteCount = 0;
  let certValidTooLongCount = 0;
  let weakKeySizeCount = 0;
  let sha1SignatureCount = 0;
  const cipherSuitesFound = new Set<string>();

  for (const cert of ctx.certificates) {
    if (cert.expiration_date) {
      try {
        const expirationDate = new Date(cert.expiration_date);
        if (!isNaN(expirationDate.getTime())) {
          const daysUntilExpiry = Math.ceil(
            (expirationDate.getTime() - now.getTime()) / (1000 * 60 * 60 * 24)
          );
          if (daysUntilExpiry < 0) expiredCount++;
          else if (daysUntilExpiry <= 30) within30DaysCount++;
        }
      } catch { /* ignore */ }
    }
    if (cert.is_gm_cert) gmCertCount++;
    const brand = cert.brand || '未知';
    caBrands[brand] = (caBrands[brand] || 0) + 1;
    const certType = cert.certificate_type || 'DV';
    certTypes[certType] = (certTypes[certType] || 0) + 1;
    const algo = cert.encryption_algorithm || 'RSA';
    algoTypes[algo] = (algoTypes[algo] || 0) + 1;

    // —— 新增：SSL/TLS 增强字段统计 ——
    if (cert.weak_cipher_found === 1) weakCipherCount++;
    if (cert.has_forward_secrecy === 1) forwardSecrecyCount++;
    if (cert.self_signed === 1) selfSignedCount++;
    if (cert.chain_complete === 1) chainCompleteCount++;
    if (cert.cert_valid_too_long === 1) certValidTooLongCount++;
    if (typeof cert.key_size === 'number' && cert.key_size > 0 && cert.key_size < 2048) weakKeySizeCount++;
    if (typeof cert.signature_algorithm === 'string' && /sha1|sha-1/i.test(cert.signature_algorithm)) sha1SignatureCount++;
    if (typeof cert.cipher_suites === 'string' && cert.cipher_suites.length > 0) {
      // 可能是 "TLS_AES_256_GCM_SHA384" 这样的单个套件，或以逗号分隔的列表
      for (const c of cert.cipher_suites.split(/[,;]/).map((x) => x.trim()).filter(Boolean)) {
        cipherSuitesFound.add(c);
      }
    }
  }

  for (const sd of ctx.subdomains) {
    if (sd.has_https) {
      httpsEnabled++;
      if (sd.tls_1_3) tls13Support++;
      if (sd.tls_1_2) tls12Support++;
      if (sd.tls_1_1) tls11Support++;
      if (sd.tls_1_0) tls10Support++;
    }
    if (sd.response_time && sd.response_time > 0) {
      totalResponseTime += sd.response_time;
      responseCount++;
      if (sd.response_time < minResponseTime) minResponseTime = sd.response_time;
      if (sd.response_time > maxResponseTime) maxResponseTime = sd.response_time;
    }
    if (sd.response_time && sd.response_time > 500) slowResponseCount++;
  }

  const httpsRate = ctx.subdomains.length > 0
    ? Math.round((httpsEnabled / ctx.subdomains.length) * 100) : 0;
  const avgResponseTime = responseCount > 0 ? Math.round(totalResponseTime / responseCount) : 0;
  const tls13Rate = httpsEnabled > 0 ? Math.round((tls13Support / httpsEnabled) * 100) : 0;
  const tls12Rate = httpsEnabled > 0 ? Math.round((tls12Support / httpsEnabled) * 100) : 0;
  const tls11Rate = httpsEnabled > 0 ? Math.round((tls11Support / httpsEnabled) * 100) : 0;
  const tls10Rate = httpsEnabled > 0 ? Math.round((tls10Support / httpsEnabled) * 100) : 0;

  // 判断整体优先级
  const overallPriority: 'high' | 'medium' | 'low' =
    expiredCount > 0 ? 'high' : (within30DaysCount > 0 || httpsRate < 50) ? 'medium' : 'low';

  // ========== 一、资产概况 ==========
  const summaryData: AdviceData = {
    stats: [
      { label: '子域名总数', value: ctx.subdomains.length, type: 'count' },
      { label: 'SSL证书数', value: ctx.certificates.length, type: 'count' },
      { label: 'HTTPS覆盖率', value: httpsRate, type: 'percent', status: httpsRate >= 80 ? 'success' : httpsRate >= 50 ? 'warning' : 'danger' },
      { label: '平均响应时间', value: avgResponseTime > 0 ? `${avgResponseTime}ms` : 'N/A', type: 'text', status: avgResponseTime > 0 ? (avgResponseTime <= 200 ? 'success' : 'danger') : undefined },
    ],
    charts: [
      { label: 'TLS 1.3 支持率', value: tls13Rate, max: 100, color: '#52c41a' },
      { label: 'TLS 1.2 支持率', value: tls12Rate, max: 100, color: '#1890ff' },
      { label: 'TLS 1.1 支持率', value: tls11Rate, max: 100, color: tls11Rate > 0 ? '#faad14' : '#8c8c8c' },
      { label: 'TLS 1.0 支持率', value: tls10Rate, max: 100, color: tls10Rate > 0 ? '#ff4d4f' : '#8c8c8c' },
    ],
  };

  // 如果有证书详情，添加更多统计
  if (ctx.certificates.length > 0) {
    const topBrand = Object.entries(caBrands).sort((a, b) => b[1] - a[1])[0];
    summaryData.stats?.push(
      { label: '主流CA品牌', value: topBrand ? `${topBrand[0]}(${topBrand[1]}张)` : '未知', type: 'text' },
      { label: '证书类型', value: Object.keys(certTypes).join('/'), type: 'text' },
    );
    if (gmCertCount > 0) {
      summaryData.stats?.push({ label: '国密SM2证书', value: gmCertCount, type: 'count', status: 'success' });
    }
  }

  // 响应时间详情
  if (responseCount > 0) {
    summaryData.stats?.push(
      { label: '最快响应', value: `${minResponseTime}ms`, type: 'text', status: minResponseTime <= 200 ? 'success' : 'danger' },
      { label: '最慢响应', value: `${maxResponseTime}ms`, type: 'text', status: maxResponseTime <= 200 ? 'success' : 'danger' },
    );
  }

  advice.push({
    query_id: ctx.query_id,
    category: 'summary',
    title: '一、资产概况',
    content: `本次共扫描子域名 ${ctx.subdomains.length} 个，发现 SSL 证书 ${ctx.certificates.length} 张。${httpsRate >= 80 ? 'HTTPS覆盖率较高，安全态势良好。' : httpsRate >= 50 ? 'HTTPS覆盖率有待提升，建议补充。' : 'HTTPS覆盖率偏低，存在安全风险。'}`,
    data: summaryData,
    priority: overallPriority,
  });

  // ========== 二、行业特性与规模分析 ==========
  const industry = inferIndustry(ctx);
  const certTypeStats = countCertTypes(ctx.certificates);
  const subdomainCount = ctx.subdomains.length;
  const industryAnalysisTable: AdviceData['table'] = [];

  // 基本行业信息
  industryAnalysisTable.push({
    level: '行业',
    levelColor: '#1890ff',
    item: `所属行业：${industry.name}（${industry.category}）`,
    suggestion: '根据行业特性选择合适的证书类型与防护等级',
  });

  // --------- ICP / 公安备案合规分析 ---------
  // 先尝试从 ctx 读取可用字段：从域名提取 / 若没有则根据 IP 段判断是否可能位于中国大陆
  const mainDomainForICP = ctx.domain || '';
  // 从 subdomains 中取首个命中中国大陆 IP 的记录
  let mainlandIPMaybe = false;
  for (const sd of ctx.subdomains) {
    if (/^1\.|^106\.|^110\.|^111\.|^117\.|^121\.|^122\.|^123\.|^124\.|^125\.|^218\.|^220\.|^221\.|^223\.|^180\.|^202\.|^203\.|^14\.|^27\.|^36\.|^39\.|^42\.|^43\.|^49\.|^58\.|^59\.|^60\.|^61\.|^101\.|^112\.|^113\.|^114\.|^115\.|^116\.|^118\.|^119\.|^120\.|^126\.|^210\.|^211\.|^219\.|^222\./.test(sd.ip_address || '')) {
      mainlandIPMaybe = true;
      break;
    }
  }
  // 另外，如果域名是 .cn 或 .com.cn 则默认视为需要在中国境内托管 / 需备案
  const isCnDomain = /\.cn(\.|\s|$)/i.test(mainDomainForICP);
  const likelyHostedInCN = isCnDomain || mainlandIPMaybe;

  // 从 company / domain 侧已经拿到的备案信息
  const icpFilingFromCtx = ctx.icp_filing;
  const gonganFilingFromCtx = ctx.gongan_beian;

  if (icpFilingFromCtx || gonganFilingFromCtx) {
    // 明确查到备案
    industryAnalysisTable.push({
      level: '合规',
      levelColor: '#52c41a',
      item: `ICP 备案：${icpFilingFromCtx || '未检测到'}；公安备案：${gonganFilingFromCtx || '未检测到'}`,
      suggestion: '保持备案信息最新，若公司名称或域名变更需同步更新',
    });
  } else if (likelyHostedInCN || industry.category === '高敏感行业') {
    // 可能是中国大陆部署或高敏感行业
    industryAnalysisTable.push({
      level: '合规',
      levelColor: '#ff4d4f',
      item:
        `未查询到有效 ICP 备案信息（${isCnDomain ? '.cn 域名，' : ''}${mainlandIPMaybe ? '检测到国内 IP 段，' : ''}${industry.category === '高敏感行业' ? '高敏感行业，' : ''}建议手工复核）`,
      suggestion:
        '网站托管在中国大陆（或面向中国大陆用户提供服务），必须办理 ICP 备案；涉及互动类服务需额外办理公安备案。未备案可能导致服务无法访问或受到监管处罚。若实际部署于海外，可忽略本提示，但仍应满足所在地区法律要求。',
    });
  } else {
    // 未查到备案，但不明显是国内部署
    industryAnalysisTable.push({
      level: '提示',
      levelColor: '#faad14',
      item: '未查询到 ICP / 公安备案信息',
      suggestion:
        '如网站仅面向海外用户且部署不在中国大陆，通常不需要 ICP 备案；一旦向中国境内用户提供服务或服务器部署在中国境内，需尽快办理 ICP 备案与公安备案。',
    });
  }

  // 高敏感行业特殊建议
  if (industry.category === '高敏感行业') {
    if (certTypeStats.dv > 0 && certTypeStats.ov === 0 && certTypeStats.ev === 0) {
      industryAnalysisTable.push({
        level: '重要',
        levelColor: '#ff4d4f',
        item: `${industry.name}当前全部使用 DV 域名型证书（${certTypeStats.dv}张），身份验证等级不足`,
        suggestion: '建议升级为 OV/EV 组织型证书 + 国密 SM2 双证书部署，提供更强的身份可信度与合规性',
      });
    } else if (certTypeStats.ov + certTypeStats.ev < certTypeStats.dv) {
      industryAnalysisTable.push({
        level: '建议',
        levelColor: '#faad14',
        item: `${industry.name}仍以 DV 证书为主（${certTypeStats.dv}张），OV/EV 仅 ${certTypeStats.ov + certTypeStats.ev} 张`,
        suggestion: '建议核心业务域名升级为 OV 证书，并补充部署国密双证书以满足等保/密评要求',
      });
    }
    if (gmCertCount === 0) {
      industryAnalysisTable.push({
        level: '合规',
        levelColor: '#faad14',
        item: `${industry.name}未检测到国密 SM2 证书`,
        suggestion: '高敏感行业建议采用"国际证书 + 国密 SM2 双证书"并行部署，满足合规测评要求',
      });
    }
  }

  // 关键信息基础设施
  if (industry.category === '关键信息基础设施') {
    industryAnalysisTable.push({
      level: '合规',
      levelColor: '#faad14',
      item: `${industry.name}涉及关键信息基础设施，对证书可靠性要求较高`,
      suggestion: '核心站点建议使用 OV/EV 证书 + 国密双证书部署，建立关键域名独立的证书管理流程',
    });
  }

  // 高并发行业（电商/互联网）
  if (industry.category === '高并发行业' && certTypeStats.wildcard === 0 && certTypeStats.multi === 0) {
    industryAnalysisTable.push({
      level: '优化',
      levelColor: '#1890ff',
      item: '高并发行业站点较多，但未发现通配符/多域名证书',
      suggestion: '若有大量二级域名业务场景，建议考虑通配符或多域名证书以降低管理成本',
    });
  }

  // 子域名数量分析
  if (subdomainCount >= 50) {
    industryAnalysisTable.push({
      level: '规模',
      levelColor: '#722ed1',
      item: `子域名数量较大（${subdomainCount}个），证书管理复杂度高`,
      suggestion: '建议：① 购买多域名/通配符证书覆盖多站点；② 引入 ACME 自动化签发与续期；③ 建立统一的证书台账；④ 对核心与边缘域名分级管理',
    });
  } else if (subdomainCount >= 20) {
    industryAnalysisTable.push({
      level: '规模',
      levelColor: '#722ed1',
      item: `子域名数量中等（${subdomainCount}个）`,
      suggestion: '建议引入 ACME 自动续期机制，对于同源业务可考虑使用通配符证书减少证书数量',
    });
  } else if (subdomainCount > 0) {
    industryAnalysisTable.push({
      level: '规模',
      levelColor: '#52c41a',
      item: `子域名数量较少（${subdomainCount}个）`,
      suggestion: '建议定期巡检单域名证书，避免零散域名到期遗忘',
    });
  }

  // DV证书过多提醒（通用）
  if (certTypeStats.total > 0 && certTypeStats.dv === certTypeStats.total && industry.category !== '一般行业') {
    industryAnalysisTable.push({
      level: '提醒',
      levelColor: '#faad14',
      item: `${industry.name}当前 ${certTypeStats.total} 张证书全部为 DV 证书`,
      suggestion: `${industry.name}建议主站至少配置 OV 组织型证书以提升身份可信度`,
    });
  }

  advice.push({
    query_id: ctx.query_id,
    category: 'findings',
    title: '二、行业特性与规模分析',
    content: `根据行业（${industry.name}）与子域名数量（${subdomainCount}个）的综合分析，给出以下建议。`,
    data: { table: industryAnalysisTable },
    priority: overallPriority,
  });

  // ========== 三、域名信誉（VirusTotal）分析 ==========
  const reputationTable: AdviceData['table'] = [];
  const vtMal = Number(ctx.vt_malicious ?? 0);
  const vtSus = Number(ctx.vt_suspicious ?? 0);
  const vtHar = Number(ctx.vt_harmless ?? 0);
  const vtTotal = Number(ctx.vt_total ?? 0);
  const hasVt = vtTotal > 0 || (ctx.vt_reputation && ctx.vt_reputation !== '未检测');

  if (!hasVt) {
    reputationTable.push({
      level: '信息',
      levelColor: '#8c8c8c',
      item: '未配置 VirusTotal API Key，域名信誉未检测',
      suggestion:
        '前往 VirusTotal 官网免费申请 API Key，在系统环境变量中配置 VIRUSTOTAL_API_KEY，即可自动获取域名信誉评分',
    });
  } else {
    // 信誉总览
    reputationTable.push({
      level: '总览',
      levelColor: '#1890ff',
      item: `当前信誉：${ctx.vt_reputation || '安全'}；参与检测引擎 ${vtTotal} 个（恶意 ${vtMal} / 可疑 ${vtSus} / 无害 ${vtHar}）`,
      suggestion:
        '建议每 15-30 天复核一次，高敏感行业可将信誉作为网站健康度 KPI 纳入日常运维监控',
    });

    // 根据恶意/可疑引擎数给出分级建议
    if (vtMal >= 5) {
      reputationTable.push({
        level: '高危',
        levelColor: '#ff4d4f',
        item: `有 ${vtMal} 个安全引擎将该域名标记为"恶意"，存在较高概率被恶意利用、钓鱼或 C2 通信`,
        suggestion:
          '立即执行：① 临时下线可疑子域名；② 对服务器进行病毒/木马/后门扫描；③ 核查 DNS 解析是否被劫持；④ 在主流威胁情报平台标记并申请修正；⑤ 必要时更换证书与密钥，启用双因素认证',
      });
    } else if (vtMal >= 1) {
      reputationTable.push({
        level: '警告',
        levelColor: '#ff4d4f',
        item: `有 ${vtMal} 个引擎将该域名标记为恶意，需关注是否被黑产利用或误报`,
        suggestion:
          '定位被标记的具体页面/子域名，检查是否存在可疑跳转、恶意脚本或钓鱼内容；并在 VirusTotal 等平台提交误报申诉',
      });
    }

    if (vtSus >= 3) {
      reputationTable.push({
        level: '可疑',
        levelColor: '#faad14',
        item: `有 ${vtSus} 个引擎将该域名标记为"可疑"，可能涉及灰色行为（广告软件、垃圾站点、重定向滥用等）`,
        suggestion:
          '核查业务是否存在以下问题：① 出站链接重定向过度；② 广告/统计脚本被滥用；③ 是否曾被域名停放；④ 清理或加固后重新提交检测',
      });
    }

    // 高敏感行业特殊提示
    if (industry.category === '高敏感行业' && (vtMal >= 1 || vtSus >= 3)) {
      reputationTable.push({
        level: '合规',
        levelColor: '#faad14',
        item: `${industry.name}域名被标记为可疑/恶意，属于高敏感行业风险事件`,
        suggestion:
          '按内部信息安全事件响应流程（ISMS）升级处理，同步通知安全管理部门，并留存处理记录作为等保/密评材料',
      });
    }

    // 当整体信誉良好时，给出肯定建议
    if (vtMal === 0 && vtSus < 3 && vtTotal > 0) {
      reputationTable.push({
        level: '良好',
        levelColor: '#52c41a',
        item: `该域名整体信誉良好（0 恶意 / ${vtSus} 可疑），主要引擎均未标记为威胁`,
        suggestion:
          '保持现有安全运维节奏，建议接入常态化域名信誉监控，以便在出现新标记时快速响应',
      });
    }

    // 最后检查时间
    if (ctx.vt_last_check) {
      reputationTable.push({
        level: '时间',
        levelColor: '#8c8c8c',
        item: `最近检测时间：${new Date(ctx.vt_last_check).toLocaleString('zh-CN')}`,
        suggestion: '信誉指标建议每 30 天复查一次，重大版本上线或域名变更后应立即复核',
      });
    }
  }

  advice.push({
    query_id: ctx.query_id,
    category: 'findings',
    title: '三、域名信誉分析（VirusTotal）',
    content: hasVt
      ? `域名信誉分析通过 VirusTotal 多引擎扫描服务，检测域名是否被标记为恶意、可疑或存在安全威胁，帮助识别钓鱼、恶意软件传播等风险。`
      : '当前未配置 VirusTotal API Key，无法获取实时信誉评分。以下为基础建议，配置后将自动补充详细分析。',
    data: { table: reputationTable },
    priority: vtMal >= 5 ? 'high' : vtMal >= 1 || vtSus >= 3 ? 'medium' : 'low',
  });

  // ========== 四、CAA（Certificate Authority Authorization）记录分析 ==========
  const caaTable: AdviceData['table'] = [];
  const hasCaaChecked = !!ctx.caa_total_servers || ctx.caa_has_record === 1 || ctx.caa_has_record === 0;
  const caaPass = ctx.caa_pass === 1;
  const caaHasRecord = ctx.caa_has_record === 1;
  const caaFail = Number(ctx.caa_fail_servers || 0);
  const caaTotal = Number(ctx.caa_total_servers || 0);

  let issueCAs: string[] = [];
  try {
    if (ctx.caa_issue_cas) issueCAs = JSON.parse(ctx.caa_issue_cas);
  } catch { /* ignore */ }
  let wildcardCAs: string[] = [];
  try {
    if (ctx.caa_issue_wildcard_cas) wildcardCAs = JSON.parse(ctx.caa_issue_wildcard_cas);
  } catch { /* ignore */ }

  if (!hasCaaChecked) {
    caaTable.push({
      level: '信息',
      levelColor: '#8c8c8c',
      item: 'CAA 记录未检测',
      suggestion: '系统将在查询 WHOIS 阶段自动检测 CAA 记录，可重新触发查询以获取最新分析。',
    });
  } else if (!caaHasRecord) {
    caaTable.push({
      level: '高危',
      levelColor: '#ff4d4f',
      item: `未配置 CAA 记录：${caaTotal} 台公共 DNS 服务器均未返回 CAA 记录`,
      suggestion:
        '未配置 CAA 意味着任何 CA 都可以为该域名签发证书，被恶意签发伪造证书的风险显著提升。建议立即在 DNS 解析服务商处添加 CAA 记录，仅授权业务实际使用的 CA（如 letsencrypt.org、pki.goog、DigiCert/Sectigo 等）。',
    });
  } else if (!caaPass) {
    caaTable.push({
      level: '警告',
      levelColor: '#faad14',
      item: `已配置 CAA 记录，但有 ${caaFail} 台 DNS 服务器响应异常或不一致（总计 ${caaTotal} 台）`,
      suggestion:
        '检查各 DNS 服务器是否同步了最新 CAA 记录；若使用多家 DNS 或 Anycast，需确认所有节点均已生效；必要时降低 TTL 并重新查询。',
    });
  } else {
    caaTable.push({
      level: '通过',
      levelColor: '#52c41a',
      item: `CAA 记录配置完整：${caaTotal} 台 DNS 服务器均返回一致记录${issueCAs.length ? '（issue：' + issueCAs.join(', ') + '）' : ''}${wildcardCAs.length ? '（issuewild：' + wildcardCAs.join(', ') + '）' : ''}`,
      suggestion: '继续保持；建议将 CAA 作为证书签发管控的基础防线，纳入 DNS 配置变更审计。',
    });
  }

  // 行业/规模特别建议
  if (industry.category === '高敏感行业') {
    if (!caaHasRecord) {
      caaTable.push({
        level: '合规',
        levelColor: '#ff4d4f',
        item: `${industry.name}域名缺少 CAA 记录，不符合等保/密评中"证书签发流程可控"的基本要求`,
        suggestion:
          '高敏感行业域名应：① 立即配置 CAA，仅授权实际使用的 1~3 家 CA；② 对 OV/EV 证书申请流程保留审计记录；③ 建议同步配置 iodef 字段以接收 CA 的问题通报。',
      });
    } else if (!ctx.caa_has_iodef) {
      caaTable.push({
        level: '建议',
        levelColor: '#faad14',
        item: `${industry.name}域名未配置 iodef / contactemail 字段`,
        suggestion: '添加 CAA iodef 字段（格式：iodef "mailto:security@yourdomain.com"），以便 CA 在发现可疑证书申请时主动通知您。',
      });
    }
  }

  if (subdomainCount >= 20 && !caaHasRecord) {
    caaTable.push({
      level: '建议',
      levelColor: '#faad14',
      item: `子域名规模较大（${subdomainCount} 个）却未配置 CAA`,
      suggestion: '建议在主域（yourdomain.com）配置 CAA，默认仅授权主 CA；对使用不同 CA 的子域可在子域级别补充覆盖型 CAA 记录。',
    });
  }

  // 检查当前实际使用的 CA 是否在 CAA 授权列表中
  if (caaHasRecord && issueCAs.length > 0 && ctx.certificates.length > 0) {
    const usedBrands = new Set<string>();
    for (const c of ctx.certificates) {
      if (c.brand) {
        const b = String(c.brand).toLowerCase();
        usedBrands.add(b);
      }
    }
    const normalizedIssue = issueCAs.map((c) => String(c).toLowerCase().trim());
    for (const brand of usedBrands) {
      const matched = normalizedIssue.some((c) => c.includes(brand) || brand.includes(c.replace(/\s+/g, '')));
      if (!matched) {
        caaTable.push({
          level: '警告',
          levelColor: '#faad14',
          item: `当前签发使用的 CA（${brand}）不在 CAA issue 授权列表中（${issueCAs.join(', ')}）`,
          suggestion: '请确认业务真实使用该 CA：若是，应在 CAA 记录中补充授权；否则需清理对应证书，避免未经授权签发。',
        });
      }
    }
  }

  if (ctx.caa_checked_at) {
    caaTable.push({
      level: '时间',
      levelColor: '#8c8c8c',
      item: `最近检测时间：${new Date(ctx.caa_checked_at).toLocaleString('zh-CN')}`,
      suggestion: '建议每 30 天复查一次 CAA 记录，DNS 解析服务商变更后需立即复核。',
    });
  }

  advice.push({
    query_id: ctx.query_id,
    category: 'findings',
    title: '四、CAA 记录分析（证书签发授权）',
    content: hasCaaChecked
      ? `CAA（Certificate Authority Authorization）记录用于指定哪些证书颁发机构（CA）有权为该域名签发 SSL 证书，可有效防止未经授权的证书签发，降低域名被恶意签发证书的风险。`
      : 'CAA 记录未检测到有效数据，以下为通用建议。',
    data: { table: caaTable },
    priority: !caaHasRecord ? 'high' : !caaPass ? 'medium' : 'low',
  });

  // ========== 五、DNS 记录审计分析 ==========
  const dnsTable: AdviceData['table'] = [];
  const dnsArray = ctx.dns_audit || [];
  const realIpExposed = dnsArray.filter((d) => d.exposes_real_ip === 1).length;
  const cdnCovered = dnsArray.filter((d) => d.is_cdn === 1).length;
  const mainDomainDNS = dnsArray.find((d) => !d.domain.startsWith('www.') && d.domain === (ctx.domain || d.domain)) || dnsArray[0];

  if (dnsArray.length === 0) {
    dnsTable.push({
      level: '信息',
      levelColor: '#8c8c8c',
      item: '未获取到 DNS 记录审计数据',
      suggestion: '重新触发查询流程，系统将自动获取 A/AAAA/NS/TXT 等 DNS 记录。',
    });
  } else {
    // CDN 覆盖
    if (cdnCovered > 0) {
      dnsTable.push({
        level: '良好',
        levelColor: '#52c41a',
        item: `检测到 ${cdnCovered} 个域名使用了 CDN（示例提供商：${[
          ...new Set(dnsArray.filter((d) => d.cdn_provider).map((d) => d.cdn_provider as string))
        ].slice(0, 3).join(', ')}）`,
        suggestion:
          'CDN 可隐藏源站 IP，提升 DDoS 抗性。注意：① 源站禁止直接对外暴露；② WAF 需启用在 CDN 层或源站之前；③ CDN 回源需启用 HTTPS。',
      });
    }

    // 暴露真实源站 IP
    if (realIpExposed > 0) {
      dnsTable.push({
        level: '高危',
        levelColor: '#ff4d4f',
        item: `检测到 ${realIpExposed} 个域名在 DNS 解析中直接暴露源站 IP`,
        suggestion:
          '源站 IP 暴露意味着攻击者可绕过 CDN/WAF 直接攻击源站服务器。建议：① 将业务入口迁移至 CDN，仅保留 CDN 回源 IP 允许访问；② 为所有子域名配置 CDN 代理；③ 检查历史 DNS 记录、证书透明度日志中是否残留旧 IP；④ 若 IP 已被广泛记录，建议更换源站 IP。',
      });
    }

    // MX 记录存在性判断（主域名有 MX，则说明有邮件服务）
    const mxCount = dnsArray.filter((d) => d.has_mx === 1).length;
    if (mxCount === 0 && mainDomainDNS) {
      dnsTable.push({
        level: '信息',
        levelColor: '#8c8c8c',
        item: '主域名未检测到 MX 记录（可能未部署邮件服务）',
        suggestion: '如确实未部署邮件服务，可忽略；如应有邮件业务，请核查是否漏配 MX 记录。',
      });
    }

    // NS 服务商判断
    const nsProviders = new Set<string>();
    for (const d of dnsArray) if (d.ns_provider) nsProviders.add(d.ns_provider);
    if (nsProviders.size > 0) {
      dnsTable.push({
        level: '信息',
        levelColor: '#1890ff',
        item: `DNS 服务商：${[...nsProviders].slice(0, 3).join(' / ')}`,
        suggestion: '启用 DNS 解析日志与变更审计，防止 DNS 劫持；重要域名建议使用 DNSSEC。',
      });
    }

    // 总结
    if (dnsArray.length > 0 && realIpExposed === 0 && cdnCovered > 0) {
      dnsTable.push({
        level: '良好',
        levelColor: '#52c41a',
        item: 'DNS 解析配置整体正常，源站未暴露公网 IP，且有 CDN 保护',
        suggestion: '继续保持；定期检查 DNS 解析记录的变化。',
      });
    }
  }

  const dnsPriority: 'high' | 'medium' | 'low' = realIpExposed > 0 ? 'high' : cdnCovered === 0 ? 'medium' : 'low';

  advice.push({
    query_id: ctx.query_id,
    category: 'findings',
    title: '五、DNS 记录审计分析（源站暴露/CDN）',
    content: dnsArray.length > 0 ? `DNS 记录审计分析检查域名的 DNS 解析记录，识别是否暴露源站真实 IP 地址，以及是否已接入 CDN 服务，帮助评估网络安全边界。` : `DNS 记录审计数据未就绪，以下为通用建议。`,
    data: { table: dnsTable },
    priority: dnsPriority,
  });

  // ========== 四-A、SSL/TLS 深度分析（密码套件/证书链/密钥强度）==========
  const sslDetailTable: AdviceData['table'] = [];

  // 自签名证书检查
  if (selfSignedCount > 0) {
    sslDetailTable.push({
      level: '高危',
      levelColor: '#ff4d4f',
      item: `发现 ${selfSignedCount} 张自签名证书`,
      suggestion:
        '自签名证书未经过 CA 验证，浏览器会弹出安全警告，用户无法确认服务器身份。建议立即替换为正规 CA 签发的证书；内网测试环境可考虑私有 PKI。',
    });
  }

  // 证书链完整性
  if (ctx.certificates.length > 0 && chainCompleteCount < ctx.certificates.length) {
    sslDetailTable.push({
      level: '警告',
      levelColor: '#faad14',
      item: `有 ${ctx.certificates.length - chainCompleteCount} 张证书的证书链不完整（缺少中间证书）`,
      suggestion:
        '请在服务器配置中补充完整的中间证书（intermediate / chain）；缺失中间证书可能导致部分浏览器、移动设备或旧操作系统无法正常建立 TLS 连接。',
    });
  }

  // 弱密码套件检测
  if (weakCipherCount > 0) {
    sslDetailTable.push({
      level: '风险',
      levelColor: '#ff4d4f',
      item: `检测到 ${weakCipherCount} 个节点配置了弱密码套件（如 AES-CBC、RC4、DES、3DES 等）`,
      suggestion:
        '请将以下弱套件从服务器配置中移除：RC4、3DES、DES、NULL、EXPORT、IDEA、MD5、SHA1；仅保留强 AEAD 套件（如 AES-GCM、CHACHA20-POLY1305）并按强度排序。',
    });
  }

  // 前向保密
  if (ctx.certificates.length > 0 && forwardSecrecyCount === 0) {
    sslDetailTable.push({
      level: '建议',
      levelColor: '#faad14',
      item: '未检测到支持前向保密（Forward Secrecy）的密码套件',
      suggestion:
        '建议启用 ECDHE/ECDHE-ECDSA 套件以支持前向保密，避免长期密钥泄露导致所有历史会话被解密；优先配置 TLS 1.3（默认提供前向保密）。',
    });
  }

  // 密钥强度
  if (weakKeySizeCount > 0) {
    sslDetailTable.push({
      level: '风险',
      levelColor: '#ff4d4f',
      item: `有 ${weakKeySizeCount} 张证书密钥强度不足（RSA < 2048 位）`,
      suggestion: 'RSA 密钥建议至少 2048 位；高敏感业务推荐 RSA 4096 或 ECDSA P-256/P-384。',
    });
  }

  // 签名算法（SHA1 弃用）
  if (sha1SignatureCount > 0) {
    sslDetailTable.push({
      level: '风险',
      levelColor: '#ff4d4f',
      item: `有 ${sha1SignatureCount} 张证书使用 SHA-1 签名算法`,
      suggestion:
        'SHA-1 已被攻破，主流浏览器自 2017 年起已不再信任 SHA-1 签名证书。请申请使用 SHA-256 或 SHA-384 签名的新证书。',
    });
  }

  // 证书有效期过长
  if (certValidTooLongCount > 0) {
    sslDetailTable.push({
      level: '合规',
      levelColor: '#faad14',
      item: `有 ${certValidTooLongCount} 张证书有效期超过 398 天`,
      suggestion:
        '根据 CA/B 论坛规定，公开发布的 TLS 证书有效期不得超过 398 天。过长有效期存在安全风险，建议在下次部署时缩短为 90 天或启用 ACME 自动续期。',
    });
  }

  // 已发现的密码套件展示
  if (cipherSuitesFound.size > 0) {
    const suites = Array.from(cipherSuitesFound).slice(0, 8);
    sslDetailTable.push({
      level: '信息',
      levelColor: '#8c8c8c',
      item: `检测到的密码套件（示例 ${suites.length} 个）：${suites.join(', ')}`,
      suggestion: '请结合业务需要，确认仅启用必要的强套件并关闭弱套件。',
    });
  }

  // 若没有任何 SSL/TLS 增强问题
  if (sslDetailTable.length === 0) {
    sslDetailTable.push({
      level: '良好',
      levelColor: '#52c41a',
      item: '未在 SSL/TLS 层面发现明显问题（证书链、密码套件、密钥强度均正常）',
      suggestion: '保持现有 TLS 配置，定期复核密码套件组合。',
    });
  }

  const sslDetailPriority: 'high' | 'medium' | 'low' =
    selfSignedCount > 0 || weakCipherCount > 0 || weakKeySizeCount > 0 || sha1SignatureCount > 0
      ? 'high'
      : certValidTooLongCount > 0 || forwardSecrecyCount === 0
        ? 'medium'
        : 'low';

  advice.push({
    query_id: ctx.query_id,
    category: 'findings',
    title: '六、SSL/TLS 深度分析（密码套件/证书链/密钥强度）',
    content:
      ctx.certificates.length > 0
        ? `SSL/TLS 是保障网络通信加密与身份认证的核心协议。本分析检查证书链完整性、密码套件强度、密钥长度等，确保 HTTPS 连接安全可靠。`
        : `当前未检测到有效证书数据，以下为通用建议。`,
    data: { table: sslDetailTable },
    priority: sslDetailPriority,
  });

  // ========== 四-B、HTTP 安全响应头分析 ==========
  const headersTable: AdviceData['table'] = [];
  const headersArray = ctx.security_headers || [];
  const hstsCount = headersArray.filter((h) => h.hsts_ok === 1).length;
  const cspCount = headersArray.filter((h) => h.csp_ok === 1).length;
  const xFrameCount = headersArray.filter((h) => h.x_frame_ok === 1).length;
  const xctoCount = headersArray.filter((h) => h.x_content_type_ok === 1).length;
  const refPolCount = headersArray.filter((h) => h.referrer_policy_ok === 1).length;
  const permPolCount = headersArray.filter((h) => h.permissions_policy_ok === 1).length;
  const cookieSecureCount = headersArray.filter((h) => h.cookie_secure === 1).length;
  const cookieHttpOnlyCount = headersArray.filter((h) => h.cookie_httponly === 1).length;
  const cookieSameSiteCount = headersArray.filter((h) => h.cookie_samesite === 1).length;
  const domainsChecked = headersArray.length;

  if (domainsChecked === 0) {
    headersTable.push({
      level: '信息',
      levelColor: '#8c8c8c',
      item: '本次暂未检测到 HTTPS 子域名的安全响应头',
      suggestion:
        '对有 HTTPS 服务的子域名，建议统一配置：Strict-Transport-Security、Content-Security-Policy、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、Permissions-Policy。',
    });
  } else {
    // HSTS
    if (hstsCount === 0) {
      headersTable.push({
        level: '风险',
        levelColor: '#ff4d4f',
        item: `已检测的 ${domainsChecked} 个 HTTPS 子域名均未返回有效 HSTS 响应头`,
        suggestion:
          '配置 Strict-Transport-Security: max-age=31536000; includeSubDomains; preload，强制浏览器在 1 年内仅使用 HTTPS 访问。',
      });
    } else if (hstsCount < domainsChecked) {
      headersTable.push({
        level: '警告',
        levelColor: '#faad14',
        item: `HSTS 部分覆盖：${hstsCount} / ${domainsChecked} 个 HTTPS 子域名`,
        suggestion: '请确保所有 HTTPS 子域都返回 HSTS，建议加上 includeSubDomains 与 preload。',
      });
    } else {
      headersTable.push({
        level: '良好',
        levelColor: '#52c41a',
        item: `全部 ${hstsCount} 个 HTTPS 子域名均返回 HSTS 响应头`,
        suggestion: '保持现有配置；如业务允许，建议提交至 Chromium HSTS Preload 列表。',
      });
    }

    // CSP
    if (cspCount === 0) {
      headersTable.push({
        level: '风险',
        levelColor: '#ff4d4f',
        item: '未检测到 Content-Security-Policy 响应头',
        suggestion:
          '配置 CSP 以限制资源加载来源，有效防护 XSS。建议以 report-only 模式过渡，再逐步收紧。',
      });
    } else {
      headersTable.push({
        level: '良好',
        levelColor: '#52c41a',
        item: `有 ${cspCount} 个域名配置了 CSP`,
        suggestion: '建议定期审计 CSP 指令，避免过度宽松（default-src * 会削弱防护效果）。',
      });
    }

    // X-Frame-Options
    if (xFrameCount === 0) {
      headersTable.push({
        level: '风险',
        levelColor: '#ff4d4f',
        item: '未检测到 X-Frame-Options 或等效 CSP frame-ancestors',
        suggestion: '设置 X-Frame-Options: SAMEORIGIN（或 DENY），防止站点被嵌入用于点击劫持攻击。',
      });
    } else {
      headersTable.push({
        level: '良好',
        levelColor: '#52c41a',
        item: `有 ${xFrameCount} 个域名配置了 X-Frame-Options`,
        suggestion: '持续保持；对于现代浏览器，建议在 CSP 中同时配置 frame-ancestors。',
      });
    }

    // X-Content-Type-Options
    if (xctoCount === 0) {
      headersTable.push({
        level: '警告',
        levelColor: '#faad14',
        item: '未检测到 X-Content-Type-Options: nosniff',
        suggestion: '添加该响应头，防止浏览器自动推测响应内容类型，避免 MIME 类型滥用导致的攻击。',
      });
    } else {
      headersTable.push({
        level: '良好',
        levelColor: '#52c41a',
        item: `有 ${xctoCount} 个域名启用了 nosniff 保护`,
        suggestion: '保持配置。',
      });
    }

    // Referrer-Policy
    if (refPolCount === 0) {
      headersTable.push({
        level: '建议',
        levelColor: '#faad14',
        item: '未检测到 Referrer-Policy',
        suggestion: '配置 Referrer-Policy: strict-origin-when-cross-origin 或 no-referrer-when-downgrade，限制 referrer 信息泄露。',
      });
    }

    // Permissions-Policy
    if (permPolCount === 0) {
      headersTable.push({
        level: '建议',
        levelColor: '#1890ff',
        item: '未检测到 Permissions-Policy（原 Feature Policy）',
        suggestion: '禁用不必要的浏览器 API：geolocation=(), camera=(), microphone=() 等，减少潜在攻击面。',
      });
    }

    // Cookie 安全属性
    if (cookieSecureCount > 0 && cookieSecureCount < domainsChecked) {
      headersTable.push({
        level: '警告',
        levelColor: '#faad14',
        item: `Cookie Secure 属性未全面覆盖（${cookieSecureCount}/${domainsChecked}）`,
        suggestion: '所有在 HTTPS 上传输的 Cookie 都应设置 Secure 属性，避免 HTTP 场景下被窃取。',
      });
    }
    if (cookieHttpOnlyCount > 0 && cookieHttpOnlyCount < domainsChecked) {
      headersTable.push({
        level: '警告',
        levelColor: '#faad14',
        item: `Cookie HttpOnly 属性未全面覆盖（${cookieHttpOnlyCount}/${domainsChecked}）`,
        suggestion: '业务相关 Cookie 应启用 HttpOnly，防止 XSS 成功后脚本读取会话信息。',
      });
    }
    if (cookieSameSiteCount > 0 && cookieSameSiteCount < domainsChecked) {
      headersTable.push({
        level: '建议',
        levelColor: '#722ed1',
        item: `Cookie SameSite 属性未全面覆盖（${cookieSameSiteCount}/${domainsChecked}）`,
        suggestion: '设置 SameSite=Lax 或 Strict，防范跨站请求伪造（CSRF）和跨站泄漏。',
      });
    }
  }

  const headersPriority: 'high' | 'medium' | 'low' =
    domainsChecked > 0 && (hstsCount === 0 || cspCount === 0 || xFrameCount === 0)
      ? 'high'
      : domainsChecked > 0
        ? 'medium'
        : 'low';

  advice.push({
    query_id: ctx.query_id,
    category: 'findings',
    title: '七、HTTP 安全响应头分析',
    content:
      domainsChecked > 0
        ? `HTTP 安全响应头是服务器返回的一组安全策略指令，用于防御 XSS、点击劫持、内容嗅探等攻击，保护用户浏览器安全访问网站内容。`
        : `当前未检测到可用于响应头分析的子域名数据，以下为通用建议。`,
    data: { table: headersTable },
    priority: headersPriority,
  });

  // ========== 八、邮件安全（SPF / DMARC / DKIM）分析 ==========
  const mailTable: AdviceData['table'] = [];
  const mail = ctx.mail_sec;

  if (!mail) {
    mailTable.push({
      level: '信息',
      levelColor: '#8c8c8c',
      item: '未获取到邮件安全配置数据',
      suggestion: '重新触发查询流程，系统将自动检测 SPF、DMARC 及 DKIM。',
    });
  } else {
    // SPF 分析
    if (!mail.has_spf) {
      mailTable.push({
        level: '高危',
        levelColor: '#ff4d4f',
        item: '未检测到 SPF（Sender Policy Framework）记录',
        suggestion:
          '在域名根域添加 TXT 记录：v=spf1 include:_spf.example.com ~all 或 -all。~all 表示软失败（邮件仍可接收，但标为可疑），-all 表示严格失败（非授权 IP 发送的邮件将被拒收）。',
      });
    } else {
      const spfPolicy = (mail.spf_policy || '').toLowerCase();
      if (spfPolicy.includes('?all') || spfPolicy === 'unknown') {
        mailTable.push({
          level: '警告',
          levelColor: '#faad14',
          item: `SPF 策略为 "${mail.spf_policy}"（中性或未设置）`,
          suggestion: '中性策略对伪造邮件无实际防护作用。建议逐步收紧为 ~all，最终目标 -all。',
        });
      } else {
        mailTable.push({
          level: '良好',
          levelColor: '#52c41a',
          item: `SPF 已配置（策略：${mail.spf_policy}）`,
          suggestion: '保持现有 SPF 配置。注意：SPF 查询次数上限为 10 次 DNS 查找，避免 over-include。',
        });
      }
    }

    // DMARC 分析
    if (!mail.has_dmarc) {
      mailTable.push({
        level: '高危',
        levelColor: '#ff4d4f',
        item: '未检测到 DMARC（Domain-based Message Authentication, Reporting, and Conformance）记录',
        suggestion:
          '在 _dmarc.example.com 子域添加 TXT 记录：v=DMARC1; p=none; rua=mailto:dmarc@example.com。先以 p=none 收集报告，逐步升级到 p=quarantine / p=reject。',
      });
    } else {
      const policy = (mail.dmarc_policy || '').toLowerCase().trim();
      if (policy === 'none') {
        mailTable.push({
          level: '警告',
          levelColor: '#faad14',
          item: `DMARC 策略为 p=none（仅监控模式）`,
          suggestion:
            '监控模式不拦截可疑邮件。建议基于 rua 报告分析一段时间后，将策略升级为 p=quarantine（隔离），最终目标 p=reject（拒收）。',
        });
      } else if (policy === 'quarantine') {
        mailTable.push({
          level: '良好',
          levelColor: '#52c41a',
          item: `DMARC 策略为 p=quarantine（隔离模式）`,
          suggestion: '逐步提高 pct 至 100，并最终过渡到 p=reject。',
        });
      } else if (policy === 'reject') {
        mailTable.push({
          level: '最佳',
          levelColor: '#52c41a',
          item: `DMARC 策略为 p=reject（拒绝模式）`,
          suggestion: 'DMARC 配置达到最高防护级别。保持定期查看 rua 报告，及时发现异常。',
        });
      }

      if (!mail.dmarc_has_report) {
        mailTable.push({
          level: '建议',
          levelColor: '#1890ff',
          item: 'DMARC 未配置 rua 聚合报告接收地址',
          suggestion: '添加 rua=mailto:dmarc@example.com 字段，每日接收 DMARC 聚合报告，了解邮件伪造情况。',
        });
      }
    }

    // DKIM 分析
    if (!mail.has_dkim_candidates) {
      mailTable.push({
        level: '建议',
        levelColor: '#faad14',
        item: '未检测到常见 DKIM 选择器（default/selector1/google 等）',
        suggestion:
          '为关键邮件域配置 DKIM：在邮件服务商生成密钥对，在 selector._domainkey.example.com 添加包含公钥的 TXT 记录，格式为 v=DKIM1; k=rsa; p=MIIBIjANBgkqh...',
      });
    } else {
      mailTable.push({
        level: '良好',
        levelColor: '#52c41a',
        item: '检测到 DKIM 记录存在',
        suggestion: '保持 DKIM 配置有效，并定期轮换 DKIM 密钥（建议每 6~12 个月更换一次选择器）。',
      });
    }
  }

  const mailPriority: 'high' | 'medium' | 'low' =
    mail && (!mail.has_spf || !mail.has_dmarc) ? 'high' : mail && mail.has_dkim_candidates ? 'low' : 'medium';

  advice.push({
    query_id: ctx.query_id,
    category: 'findings',
    title: '八、邮件安全（SPF/DMARC/DKIM）分析',
    content: mail ? `邮件安全分析通过 SPF、DMARC、DKIM 三大协议检测，防止域名被伪造发送垃圾邮件或钓鱼邮件，保护域名邮件发送信誉。` : `邮件安全数据未就绪，以下为通用建议。`,
    data: { table: mailTable },
    priority: mailPriority,
  });

  // ========== 五、问题分析 ==========
  const findingsTable: AdviceData['table'] = [];

  if (expiredCount > 0) {
    findingsTable.push({
      level: '紧急',
      levelColor: '#ff4d4f',
      item: `发现 ${expiredCount} 张证书已过期`,
      suggestion: '立即清理并申请新证书，避免用户访问时看到安全警告',
    });
  }
  if (within30DaysCount > 0) {
    findingsTable.push({
      level: '重要',
      levelColor: '#faad14',
      item: `${within30DaysCount} 张证书将在 30 天内到期`,
      suggestion: '尽快启动续期流程，设置自动续期',
    });
  }

  if (httpsRate < 20) {
    findingsTable.push({
      level: '高危',
      levelColor: '#ff4d4f',
      item: `HTTPS 覆盖率仅 ${httpsRate}%，绝大多数子域名使用 HTTP 明文传输`,
      suggestion: '优先为核心域名配置 HTTPS，防范中间人攻击',
    });
  } else if (httpsRate < 50) {
    findingsTable.push({
      level: '警告',
      levelColor: '#faad14',
      item: `HTTPS 覆盖率 ${httpsRate}%，超过一半子域名缺乏加密`,
      suggestion: '逐步补充 HTTPS 覆盖，从关键业务开始',
    });
  } else if (httpsRate < 100 && ctx.subdomains.length > 0) {
    findingsTable.push({
      level: '建议',
      levelColor: '#1890ff',
      item: `HTTPS 覆盖率 ${httpsRate}%，${ctx.subdomains.length - httpsEnabled} 个子域名待补充`,
      suggestion: '完善 HTTPS 覆盖，提升整体安全性',
    });
  } else if (ctx.subdomains.length > 0) {
    findingsTable.push({
      level: '良好',
      levelColor: '#52c41a',
      item: '所有子域名均已启用 HTTPS',
      suggestion: '保持现有运维节奏，定期复核',
    });
  }

  // TLS 版本安全分析
  if (tls10Support > 0) {
    findingsTable.push({
      level: '风险',
      levelColor: '#ff4d4f',
      item: `${tls10Support} 个节点（${tls10Rate}%）仍支持 TLS 1.0，存在已知安全漏洞`,
      suggestion: '在服务器配置中禁用 TLS 1.0',
    });
  }
  if (tls11Support > 0) {
    findingsTable.push({
      level: '风险',
      levelColor: '#ff4d4f',
      item: `${tls11Support} 个节点（${tls11Rate}%）仍支持 TLS 1.1，存在已知安全漏洞`,
      suggestion: '在服务器配置中禁用 TLS 1.1',
    });
  }

  // TLS 1.3 现代化程度分析
  if (tls13Rate < 30 && httpsEnabled > 0) {
    findingsTable.push({
      level: '优化',
      levelColor: '#722ed1',
      item: `TLS 1.3 支持率仅 ${tls13Rate}%，协议现代化程度偏低`,
      suggestion: '升级服务器配置，开启 TLS 1.3 支持',
    });
  } else if (tls13Rate >= 30 && tls13Rate < 80 && httpsEnabled > 0) {
    findingsTable.push({
      level: '提升',
      levelColor: '#1890ff',
      item: `TLS 1.3 支持率 ${tls13Rate}%，仍有提升空间`,
      suggestion: '继续升级服务器以获得更好安全性和性能',
    });
  } else if (tls13Rate >= 80 && httpsEnabled > 0) {
    findingsTable.push({
      level: '良好',
      levelColor: '#52c41a',
      item: `TLS 1.3 支持率达到 ${tls13Rate}%，协议现代化程度较高`,
      suggestion: '保持现有配置，关注后续升级',
    });
  }

  // 国密合规
  if (gmCertCount === 0 && ctx.certificates.length > 0) {
    findingsTable.push({
      level: '合规',
      levelColor: '#1890ff',
      item: '未检测到国密 SM2 证书',
      suggestion: '如涉及等保测评或密评要求，建议补充部署',
    });
  } else if (gmCertCount > 0) {
    findingsTable.push({
      level: '合规',
      levelColor: '#52c41a',
      item: `已部署 ${gmCertCount} 张国密证书，满足国密合规要求`,
      suggestion: '继续保持国密证书的有效性',
    });
  }

  // 性能问题
  if (slowResponseCount > 0) {
    findingsTable.push({
      level: '性能',
      levelColor: '#faad14',
      item: `${slowResponseCount} 个子域名响应时间超过 500ms`,
      suggestion: '排查网络延迟或 CDN 配置问题',
    });
  }

  if (findingsTable.length === 0) {
    findingsTable.push({
      level: '总结',
      levelColor: '#52c41a',
      item: '整体安全态势良好，各项核心指标正常',
      suggestion: '建议保持现有运维节奏，定期复核即可',
    });
  }

  advice.push({
    query_id: ctx.query_id,
    category: 'findings',
    title: '九、其他问题分析',
    content: `共发现 ${findingsTable.length} 项需要关注的问题，请根据优先级及时处理。`,
    data: { table: findingsTable },
    priority: overallPriority,
  });

  // ========== 六、其他处置建议 ==========
  const suggestionsTable: AdviceData['table'] = [];
  let suggestionNum = 1;

  if (expiredCount > 0) {
    suggestionsTable.push({
      level: `${suggestionNum}`,
      levelColor: '#ff4d4f',
      item: `立即处理过期证书`,
      suggestion: `马上清理已过期的 ${expiredCount} 张证书，为仍在使用的域名申请新证书并完成部署`,
    });
    suggestionNum++;
  }
  if (within30DaysCount > 0) {
    suggestionsTable.push({
      level: `${suggestionNum}`,
      levelColor: '#faad14',
      item: `尽快完成证书续期`,
      suggestion: `在本月内为即将到期的 ${within30DaysCount} 张证书完成续期，可设置自动续期避免遗忘`,
    });
    suggestionNum++;
  }
  if (httpsRate < 100 && ctx.subdomains.length > 0) {
    suggestionsTable.push({
      level: `${suggestionNum}`,
      levelColor: '#1890ff',
      item: `补充 HTTPS 覆盖`,
      suggestion: `为剩余 ${ctx.subdomains.length - httpsEnabled} 个未启用 HTTPS 的子域名配置证书，可从核心业务域名开始`,
    });
    suggestionNum++;
  }
  if (tls10Support > 0 || tls11Support > 0) {
    suggestionsTable.push({
      level: `${suggestionNum}`,
      levelColor: '#ff4d4f',
      item: `禁用 TLS 1.0/1.1`,
      suggestion: `在服务器配置中关闭 TLS 1.0 和 TLS 1.1，仅保留 TLS 1.2 及以上版本`,
    });
    suggestionNum++;
  }
  if (tls13Rate < 80 && httpsEnabled > 0) {
    suggestionsTable.push({
      level: `${suggestionNum}`,
      levelColor: '#722ed1',
      item: `升级 TLS 1.3`,
      suggestion: `升级 Nginx 或 Apache 至最新版本，开启 TLS 1.3 支持，可提升安全性和连接速度`,
    });
    suggestionNum++;
  }

  suggestionsTable.push({
    level: `${suggestionNum}`,
    levelColor: '#8c8c8c',
    item: `长期安全治理`,
    suggestion: `部署 ACME 自动续期机制，配置 HSTS 响应头，并接入 WAF 防护`,
  });
  suggestionNum++;
  suggestionsTable.push({
    level: `${suggestionNum}`,
    levelColor: '#8c8c8c',
    item: `建立运维台账`,
    suggestion: `建立证书管理清单和到期日历，每月复核一次整体状态，实现常态化运营`,
  });

  advice.push({
    query_id: ctx.query_id,
    category: 'suggestion',
    title: '十、其他处置建议',
    content: `共 ${suggestionsTable.length} 项其他处置建议，请按优先级逐步落实。`,
    data: { table: suggestionsTable },
    priority: overallPriority,
  });

  return advice;
}
