import { NextRequest, NextResponse } from 'next/server';
import db from '@/lib/db';

// GET - 导出查询报告为HTML，前端将其转为PDF
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const id = searchParams.get('id');

    if (!id) {
      return NextResponse.json({ error: '缺少ID参数' }, { status: 400 });
    }

    // 获取查询数据
    const query = db.prepare('SELECT * FROM queries WHERE id = ?').get(id) as {
      id: string;
      input: string;
      input_type: string;
      status: string;
      created_at: string;
      completed_at?: string;
    } | undefined;

    if (!query) {
      return NextResponse.json({ error: '查询不存在' }, { status: 404 });
    }

    const whois = db.prepare('SELECT * FROM whois_info WHERE query_id = ?').get(id) as
      | {
          domain: string;
          registrar?: string;
          registrant?: string;
          name_servers?: string;
          creation_date?: string;
          expiration_date?: string;
          status?: string;
          '备案信息'?: string;
        }
      | undefined;

    const subdomains = db.prepare('SELECT * FROM subdomains WHERE query_id = ?').all(id) as {
      subdomain: string;
      has_https: number;
      ip_address?: string;
    }[];

    const certificates = db.prepare(
      'SELECT * FROM ssl_certificates WHERE query_id = ? ORDER BY is_expired ASC, COALESCE(expiration_date, created_at) DESC'
    ).all(id) as {
      subdomain: string;
      brand?: string;
      encryption_algorithm?: string;
      certificate_type?: string;
      domain_type?: string;
      expiration_date?: string;
      organization_name?: string;
      issuer?: string;
      serial_number?: string;
      subject_alternative_names?: string;
      created_at?: string;
      is_expired: number;
      is_gm_cert?: number;
      source: string;
    }[];

    const company = db.prepare('SELECT * FROM companies WHERE query_id = ?').get(id) as
      | {
          name?: string;
          source: string;
          unified_social_credit_code?: string;
          legal_person?: string;
          registered_capital?: string;
          establishment_date?: string;
          business_status?: string;
          address?: string;
        }
      | undefined;

    const securityAdvice = db.prepare(
      "SELECT * FROM security_advice WHERE query_id = ? ORDER BY CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END"
    ).all(id) as { category: string; title: string; content: string; priority: string }[];

    // 生成HTML报告
    const html = generateHTMLReport({
      query,
      whois,
      subdomains,
      certificates,
      company,
      securityAdvice,
    });

    return new NextResponse(html, {
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Disposition': `attachment; filename="report-${query.input}-${Date.now()}.html"`,
      },
    });
  } catch (error) {
    console.error('API error:', error);
    return NextResponse.json({ error: '服务器内部错误' }, { status: 500 });
  }
}

function escapeHtml(text: string | undefined | null): string {
  if (!text) return '-';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

interface ReportData {
  query: {
    input: string;
    input_type: string;
    created_at: string;
    completed_at?: string;
    status: string;
  };
  whois?: {
    domain: string;
    registrar?: string;
    registrant?: string;
    name_servers?: string;
    creation_date?: string;
    expiration_date?: string;
    status?: string;
    '备案信息'?: string;
  };
  subdomains: {
    subdomain: string;
    has_https: number;
    ip_address?: string;
  }[];
  certificates: {
    subdomain: string;
    brand?: string;
    encryption_algorithm?: string;
    certificate_type?: string;
    domain_type?: string;
    expiration_date?: string;
    organization_name?: string;
    issuer?: string;
    serial_number?: string;
    subject_alternative_names?: string;
    created_at?: string;
    is_expired: number;
    is_gm_cert?: number;
    source: string;
  }[];
  company?: {
    name?: string;
    source: string;
    unified_social_credit_code?: string;
    legal_person?: string;
    registered_capital?: string;
    establishment_date?: string;
    business_status?: string;
    address?: string;
  };
  securityAdvice: {
    category: string;
    title: string;
    content: string;
    priority: string;
  }[];
}

function generateHTMLReport(data: ReportData): string {
  const now = new Date().toLocaleString('zh-CN');
  const validCerts = data.certificates.filter((c) => !c.is_expired).length;
  const expiredCerts = data.certificates.filter((c) => c.is_expired).length;
  const gmCerts = data.certificates.filter((c) => c.is_gm_cert).length;

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>域名安全分析报告 - ${data.query.input}</title>
<style>
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    background: #f8f9fa;
    color: #333;
    margin: 0;
    padding: 20px;
    line-height: 1.6;
  }
  .report-container {
    max-width: 1000px;
    margin: 0 auto;
    background: #fff;
    border-radius: 12px;
    box-shadow: 0 4px 20px rgba(0,0,0,0.08);
    overflow: hidden;
  }
  .header {
    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
    color: white;
    padding: 40px;
  }
  .header h1 { margin: 0 0 10px 0; font-size: 28px; }
  .header .subtitle { font-size: 14px; opacity: 0.9; }
  .header .meta { margin-top: 15px; font-size: 13px; opacity: 0.85; }
  .section { padding: 30px 40px; border-bottom: 1px solid #eee; }
  .section:last-child { border-bottom: none; }
  .section-title {
    font-size: 20px;
    font-weight: 600;
    color: #2c3e50;
    margin: 0 0 20px 0;
    padding-bottom: 10px;
    border-bottom: 2px solid #667eea;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .info-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
    font-size: 14px;
  }
  .info-item { display: flex; flex-direction: column; gap: 4px; }
  .info-item .label { color: #666; font-size: 12px; }
  .info-item .value { color: #333; font-weight: 500; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
    margin-top: 10px;
  }
  th {
    background: #f5f6fa;
    padding: 12px;
    text-align: left;
    font-weight: 600;
    color: #555;
    border-bottom: 2px solid #ddd;
  }
  td { padding: 12px; border-bottom: 1px solid #eee; vertical-align: top; }
  tr:hover { background: #fafbfc; }
  .badge {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: 500;
  }
  .badge-green { background: #d4edda; color: #155724; }
  .badge-red { background: #f8d7da; color: #721c24; }
  .badge-yellow { background: #fff3cd; color: #856404; }
  .badge-blue { background: #cce5ff; color: #004085; }
  .badge-purple { background: #e2d5f1; color: #5a32a8; }
  .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin: 20px 0; }
  .stat-card {
    background: #f8f9fa;
    padding: 20px;
    border-radius: 8px;
    text-align: center;
  }
  .stat-card .num { font-size: 28px; font-weight: 700; color: #667eea; }
  .stat-card .label { font-size: 13px; color: #666; margin-top: 5px; }
  .advice-item {
    background: #f8f9fa;
    border-left: 4px solid #667eea;
    padding: 15px 20px;
    margin-bottom: 12px;
    border-radius: 0 8px 8px 0;
  }
  .advice-item.high { border-left-color: #dc3545; }
  .advice-item.medium { border-left-color: #ffc107; }
  .advice-item.low { border-left-color: #17a2b8; }
  .advice-title { font-weight: 600; color: #333; margin-bottom: 5px; }
  .advice-content { font-size: 13px; color: #555; }
  .advice-cat {
    display: inline-block;
    padding: 2px 8px;
    background: #e9ecef;
    border-radius: 4px;
    font-size: 11px;
    color: #666;
    margin-right: 8px;
  }
  .footer { padding: 20px 40px; text-align: center; font-size: 12px; color: #999; background: #f8f9fa; }
  ul { margin: 5px 0; padding-left: 20px; }
  li { margin: 3px 0; }
  @media print {
    body { background: white; padding: 0; }
    .report-container { box-shadow: none; border-radius: 0; }
  }
</style>
</head>
<body>
<div class="report-container">
  <div class="header">
    <h1>🔐 域名安全分析报告</h1>
    <div class="subtitle">目标：${escapeHtml(data.query.input)}</div>
    <div class="meta">
      查询类型：${data.query.input_type === 'domain' ? '域名' : 'IP'} ｜ 
      创建时间：${escapeHtml(data.query.created_at)} ｜ 
      状态：${data.query.status === 'completed' ? '✅ 已完成' : data.query.status}
    </div>
  </div>

  <div class="section">
    <h2 class="section-title">📊 查询概览</h2>
    <div class="stats">
      <div class="stat-card">
        <div class="num">${data.subdomains.length}</div>
        <div class="label">子域名</div>
      </div>
      <div class="stat-card">
        <div class="num">${validCerts}</div>
        <div class="label">有效证书</div>
      </div>
      <div class="stat-card">
        <div class="num">${expiredCerts}</div>
        <div class="label">过期证书</div>
      </div>
      <div class="stat-card">
        <div class="num">${gmCerts}</div>
        <div class="label">国密证书</div>
      </div>
    </div>
  </div>

  ${data.whois ? `
  <div class="section">
    <h2 class="section-title">🌐 WHOIS 注册信息</h2>
    <div class="info-grid">
      <div class="info-item"><span class="label">域名</span><span class="value">${escapeHtml(data.whois.domain)}</span></div>
      <div class="info-item"><span class="label">注册商</span><span class="value">${escapeHtml(data.whois.registrar)}</span></div>
      <div class="info-item"><span class="label">注册人</span><span class="value">${escapeHtml(data.whois.registrant)}</span></div>
      <div class="info-item"><span class="label">状态</span><span class="value">${escapeHtml(data.whois.status)}</span></div>
      <div class="info-item"><span class="label">创建时间</span><span class="value">${escapeHtml(data.whois.creation_date)}</span></div>
      <div class="info-item"><span class="label">到期时间</span><span class="value">${escapeHtml(data.whois.expiration_date)}</span></div>
      <div class="info-item" style="grid-column: span 2;"><span class="label">DNS 服务器</span><span class="value">${escapeHtml(
        (() => {
          try {
            const ns = typeof data.whois?.name_servers === 'string' ? JSON.parse(data.whois.name_servers) : data.whois?.name_servers;
            return Array.isArray(ns) && ns.length ? ns.join(', ') : '-';
          } catch { return '-'; }
        })()
      )}</span></div>
      ${data.whois['备案信息'] ? `<div class="info-item" style="grid-column: span 2;"><span class="label">备案信息</span><span class="value">${escapeHtml(data.whois['备案信息'])}</span></div>` : ''}
    </div>
  </div>
  ` : ''}

  ${data.subdomains.length > 0 ? `
  <div class="section">
    <h2 class="section-title">🔍 子域名列表</h2>
    <table>
      <thead>
        <tr>
          <th>序号</th>
          <th>子域名</th>
          <th>IP 地址</th>
          <th>HTTPS</th>
        </tr>
      </thead>
      <tbody>
        ${data.subdomains
          .map(
            (s, i) => `
        <tr>
          <td>${i + 1}</td>
          <td>${escapeHtml(s.subdomain)}</td>
          <td>${escapeHtml(s.ip_address)}</td>
          <td>${s.has_https ? '<span class="badge badge-green">已启用</span>' : '<span class="badge badge-red">未启用</span>'}</td>
        </tr>`
          )
          .join('')}
      </tbody>
    </table>
  </div>
  ` : ''}

  ${data.certificates.length > 0 ? `
  <div class="section">
    <h2 class="section-title">🔒 SSL 证书详情</h2>
    <table>
      <thead>
        <tr>
          <th>序号</th>
          <th>域名</th>
          <th>来源</th>
          <th>证书品牌</th>
          <th>加密算法</th>
          <th>证书类型</th>
          <th>域名类型</th>
          <th>组织名称</th>
          <th>到期时间</th>
          <th>状态</th>
        </tr>
      </thead>
      <tbody>
        ${data.certificates
          .slice(0, 100)
          .map(
            (c, i) => `
        <tr>
          <td>${i + 1}</td>
          <td>${escapeHtml(c.subdomain)}</td>
          <td><span class="badge badge-blue">${c.source === 'ctlog' ? 'CT日志' : '直接查询'}</span></td>
          <td>${escapeHtml(c.brand)}${c.is_gm_cert ? ' <span class="badge badge-purple">国密</span>' : ''}</td>
          <td>${escapeHtml(c.encryption_algorithm)}</td>
          <td>${escapeHtml(c.certificate_type)}</td>
          <td>${escapeHtml(c.domain_type)}</td>
          <td>${escapeHtml(c.organization_name)}</td>
          <td>${escapeHtml(c.expiration_date)}</td>
          <td>${c.is_expired ? '<span class="badge badge-red">已过期</span>' : '<span class="badge badge-green">有效</span>'}</td>
        </tr>`
          )
          .join('')}
      </tbody>
    </table>
    ${data.certificates.length > 100 ? `<p style="color:#999; font-size:12px; margin-top:10px;">注：共 ${data.certificates.length} 条，显示前 100 条</p>` : ''}
  </div>
  ` : ''}

  ${data.company ? `
  <div class="section">
    <h2 class="section-title">🏢 企业工商信息</h2>
    <div class="info-grid">
      <div class="info-item"><span class="label">公司名称</span><span class="value">${escapeHtml(data.company.name)}</span></div>
      <div class="info-item"><span class="label">数据来源</span><span class="value">${escapeHtml(data.company.source === 'crm' ? '公司CRM系统' : '企查查')}</span></div>
      <div class="info-item"><span class="label">统一社会信用代码</span><span class="value">${escapeHtml(data.company.unified_social_credit_code)}</span></div>
      <div class="info-item"><span class="label">法定代表人</span><span class="value">${escapeHtml(data.company.legal_person)}</span></div>
      <div class="info-item"><span class="label">注册资本</span><span class="value">${escapeHtml(data.company.registered_capital)}</span></div>
      <div class="info-item"><span class="label">成立时间</span><span class="value">${escapeHtml(data.company.establishment_date)}</span></div>
      <div class="info-item"><span class="label">经营状态</span><span class="value">${escapeHtml(data.company.business_status)}</span></div>
      <div class="info-item"><span class="label">注册地址</span><span class="value">${escapeHtml(data.company.address)}</span></div>
    </div>
  </div>
  ` : ''}

  ${data.securityAdvice.length > 0 ? `
  <div class="section">
    <h2 class="section-title">🛡️ 安全优化建议</h2>
    ${data.securityAdvice
      .map(
        (a) => `
    <div class="advice-item ${a.priority.toLowerCase()}">
      <div class="advice-title">
        <span class="advice-cat">${
          a.category === 'certificate' ? '证书安全' :
          a.category === 'subdomain' ? '子域名' :
          a.category === 'cloud' ? '云服务' :
          a.category === 'basic' ? '基础安全' : a.category
        }</span>
        ${escapeHtml(a.title)}
        <span class="badge ${a.priority === 'high' ? 'badge-red' : a.priority === 'medium' ? 'badge-yellow' : 'badge-blue'}" style="margin-left:8px">
          ${a.priority === 'high' ? '高优先级' : a.priority === 'medium' ? '中优先级' : '低优先级'}
        </span>
      </div>
      <div class="advice-content">${escapeHtml(a.content)}</div>
    </div>`
      )
      .join('')}
  </div>
  ` : ''}

  <div class="footer">
    生成时间：${now} ｜ 本报告由证书速查分析平台自动生成 ｜ 仅供参考
  </div>
</div>
</body>
</html>`;
}
