import { NextRequest, NextResponse } from 'next/server';
import { v4 as uuidv4 } from 'uuid';
import db from '@/lib/db';
import { processQuery } from '@/lib/query-engine';
import type { Query, WhoisInfo, Subdomain, SSLCertificate, Company, SecurityAdvice } from '@/lib/types';

function isValidDomain(input: string): boolean {
  const domainRegex = /^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
  return domainRegex.test(input);
}

function isValidIP(input: string): boolean {
  const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
  return ipRegex.test(input);
}

// POST - 创建新查询
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { input } = body;

    if (!input) {
      return NextResponse.json({ error: '缺少输入参数' }, { status: 400 });
    }

    const inputType = isValidIP(input) ? 'ip' : isValidDomain(input) ? 'domain' : null;

    if (!inputType) {
      return NextResponse.json({ error: '无效的域名或IP地址格式' }, { status: 400 });
    }

    const queryId = uuidv4();

    db.prepare(`
      INSERT INTO queries (id, input, input_type, status, created_at)
      VALUES (?, ?, ?, 'pending', ?)
    `).run(queryId, input, inputType, new Date().toISOString());

    // 异步处理 - 不等待返回
    processQuery(queryId, input, inputType).catch((err) => {
      console.error('Background query failed:', err);
    });

    return NextResponse.json({
      query_id: queryId,
      status: 'processing',
    });
  } catch (error) {
    console.error('API error:', error);
    return NextResponse.json({ error: '服务器内部错误' }, { status: 500 });
  }
}

// GET - 获取查询列表或单个查询
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const id = searchParams.get('id');

    if (id) {
      // 获取单个查询详情
      const query = db.prepare('SELECT * FROM queries WHERE id = ?').get(id) as Query | undefined;

      if (!query) {
        return NextResponse.json({ error: '查询不存在' }, { status: 404 });
      }

      // 读取进度
      const progress = db.prepare('SELECT * FROM query_progress WHERE query_id = ? ORDER BY rowid').all(id);

      const whois = db.prepare('SELECT * FROM whois_info WHERE query_id = ?').get(id) as WhoisInfo | undefined;
      if (whois && typeof whois.name_servers === 'string') {
        try {
          whois.name_servers = JSON.parse(whois.name_servers);
        } catch {
          whois.name_servers = [];
        }
      }

      const subdomains = db.prepare('SELECT * FROM subdomains WHERE query_id = ?').all(id) as Subdomain[];

      const certificates = db.prepare(
        'SELECT * FROM ssl_certificates WHERE query_id = ? ORDER BY is_expired ASC, COALESCE(expiration_date, created_at) DESC'
      ).all(id) as SSLCertificate[];
      for (const cert of certificates) {
        if (typeof cert.subject_alternative_names === 'string') {
          try {
            cert.subject_alternative_names = JSON.parse(cert.subject_alternative_names);
          } catch {
            cert.subject_alternative_names = [];
          }
        }
      }

      const company = db.prepare('SELECT * FROM companies WHERE query_id = ?').get(id) as Company | undefined;
      const security_advice = db.prepare(
        "SELECT * FROM security_advice WHERE query_id = ? ORDER BY CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END"
      ).all(id) as SecurityAdvice[];

      // —— 新增：返回新模块数据（用于前端分析）
      const security_header_checks = db.prepare(
        'SELECT * FROM security_header_checks WHERE query_id = ?'
      ).all(id);
      const dns_record_checks = db.prepare(
        'SELECT * FROM dns_record_checks WHERE query_id = ?'
      ).all(id);
      const email_security_checks = db.prepare(
        'SELECT * FROM email_security_checks WHERE query_id = ?'
      ).all(id);

      return NextResponse.json({
        query,
        progress,
        whois,
        subdomains,
        certificates,
        company,
        security_advice,
        security_header_checks,
        dns_record_checks,
        email_security_checks,
      });
    }

    // 返回最近查询列表
    const queries = db.prepare(`
      SELECT q.*, 
        (SELECT COUNT(*) FROM subdomains s WHERE s.query_id = q.id) as subdomain_count,
        (SELECT COUNT(*) FROM ssl_certificates c WHERE c.query_id = q.id) as certificate_count
      FROM queries q
      ORDER BY q.created_at DESC
      LIMIT 50
    `).all();

    return NextResponse.json({ queries });
  } catch (error) {
    console.error('API error:', error);
    return NextResponse.json({ error: '服务器内部错误' }, { status: 500 });
  }
}
