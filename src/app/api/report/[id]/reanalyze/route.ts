import { NextRequest, NextResponse } from 'next/server';
import db from '@/lib/db';
import { processQuery } from '@/lib/query-engine';

// POST /api/report/[id]/reanalyze - 重新分析已有查询
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;

    const query = db.prepare('SELECT * FROM queries WHERE id = ?').get(id) as
      | { id: string; input: string; input_type: 'domain' | 'ip'; status: string }
      | undefined;

    if (!query) {
      return NextResponse.json({ error: '查询不存在' }, { status: 404 });
    }

    if (query.status === 'processing') {
      return NextResponse.json({ error: '查询正在处理中' }, { status: 400 });
    }

    // 更新查询时间为当前时间，使其移到历史记录第一位
    db.prepare('UPDATE queries SET created_at = ? WHERE id = ?').run(new Date().toISOString(), id);

    // 清理旧的关联数据并异步重新处理
    db.prepare('DELETE FROM security_advice WHERE query_id = ?').run(id);
    db.prepare('DELETE FROM ssl_certificates WHERE query_id = ?').run(id);
    db.prepare('DELETE FROM subdomains WHERE query_id = ?').run(id);
    db.prepare('DELETE FROM whois_info WHERE query_id = ?').run(id);
    db.prepare('DELETE FROM companies WHERE query_id = ?').run(id);
    db.prepare('DELETE FROM query_progress WHERE query_id = ?').run(id);

    // 使用共享的查询引擎进行异步重新分析
    processQuery(id, query.input, query.input_type).catch((err) => {
      console.error('Reanalyze failed:', err);
    });

    return NextResponse.json({
      query_id: id,
      status: 'processing',
    });
  } catch (error) {
    console.error('API error:', error);
    return NextResponse.json({ error: '服务器内部错误' }, { status: 500 });
  }
}
