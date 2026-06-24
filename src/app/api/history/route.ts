import { NextRequest, NextResponse } from 'next/server';
import db from '@/lib/db';

// GET - 获取历史记录列表（支持分页）
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const page = parseInt(searchParams.get('page') || '1', 10);
    const limit = parseInt(searchParams.get('limit') || '20', 10);
    const offset = (page - 1) * limit;

    const queries = db.prepare(`
      SELECT q.id, q.input, q.input_type, q.status, q.created_at, q.completed_at,
        (SELECT COUNT(*) FROM subdomains s WHERE s.query_id = q.id) as subdomain_count,
        (SELECT COUNT(*) FROM ssl_certificates c WHERE c.query_id = q.id) as certificate_count,
        (SELECT COUNT(*) FROM security_advice a WHERE a.query_id = q.id) as advice_count
      FROM queries q
      ORDER BY q.created_at DESC
      LIMIT ? OFFSET ?
    `).all(limit, offset);

    const totalResult = db.prepare('SELECT COUNT(*) as total FROM queries').get() as { total: number };

    return NextResponse.json({
      records: queries,
      total: totalResult?.total || 0,
      page,
      limit,
    });
  } catch (error) {
    console.error('API error:', error);
    return NextResponse.json({ error: '服务器内部错误' }, { status: 500 });
  }
}

// DELETE - 删除记录
export async function DELETE(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const id = searchParams.get('id');

    if (!id) {
      return NextResponse.json({ error: '缺少ID参数' }, { status: 400 });
    }

    const result = db.prepare('DELETE FROM queries WHERE id = ?').run(id);

    if ((result.changes || 0) === 0) {
      return NextResponse.json({ error: '记录不存在' }, { status: 404 });
    }

    return NextResponse.json({ success: true });
  } catch (error) {
    console.error('API error:', error);
    return NextResponse.json({ error: '服务器内部错误' }, { status: 500 });
  }
}

// PATCH - 更新记录（touch 更新时间戳）
export async function PATCH(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const id = searchParams.get('id');
    const body = await request.json();

    if (!id) {
      return NextResponse.json({ error: '缺少ID参数' }, { status: 400 });
    }

    // touch 操作：更新 created_at 为当前时间，让记录排序到首位
    if (body.touch) {
      const now = new Date().toISOString();
      db.prepare('UPDATE queries SET created_at = ? WHERE id = ?').run(now, id);
      return NextResponse.json({ success: true, created_at: now });
    }

    return NextResponse.json({ error: '未知操作' }, { status: 400 });
  } catch (error) {
    console.error('API error:', error);
    return NextResponse.json({ error: '服务器内部错误' }, { status: 500 });
  }
}
