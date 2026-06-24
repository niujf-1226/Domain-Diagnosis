'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import {
  Layout,
  Table,
  Tag,
  Button,
  Space,
  Typography,
  Modal,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  ArrowLeftOutlined,
  DeleteOutlined,
  ReloadOutlined,
  EyeOutlined,
  PlusOutlined,
} from '@ant-design/icons';

const { Header, Content } = Layout;
const { Title, Text } = Typography;

interface QueryRecord {
  id: string;
  input: string;
  input_type: string;
  status: string;
  created_at: string;
  subdomain_count?: number;
  certificate_count?: number;
  advice_count?: number;
}

export default function HistoryPage() {
  const [records, setRecords] = useState<QueryRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [deletingInput, setDeletingInput] = useState<string>('');
  const [deleting, setDeleting] = useState(false);
  const limit = 20;

  useEffect(() => {
    // 页面加载时滚动到顶部
    window.scrollTo(0, 0);
  }, []);

  useEffect(() => {
    async function fetchData() {
      setLoading(true);
      try {
        const res = await fetch(`/api/history?page=${page}&limit=${limit}`);
        const data = await res.json();
        if (data.records) setRecords(data.records);
        if (data.total) setTotal(data.total);
      } catch (e) {
        console.error('Failed to fetch history:', e);
      } finally {
        setLoading(false);
      }
    }
    fetchData();
  }, [page]);

  async function handleDelete(id: string) {
    try {
      setDeleting(true);
      await fetch(`/api/history?id=${id}`, { method: 'DELETE' });
      setRecords((prev) => prev.filter((r) => r.id !== id));
      setTotal((prev) => prev - 1);
      setDeleteModalOpen(false);
      setDeletingId(null);
      setDeletingInput('');
    } catch (e) {
      console.error('Delete failed:', e);
    } finally {
      setDeleting(false);
    }
  }

  function openDeleteModal(record: QueryRecord) {
    setDeletingId(record.id);
    setDeletingInput(record.input);
    setDeleteModalOpen(true);
  }

  function cancelDeleteModal() {
    setDeleteModalOpen(false);
    setDeletingId(null);
    setDeletingInput('');
  }

  async function handleReanalyze(id: string) {
    try {
      await fetch(`/api/report/${id}/reanalyze`, { method: 'POST' });
      window.location.href = `/report/${id}`;
    } catch (e) {
      console.error('Reanalyze failed:', e);
    }
  }

  const columns: ColumnsType<QueryRecord> = [
    {
      title: '目标',
      dataIndex: 'input',
      key: 'input',
      width: 200,
      ellipsis: true,
      render: (v: string) => (
        <Text strong style={{ fontFamily: 'monospace', color: '#fff' }}>
          {v}
        </Text>
      ),
    },
    {
      title: '类型',
      dataIndex: 'input_type',
      key: 'input_type',
      width: 110,
      render: (v: string) => (
        <Text style={{ color: 'rgba(255,255,255,0.85)' }}>
          {v === 'domain' ? '🌐 域名' : '📍 IP'}
        </Text>
      ),
    },
    {
      title: '子域名',
      dataIndex: 'subdomain_count',
      key: 'subdomain_count',
      width: 100,
      render: (v?: number) => (
        <Text style={{ color: 'rgba(255,255,255,0.85)' }}>{v ?? '-'}</Text>
      ),
    },
    {
      title: '证书',
      dataIndex: 'certificate_count',
      key: 'certificate_count',
      width: 100,
      render: (v?: number) => (
        <Text style={{ color: 'rgba(255,255,255,0.85)' }}>{v ?? '-'}</Text>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 190,
      render: (v: string) => (
        <Text style={{ color: 'rgba(255,255,255,0.7)' }}>
          {new Date(v).toLocaleString('zh-CN')}
        </Text>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 110,
      render: (v: string) => {
        const colors: Record<string, string> = {
          completed: 'green',
          processing: 'blue',
          failed: 'red',
        };
        const labels: Record<string, string> = {
          completed: '已完成',
          processing: '处理中',
          failed: '失败',
        };
        return <Tag color={colors[v]}>{labels[v] || v}</Tag>;
      },
    },
    {
      title: '操作',
      key: 'action',
      width: 120,
      render: (_, record) => (
        <Space size="middle">
          <Link href={`/report/${record.id}`} passHref legacyBehavior>
            <Button type="link" size="small" icon={<EyeOutlined />} onClick={(e) => e.stopPropagation()} />
          </Link>
          {record.status === 'completed' && (
            <Button
              type="link"
              size="small"
              icon={<ReloadOutlined />}
              onClick={(e) => { e.stopPropagation(); handleReanalyze(record.id); }}
            />
          )}
          <Button
            type="link"
            size="small"
            danger
            icon={<DeleteOutlined />}
            onClick={(e) => { e.stopPropagation(); openDeleteModal(record); }}
          />
        </Space>
      ),
    },
  ];

  return (
    <Layout style={{ minHeight: '100vh', background: 'transparent', color: '#fff' }}>
      <Header style={{
        position: 'fixed',
        top: 0,
        left: 0,
        right: 0,
        zIndex: 100,
        padding: '0 24px',
        height: 56,
        lineHeight: 1,
        background: 'rgba(10, 15, 28, 0.5)',
        backdropFilter: 'blur(8px)',
        borderBottom: '1px solid rgba(255,255,255,0.05)',
        display: 'flex',
        alignItems: 'center',
      }}>
        <div style={{ maxWidth: 1200, margin: '0 auto', width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <Button onClick={() => window.history.back()} style={{ borderRadius: 6 }}>← 返回</Button>
          <Text style={{
            fontSize: 14,
            fontWeight: 500,
            background: 'linear-gradient(180deg, #ffffff 0%, #a5b4fc 100%)',
            backgroundClip: 'text',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
          }}>企业域名安全诊断系统</Text>
        </div>
      </Header>
      <Content style={{ padding: '72px 24px 88px', position: 'relative', zIndex: 1 }}>
        <div style={{ maxWidth: 1200, margin: '0 auto' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 16,
              marginBottom: 20,
            }}
          >
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'center',
                lineHeight: 1.4,
              }}
            >
              <Title level={4} style={{ color: '#fff', margin: 0, fontSize: 16 }}>
                历史记录
              </Title>
              <Text style={{ color: 'rgba(255,255,255,0.5)', fontSize: 12 }}>
                共 {total} 条
              </Text>
            </div>
          </div>
          <div style={{ overflowX: 'auto', WebkitOverflowScrolling: 'touch' }}>
            <div style={{
              background: 'rgba(255,255,255,0.03)',
              border: '1px solid rgba(255,255,255,0.08)',
              borderRadius: 12,
              display: 'inline-block',
              minWidth: '100%',
            }}>
              <Table
                dataSource={records}
                columns={columns}
                rowKey="id"
                loading={loading}
                size="large"
                pagination={{
                  current: page,
                  pageSize: limit,
                  total,
                  onChange: (p) => setPage(p),
                  showSizeChanger: false,
                  pageSizeOptions: [],
                }}
                locale={{ emptyText: '暂无历史记录' }}
                style={{ minWidth: 800 }}
                onRow={(record) => ({
                  onClick: () => {
                    window.location.href = `/report/${record.id}`;
                  },
                  style: { cursor: 'pointer' },
                })}
              />
            </div>
          </div>
          <style>{`
            .ant-table-tbody > tr:hover > td {
              background: rgba(99, 102, 241, 0.08) !important;
            }
          `}</style>
        </div>
      </Content>

      {/* 吸底操作栏 */}
      <div style={{
        position: 'fixed',
        bottom: 0,
        left: 0,
        right: 0,
        height: 64,
        zIndex: 100,
        background: 'rgba(10, 15, 28, 0.5)',
        backdropFilter: 'blur(8px)',
        borderTop: '1px solid rgba(255,255,255,0.05)',
        padding: '0 24px',
        display: 'flex',
        justifyContent: 'center',
        alignItems: 'center',
        gap: '12px',
      }}>
        <Link href="/">
          <Button type="primary" icon={<PlusOutlined />} size="middle" style={{ boxShadow: 'none' }}>
            添加新域名
          </Button>
        </Link>
      </div>

      <Modal
        title="确认删除记录"
        open={deleteModalOpen}
        onOk={() => deletingId && handleDelete(deletingId)}
        onCancel={cancelDeleteModal}
        okText="确认删除"
        cancelText="取消"
        confirmLoading={deleting}
        centered
        okButtonProps={{ danger: true, style: { boxShadow: 'none' } }}
        cancelButtonProps={{ style: { boxShadow: 'none' } }}
        maskClosable={false}
        destroyOnClose
      >
        <p style={{ margin: '8px 0 0', color: 'rgba(255,255,255,0.75)', lineHeight: 1.7 }}>
          确定要删除目标
          <span
            style={{
              color: '#fff',
              fontWeight: 600,
              margin: '0 4px',
              fontFamily: 'monospace',
            }}
          >
            {deletingInput}
          </span>
          的查询记录吗？
        </p>
        <p style={{ margin: '4px 0 0', color: 'rgba(255,255,255,0.5)', fontSize: 13 }}>
          删除后不可恢复，请谨慎操作。
        </p>
      </Modal>
    </Layout>
  );
}
