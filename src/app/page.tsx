'use client';

import { useState, useEffect } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import {
  Layout,
  Input,
  Button,
  Card,
  Tag,
  Space,
  Typography,
  theme,
  Modal,
} from 'antd';
import {
  SafetyCertificateOutlined,
  SearchOutlined,
  ScanOutlined,
  FileProtectOutlined,
  SafetyOutlined,
  TeamOutlined,
  ThunderboltOutlined,
  ClockCircleOutlined,
  ClusterOutlined,
  BulbOutlined,
} from '@ant-design/icons';

const { Header, Content, Footer } = Layout;
const { Title, Paragraph, Text } = Typography;

interface RecentQuery {
  id: string;
  input: string;
  input_type: string;
  status: string;
  created_at: string;
  subdomain_count?: number;
  certificate_count?: number;
}

const FEATURES = [
  { icon: <ClusterOutlined />, title: '域名资产盘点', desc: 'WHOIS、子域名、企业信息一站式汇总' },
  { icon: <SafetyCertificateOutlined />, title: '网站安全分析', desc: 'SSL 证书、CT 日志、备案合规全面检测' },
  { icon: <BulbOutlined />, title: '优化方案制定', desc: '基于行业特性自动生成专业安全建议' },
];

const STATUS_TAG: Record<string, { color: string; text: string }> = {
  completed: { color: 'green', text: '已完成' },
  processing: { color: 'blue', text: '处理中' },
  failed: { color: 'red', text: '失败' },
  pending: { color: 'default', text: '等待中' },
};

function getStatusTag(status: string) {
  const s = STATUS_TAG[status] || STATUS_TAG.pending;
  return <Tag color={s.color}>{s.text}</Tag>;
}

export default function HomePage() {
  const [input, setInput] = useState('');
  const [isValid, setIsValid] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [recentQueries, setRecentQueries] = useState<RecentQuery[]>([]);
  const [duplicateModalOpen, setDuplicateModalOpen] = useState(false);
  const [duplicateRecord, setDuplicateRecord] = useState<RecentQuery | null>(null);
  const router = useRouter();

  useEffect(() => {
    // 页面加载时滚动到顶部
    window.scrollTo(0, 0);
  }, []);

  useEffect(() => {
    const domainRegex = /^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
    const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
    setIsValid(domainRegex.test(input.trim()) || ipRegex.test(input.trim()));
  }, [input]);

  useEffect(() => {
    async function fetchRecent() {
      try {
        const res = await fetch('/api/query');
        const data = await res.json();
        if (data.queries) {
          setRecentQueries(data.queries.slice(0, 5));
        }
      } catch (error) {
        console.error('Failed to fetch recent queries:', error);
      }
    }
    fetchRecent();
  }, []);

  async function handleSearch(value: string) {
    const trimmed = value.trim();
    const domainRegex = /^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
    const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (!domainRegex.test(trimmed) && !ipRegex.test(trimmed)) {
      return;
    }
    if (isLoading) return;

    // 检查是否已存在历史记录
    const existing = recentQueries.find(q => q.input === trimmed);
    if (existing) {
      setDuplicateRecord(existing);
      setDuplicateModalOpen(true);
      return;
    }

    // 不存在，直接查询
    await doSearch(trimmed);
  }

  async function doSearch(trimmed: string) {
    setIsLoading(true);
    try {
      const res = await fetch('/api/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ input: trimmed }),
      });
      const data = await res.json();
      if (data.query_id) {
        router.push(`/report/${data.query_id}`);
      }
    } catch (error) {
      console.error('Query failed:', error);
      setIsLoading(false);
    }
  }

  async function handleViewExisting() {
    if (duplicateRecord) {
      router.push(`/report/${duplicateRecord.id}`);
    }
    setDuplicateModalOpen(false);
    setDuplicateRecord(null);
  }

  async function handleRequery() {
    if (duplicateRecord) {
      try {
        // 调用重新分析API
        await fetch(`/api/report/${duplicateRecord.id}/reanalyze`, {
          method: 'POST',
        });
        // 跳转到报告详情页面
        router.push(`/report/${duplicateRecord.id}`);
      } catch (error) {
        console.error('Requery failed:', error);
      }
    }
    setDuplicateModalOpen(false);
    setDuplicateRecord(null);
    setInput('');
  }

  return (
    <Layout style={{ minHeight: '100vh', background: 'transparent', position: 'relative' }}>
      <Content
        style={{
          padding: '120px 24px 88px 24px',
          position: 'relative',
          zIndex: 1,
          minHeight:
            recentQueries.length > 0 ? 'auto' : 'calc(100vh - 64px - 64px)',
          display: recentQueries.length > 0 ? 'block' : 'flex',
          flexDirection: 'column',
          justifyContent: recentQueries.length > 0 ? 'flex-start' : 'center',
        }}
      >
        <div
          style={{
            maxWidth: 820,
            margin: '0 auto',
            width: '100%',
          }}
        >
          {/* 标题区 */}
          <div style={{ textAlign: 'center', marginBottom: 40 }}>
            <Tag style={{
              fontSize: 13,
              padding: '8px 20px',
              marginBottom: 28,
              background: 'linear-gradient(135deg, rgba(255, 215, 0, 0.35) 0%, rgba(255, 193, 7, 0.25) 50%, rgba(255, 170, 0, 0.2) 100%)',
              border: '2px solid rgba(255, 215, 0, 0.6)',
              borderColor: '#ffd700',
              color: '#ffd700',
              fontWeight: 600,
              borderRadius: 20,
              boxShadow: '0 4px 15px rgba(255, 215, 0, 0.3), inset 0 1px 0 rgba(255, 255, 255, 0.4)',
              textShadow: '0 1px 2px rgba(0, 0, 0, 0.2)',
              letterSpacing: 1,
            }}>
              专业级域名安全检测工具
            </Tag>
            <Title level={1} style={{
              marginBottom: 16,
              fontSize: 'clamp(28px, 5vw, 44px)',
              background: 'linear-gradient(180deg, #ffffff 0%, #a5b4fc 100%)',
              backgroundClip: 'text',
              WebkitBackgroundClip: 'text',
              WebkitTextFillColor: 'transparent',
            }}>
              企业域名安全诊断系统
            </Title>
            <Paragraph style={{ color: 'rgba(255,255,255,0.6)', fontSize: 16, marginBottom: 0 }}>
              输入域名或公网 IP 地址，一键全域深度诊断，快速输出专业网站安全分析报告
            </Paragraph>
          </div>

          {/* 查询表单 */}
          <Card
            style={{
              marginBottom: 32,
              background: 'rgba(255,255,255,0.03)',
              border: '1px solid rgba(255,255,255,0.08)',
              borderRadius: 12,
            }}
            styles={{ body: { padding: 24 } }}
          >
            <Input.Search
              size="large"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="输入域名（如：xinnet.com）或公网 IP 地址"
              enterButton={
                <Button
                  type="primary"
                  size="large"
                  icon={<ThunderboltOutlined />}
                  loading={isLoading}
                  style={{ boxShadow: 'none' }}
                >
                  立即诊断
                </Button>
              }
              onSearch={handleSearch}
              status={input && !isValid ? 'error' : ''}
              style={{ fontSize: 16, boxShadow: 'none !important' }}
              prefix={<SearchOutlined style={{ color: 'rgba(255,255,255,0.45)' }} />}
              allowClear
              autoFocus
              styles={{
                input: { outline: 'none !important' },
              }}
              className="search-remove-focus-ring"
            />
            <style>{`
              .search-remove-focus-ring .ant-input,
              .search-remove-focus-ring .ant-input-affix-wrapper,
              .search-remove-focus-ring .ant-input-search,
              .search-remove-focus-ring .ant-input-search .ant-input-lg {
                box-shadow: none !important;
                outline: none !important;
              }
              .search-remove-focus-ring .ant-input:focus,
              .search-remove-focus-ring .ant-input:focus-visible,
              .search-remove-focus-ring .ant-input-affix-wrapper:focus,
              .search-remove-focus-ring .ant-input-affix-wrapper:focus-within,
              .search-remove-focus-ring .ant-input-affix-wrapper-focused {
                box-shadow: none !important;
                outline: none !important;
              }
            `}</style>
            {input && !isValid && (
              <Paragraph
                type="danger"
                style={{ marginTop: 12, marginBottom: 0, fontSize: 13 }}
              >
                请输入有效的域名（如 example.com）或 IP 地址（如 8.8.8.8）
              </Paragraph>
            )}
          </Card>

          {/* 功能特性 */}
          <div style={{ marginBottom: 32 }}>
            <Title level={4} style={{ color: '#fff', marginBottom: 16 }}>
              核心能力
            </Title>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(3, 1fr)',
                gap: 12,
              }}
            >
              {FEATURES.map((f, i) => (
                <div
                  key={i}
                  className="glare-card"
                  onMouseMove={(e) => {
                    const rect = e.currentTarget.getBoundingClientRect();
                    const mx = ((e.clientX - rect.left) / rect.width) * 100;
                    const my = ((e.clientY - rect.top) / rect.height) * 100;
                    e.currentTarget.style.setProperty('--mx', `${mx}%`);
                    e.currentTarget.style.setProperty('--my', `${my}%`);
                  }}
                  onMouseLeave={(e) => {
                    e.currentTarget.style.setProperty('--mx', '50%');
                    e.currentTarget.style.setProperty('--my', '50%');
                  }}
                  style={{
                    position: 'relative',
                    background: 'rgba(255,255,255,0.03)',
                    border: '1px solid rgba(255,255,255,0.08)',
                    borderRadius: 10,
                    padding: 16,
                    overflow: 'hidden',
                    transition: 'border-color 200ms ease',
                  }}
                >
                  <div
                    className="glare-overlay"
                    style={{
                      position: 'absolute',
                      inset: 0,
                      pointerEvents: 'none',
                      background:
                        'radial-gradient(circle at var(--mx, 50%) var(--my, 50%), rgba(99,102,241,0.18), rgba(99,102,241,0.04) 40%, transparent 70%)',
                      opacity: 0,
                      transition: 'opacity 300ms ease',
                      borderRadius: 10,
                    }}
                  />
                  <Space orientation="vertical" size={6} style={{ width: '100%', position: 'relative', zIndex: 1 }}>
                    <span style={{ color: '#6366f1', fontSize: 20 }}>{f.icon}</span>
                    <span style={{ color: '#fff', fontWeight: 600 }}>{f.title}</span>
                    <span style={{ color: 'rgba(255,255,255,0.5)', fontSize: 12 }}>
                      {f.desc}
                    </span>
                  </Space>
                </div>
              ))}
            </div>
            <style>{`
              .glare-card:hover {
                border-color: rgba(99,102,241,0.35);
              }
              .glare-card:hover .glare-overlay {
                opacity: 1;
              }
            `}</style>
          </div>

          {/* 最近查询 */}
          {recentQueries.length > 0 && (
            <div style={{ maxWidth: 1200, width: '100%', margin: '0 auto' }}>
              <Card
                title={
                  <Space>
                    <ClockCircleOutlined /> 查询记录
                  </Space>
                }
                extra={
                  <Link href="/history">
                    <Button
                      type="primary"
                      size="small"
                      ghost
                      style={{
                        fontWeight: 600,
                        paddingInline: 16,
                        borderColor: 'rgba(99,102,241,0.55)',
                        color: '#a5b4fc',
                        background: 'rgba(99,102,241,0.12)',
                      }}
                    >
                      历史记录
                    </Button>
                  </Link>
                }
                style={{
                  background: 'rgba(255,255,255,0.03)',
                  border: '1px solid rgba(255,255,255,0.08)',
                  borderRadius: 12,
                }}
                styles={{ header: { borderBottom: 'none' } }}
                styles={{ body: { padding: 0 } }}
              >
                {/* 替换废弃的 List 组件 */}
                <div style={{ borderTop: '1px solid rgba(255,255,255,0.06)' }}>
                  {recentQueries.map((query) => (
                    <div
                      key={query.id}
                      style={{
                        padding: '12px 24px',
                        transition: 'background 0.2s ease',
                        cursor: 'pointer',
                        borderBottom: '1px solid rgba(255,255,255,0.06)',
                        display: 'flex',
                        alignItems: 'center',
                      }}
                      onMouseEnter={(e) => e.currentTarget.style.background = 'rgba(99, 102, 241, 0.08)'}
                      onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
                    >
                      <Link
                        href={`/report/${query.id}`}
                        style={{ flex: 1, display: 'flex', alignItems: 'center', gap: 12 }}
                      >
                        <span style={{ color: '#6366f1', fontSize: 16 }}>
                          {query.input_type === 'domain' ? '🌐' : '📍'}
                        </span>
                        <Space orientation="vertical" size={2} style={{ flex: 1 }}>
                          <Text
                            copyable={{ tooltips: ['点击复制', '已复制'] }}
                            style={{ color: '#fff', fontFamily: 'monospace', fontSize: 14, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                          >
                            {query.input}
                          </Text>
                          <span style={{ color: 'rgba(255,255,255,0.4)', fontSize: 12 }}>
                            {new Date(query.created_at).toLocaleString('zh-CN')}
                          </span>
                        </Space>
                      </Link>
                      <Space size="middle">
                        {query.certificate_count ? (
                          <Text style={{ color: 'rgba(255,255,255,0.45)' }}>
                            {query.certificate_count} 证书
                          </Text>
                        ) : null}
                        {getStatusTag(query.status)}
                      </Space>
                    </div>
                  ))}
                </div>
              </Card>
            </div>
          )}
        </div>
      </Content>

      <Footer
        style={{
          height: 64,
          lineHeight: '64px',
          textAlign: 'center',
          background: 'rgba(10, 15, 28, 0.5)',
          backdropFilter: 'blur(8px)',
          WebkitBackdropFilter: 'blur(8px)',
          color: 'rgba(255,255,255,0.55)',
          borderTop: '1px solid rgba(255,255,255,0.06)',
          padding: '0 24px',
          position: 'fixed',
          bottom: 0,
          left: 0,
          right: 0,
          zIndex: 1000,
        }}
      >
        <Text style={{ color: 'rgba(255,255,255,0.55)', fontSize: 13 }}>
          Copyright © 1993-2026 北京新网数码信息技术有限公司 版权所有
        </Text>
      </Footer>

      <Modal
        open={duplicateModalOpen}
        onCancel={() => { setDuplicateModalOpen(false); setDuplicateRecord(null); }}
        title="查询记录已存在"
        centered
        footer={[
          <Button key="view" onClick={handleViewExisting} style={{ boxShadow: 'none' }}>
            查看记录
          </Button>,
          <Button key="requery" type="primary" onClick={handleRequery} style={{ boxShadow: 'none' }}>
            再次查询
          </Button>,
        ]}
      >
        <p style={{ margin: '8px 0 0', color: 'rgba(255,255,255,0.75)', lineHeight: 1.7 }}>
          该域名/IP 已有查询记录，您可以直接查看或重新发起查询。
        </p>
        <p style={{ margin: '4px 0 0', color: 'rgba(255,255,255,0.5)', fontSize: 13 }}>
          目标：<span style={{ color: '#fff', fontWeight: 600, fontFamily: 'monospace' }}>{duplicateRecord?.input}</span>
        </p>
      </Modal>
    </Layout>
  );
}
