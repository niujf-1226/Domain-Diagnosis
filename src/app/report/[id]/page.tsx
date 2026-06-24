'use client';

import { useState, useEffect, useMemo, useRef } from 'react';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import {
  Layout,
  Table,
  Descriptions,
  Card,
  Row,
  Col,
  Statistic,
  Tag,
  Button,
  Space,
  Typography,
  Alert,
  Spin,
  Segmented,
  Empty,
  Tooltip,
  Divider,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  SafetyCertificateOutlined,
  GlobalOutlined,
  TeamOutlined,
  SolutionOutlined,
  FundOutlined,
  ReloadOutlined,
  WarningFilled,
  LockOutlined,
  CheckCircleFilled,
  CloseCircleFilled,
  FilterOutlined,
  LoadingOutlined,
  FilePdfOutlined,
} from '@ant-design/icons';
import { generateSecurityAdvice } from '@/lib/security-advice';

const { Header, Content } = Layout;
const { Title, Text } = Typography;

interface QueryData {
  id: string;
  input: string;
  input_type: string;
  status: string;
  created_at: string;
  completed_at?: string;
  error_message?: string;
}

// 行业推断：根据域名关键字或公司名推断行业
function inferIndustry(domain: string): string {
  const text = domain.toLowerCase();
  const rules: Array<{ keywords: string[]; name: string }> = [
    { keywords: ['gov', 'government', '政务', '政府'], name: '政府机关' },
    { keywords: ['edu', 'school', '大学', '学院', '学校'], name: '事业单位 / 教育' },
    { keywords: ['bank', '金融', 'insurance', '保险', '证券', 'fund'], name: '金融保险' },
    { keywords: ['energy', '电力', '石油', '能源', 'power', 'sinopec', 'petrochina'], name: '能源 / 电力' },
    { keywords: ['hospital', 'health', 'medical', '医院', '医疗'], name: '医疗卫生' },
    { keywords: ['shop', 'mall', 'store', '电商', '购物', 'tmall', 'jd', 'taobao'], name: '电子商务' },
    { keywords: ['tech', '科技', 'software', '软件', 'cloud', '云'], name: '互联网 / 信息技术' },
    { keywords: ['media', 'news', '新闻', '视频', 'tv', '广播'], name: '文化传媒' },
    { keywords: ['manufacturing', '制造', '工业', 'factory'], name: '制造业' },
    { keywords: ['logistics', 'express', '物流', '快递'], name: '交通运输 / 物流' },
  ];
  for (const r of rules) {
    if (r.keywords.some((k) => text.includes(k.toLowerCase()))) {
      return r.name;
    }
  }
  return '综合类企业';
}

// 企业模拟数据
function getMockCompany(domain: string) {
  const domainName = domain.replace(/\.\w+$/, '');
  const industry = inferIndustry(domain);
  return {
    name: `${domainName.charAt(0).toUpperCase()}${domainName.slice(1)} 科技公司`,
    source: 'crm' as const,
    unified_social_credit_code: '91110000XXXXXXXXXX',
    legal_person: '张某某',
    registered_capital: '10000万元人民币',
    establishment_date: '2000-01-01',
    business_status: '存续（在营、开业、在册）',
    address: '北京市海淀区中关村大街1号',
    industry_code: 'I65 软件和信息技术服务业',
    industry,
    region: '北京市海淀区',
    website: `https://www.${domain}`,
    phone: '010-12345678',
    email: 'contact@example.com',
  };
}

// WHOIS状态字段解释（常见 EPP 状态码）
function explainWhoisStatus(status: string): string {
  if (!status || status === '-') return '-';
  const explanations: Record<string, string> = {
    clientTransferProhibited: '客户端禁止转移（注册商锁定）',
    clientHold: '客户端保留（可能未验证邮箱）',
    clientDeleteProhibited: '客户端禁止删除',
    clientRenewProhibited: '客户端禁止续费',
    clientUpdateProhibited: '客户端禁止更新',
    serverTransferProhibited: '服务器禁止转移',
    serverDeleteProhibited: '服务器禁止删除',
    serverHold: '服务器保留',
    serverRenewProhibited: '服务器禁止续费',
    serverUpdateProhibited: '服务器禁止更新',
    pendingTransfer: '等待转移',
    pendingDelete: '等待删除（赎回期）',
    pendingRenewal: '等待续费',
    autoRenewPeriod: '自动续期',
    inactive: '未激活',
    active: '正常',
    ok: '正常',
    REDACTED_FOR_PRIVACY: '隐私保护',
  };
  const parts = String(status).split(/\s+|[;,\/]/);
  for (const p of parts) {
    const trimmed = p.trim().toUpperCase();
    const matchKey = Object.keys(explanations).find(
      (k) => k.toUpperCase() === trimmed || trimmed.includes(k.toUpperCase())
    );
    if (matchKey) return explanations[matchKey];
  }
  return status;
}

export default function ReportPage() {
  const params = useParams();
  const id = typeof params?.id === 'string' ? params.id : String(params?.id);

  const [query, setQuery] = useState<QueryData | null>(null);
  const [whois, setWhois] = useState<any>(null);
  const [subdomains, setSubdomains] = useState<any[]>([]);
  const [certificates, setCertificates] = useState<any[]>([]);
  const [company, setCompany] = useState<any>(null);
  const [securityAdvice, setSecurityAdvice] = useState<any[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [useMockCompany, setUseMockCompany] = useState(false);

  // 筛选器
  const [expiryFilter, setExpiryFilter] = useState<string>('notExpired'); // notExpired | soon | expired | all
  const [standardFilter, setStandardFilter] = useState<string>('all'); // all | international | gm
  const [isExporting, setIsExporting] = useState(false);
  const [showAllData, setShowAllData] = useState(false);

  // PDF导出函数
  const reportRef = useRef<HTMLDivElement>(null);
  const [pdfExportTitle, setPdfExportTitle] = useState('');

  const handleExportPDF = async () => {
    if (!reportRef.current || isExporting) return;
    setIsExporting(true);
    setPdfExportTitle(`${query?.input || ''} 安全诊断报告`);

    // 强制让所有表格不分页、全部展开
    setShowAllData(true);

    // 等待 React 完成状态更新 + DOM 重新渲染
    // React 18+ 的 setState 是异步的，需要多轮 flush 才能保证 DOM 更新
    await new Promise<void>((resolve) => {
      // 先等两帧让 React 开始处理
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          // 再保底等 1500ms，确保大量行渲染完成
          setTimeout(resolve, 1500);
        });
      });
    });

    try {
      const html2canvas = (await import('html2canvas')).default;
      const { jsPDF } = await import('jspdf');

      window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
      await new Promise(resolve => setTimeout(resolve, 300));

      const element = reportRef.current;
      const elementHeight = element.scrollHeight;
      const elementWidth = element.scrollWidth;

      const maxSegmentHeight = 8000;
      const needSegment = elementHeight > maxSegmentHeight;

      await new Promise(resolve => setTimeout(resolve, 200));

      let finalCanvas: HTMLCanvasElement;

      if (!needSegment) {
        finalCanvas = await html2canvas(element, {
          scale: 2,
          useCORS: true,
          logging: false,
          backgroundColor: '#0A0F1C',
          windowWidth: elementWidth,
          windowHeight: elementHeight,
        });
      } else {
        const segments: HTMLCanvasElement[] = [];
        let currentY = 0;

        while (currentY < elementHeight) {
          const segmentHeight = Math.min(maxSegmentHeight, elementHeight - currentY);

          const canvas = await html2canvas(element, {
            scale: 2,
            useCORS: true,
            logging: false,
            backgroundColor: '#0A0F1C',
            y: currentY,
            height: segmentHeight,
            windowWidth: elementWidth,
            windowHeight: elementHeight,
          });

          segments.push(canvas);
          currentY += segmentHeight;
        }

        const totalHeight = segments.reduce((sum, c) => sum + c.height, 0);
        const totalWidth = segments[0].width;

        const mergedCanvas = document.createElement('canvas');
        mergedCanvas.width = totalWidth;
        mergedCanvas.height = totalHeight;
        const mergedCtx = mergedCanvas.getContext('2d');
        if (mergedCtx) {
          let offsetY = 0;
          for (const segment of segments) {
            mergedCtx.drawImage(segment, 0, offsetY);
            offsetY += segment.height;
          }
        }

        finalCanvas = mergedCanvas;
      }

      // 纵向 A4 页面，内容宽度 = 页面宽度，高度自适应内容比例
      const pdfWidth = 210; // A4 纵向宽度 mm
      const canvasWidthPx = finalCanvas.width;
      const canvasHeightPx = finalCanvas.height;
      const pdfHeight = (canvasHeightPx * pdfWidth) / canvasWidthPx;

      const imgData = finalCanvas.toDataURL('image/png');

      const pdf = new jsPDF({
        orientation: 'portrait',
        unit: 'mm',
        format: [pdfWidth, pdfHeight],
        compress: false,
        putOnlyUsedFonts: true,
        hotfixes: ['textarea_padding_fix'],
      });

      pdf.addImage(imgData, 'PNG', 0, 0, pdfWidth, pdfHeight);

      pdf.save(`${query?.input || 'report'}_安全诊断报告.pdf`);
    } catch (error) {
      console.error('PDF export failed:', error);
    } finally {
      setPdfExportTitle('');
      setShowAllData(false);
      setIsExporting(false);
    }
  };

  async function loadData() {
    try {
      const res = await fetch(`/api/query?id=${encodeURIComponent(id)}`);
      const data = await res.json();
      if (data.query) {
        setQuery(data.query);
        setWhois(data.whois || null);
        setSubdomains(data.subdomains || []);
        setCertificates(data.certificates || []);
        // 重新生成安全分析报告（包含新增的 HTTP 响应头/ DNS/邮件安全分析）
        const advice = generateSecurityAdvice({
          query_id: data.query.id,
          domain: data.query.input,
          certificates: data.certificates || [],
          subdomains: data.subdomains || [],
          whois: data.whois,
          companyName: data.company?.name,
          companyIndustry: data.company?.industry,
          icp_filing: data.company?.icp_filing,
          gongan_beian: data.company?.gongan_beian,
          vt_reputation: data.whois?.vt_reputation,
          vt_malicious: data.whois?.vt_malicious,
          vt_suspicious: data.whois?.vt_suspicious,
          vt_harmless: data.whois?.vt_harmless,
          vt_total: data.whois?.vt_total,
          vt_last_check: data.whois?.vt_last_check,
          caa_pass: data.whois?.caa_pass,
          caa_has_record: data.whois?.caa_has_record,
          caa_total_servers: data.whois?.caa_total_servers,
          caa_pass_servers: data.whois?.caa_pass_servers,
          caa_fail_servers: data.whois?.caa_fail_servers,
          caa_issue_cas: data.whois?.caa_issue_cas,
          caa_issue_wildcard_cas: data.whois?.caa_issue_wildcard_cas,
          caa_has_iodef: data.whois?.caa_has_iodef,
          caa_checked_at: data.whois?.caa_checked_at,
          // —— 新增：HTTP 安全响应头检测数据
          security_headers: (data.security_header_checks || []).map((h: any) => ({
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
          // —— 新增：DNS 记录审计数据
          dns_audit: (data.dns_record_checks || []).map((d: any) => ({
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
          // —— 新增：邮件安全（SPF/DMARC）
          mail_sec: (data.email_security_checks && data.email_security_checks.length > 0)
            ? {
                has_spf: data.email_security_checks[0].has_spf ?? 0,
                spf_record: data.email_security_checks[0].spf_record,
                spf_policy: data.email_security_checks[0].spf_policy,
                spf_include_count: data.email_security_checks[0].spf_include_count,
                spf_dns_lookups: data.email_security_checks[0].spf_dns_lookups,
                has_dmarc: data.email_security_checks[0].has_dmarc ?? 0,
                dmarc_record: data.email_security_checks[0].dmarc_record,
                dmarc_policy: data.email_security_checks[0].dmarc_policy,
                dmarc_percent: data.email_security_checks[0].dmarc_percent,
                dmarc_has_report: data.email_security_checks[0].dmarc_has_report ?? 0,
                has_dkim_candidates: data.email_security_checks[0].has_dkim_candidates ?? 0,
                dkim_selector_test: data.email_security_checks[0].dkim_selector_test,
                domain: data.email_security_checks[0].domain,
                checked_at: data.email_security_checks[0].checked_at,
              }
            : undefined,
        });
        setSecurityAdvice(advice);
        if (data.company) {
          setCompany(data.company);
          setUseMockCompany(false);
        } else {
          setUseMockCompany(true);
          setCompany(getMockCompany(data.query.input || 'example.com'));
        }
      }
    } catch (e) {
      console.error('Failed to fetch report:', e);
    } finally {
      setIsLoading(false);
    }
  }

  useEffect(() => {
    // 页面加载时滚动到顶部
    window.scrollTo(0, 0);
  }, []);

  useEffect(() => {
    if (!id) return;
    loadData();

    const timer = setInterval(async () => {
      if (query?.status !== 'processing') {
        clearInterval(timer);
        return;
      }
      try {
        const res = await fetch(`/api/query?id=${encodeURIComponent(id)}`);
        const data = await res.json();
        if (data.query) {
          setQuery(data.query);
          setWhois(data.whois || null);
          setSubdomains(data.subdomains || []);
          setCertificates(data.certificates || []);
          // 每次轮询都重新生成完整的分析建议，确保新模块结果能实时展示
          const advice = generateSecurityAdvice({
            query_id: data.query.id,
            domain: data.query.input,
            certificates: data.certificates || [],
            subdomains: data.subdomains || [],
            whois: data.whois,
            companyName: data.company?.name,
            companyIndustry: data.company?.industry,
            icp_filing: data.company?.icp_filing,
            gongan_beian: data.company?.gongan_beian,
            vt_reputation: data.whois?.vt_reputation,
            vt_malicious: data.whois?.vt_malicious,
            vt_suspicious: data.whois?.vt_suspicious,
            vt_harmless: data.whois?.vt_harmless,
            vt_total: data.whois?.vt_total,
            vt_last_check: data.whois?.vt_last_check,
            caa_pass: data.whois?.caa_pass,
            caa_has_record: data.whois?.caa_has_record,
            caa_total_servers: data.whois?.caa_total_servers,
            caa_pass_servers: data.whois?.caa_pass_servers,
            caa_fail_servers: data.whois?.caa_fail_servers,
            caa_issue_cas: data.whois?.caa_issue_cas,
            caa_issue_wildcard_cas: data.whois?.caa_issue_wildcard_cas,
            caa_has_iodef: data.whois?.caa_has_iodef,
            caa_checked_at: data.whois?.caa_checked_at,
            security_headers: (data.security_header_checks || []).map((h: any) => ({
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
            dns_audit: (data.dns_record_checks || []).map((d: any) => ({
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
            mail_sec: (data.email_security_checks && data.email_security_checks.length > 0)
              ? {
                  has_spf: data.email_security_checks[0].has_spf ?? 0,
                  spf_record: data.email_security_checks[0].spf_record,
                  spf_policy: data.email_security_checks[0].spf_policy,
                  spf_include_count: data.email_security_checks[0].spf_include_count,
                  spf_dns_lookups: data.email_security_checks[0].spf_dns_lookups,
                  has_dmarc: data.email_security_checks[0].has_dmarc ?? 0,
                  dmarc_record: data.email_security_checks[0].dmarc_record,
                  dmarc_policy: data.email_security_checks[0].dmarc_policy,
                  dmarc_percent: data.email_security_checks[0].dmarc_percent,
                  dmarc_has_report: data.email_security_checks[0].dmarc_has_report ?? 0,
                  has_dkim_candidates: data.email_security_checks[0].has_dkim_candidates ?? 0,
                  dkim_selector_test: data.email_security_checks[0].dkim_selector_test,
                  domain: data.email_security_checks[0].domain,
                  checked_at: data.email_security_checks[0].checked_at,
                }
              : undefined,
          });
          setSecurityAdvice(advice);
          if (data.company) {
            setCompany(data.company);
            setUseMockCompany(false);
          }
        }
      } catch (e) {
        console.error('Polling failed:', e);
      }
    }, 8000);

    return () => clearInterval(timer);
  }, [id, query?.status]);

  async function handleRefresh() {
    if (isRefreshing) return;
    setIsRefreshing(true);
    try {
      const res = await fetch(`/api/report/${encodeURIComponent(id)}/reanalyze`, {
        method: 'POST',
      });
      if (res.ok) {
        window.scrollTo({ top: 0, behavior: 'smooth' });
        setTimeout(() => {
          loadData();
          setIsRefreshing(false);
        }, 2000);
      } else {
        setIsRefreshing(false);
      }
    } catch (e) {
      console.error('Refresh failed:', e);
      setIsRefreshing(false);
    }
  }

  // 统计数据
  const stats = useMemo(() => {
    const now = new Date();
    let expired = 0;
    let within30 = 0;
    let within90 = 0;
    let gmCerts = 0;

    for (const cert of certificates) {
      if (cert.is_expired || cert.is_expired === 1) expired++;
      if (cert.is_gm_cert || cert.is_gm_cert === 1) gmCerts++;
      if (cert.expiration_date) {
        try {
          const exp = new Date(cert.expiration_date);
          if (!isNaN(exp.getTime())) {
            const days = Math.ceil((exp.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));
            if (days > 0) {
              if (days <= 30) within30++;
              else if (days <= 90) within90++;
            }
          }
        } catch {
          // ignore
        }
      }
    }

    const httpsCount = subdomains.filter((s) => s.has_https || s.has_https === 1).length;
    return { expired, within30, within90, gmCerts, httpsCount };
  }, [certificates, subdomains]);

  // 计算证书的到期天数
  function getCertExpiryDays(cert: any): number | null {
    if (!cert.expiration_date) return null;
    try {
      const exp = new Date(cert.expiration_date);
      if (isNaN(exp.getTime())) return null;
      return Math.ceil((exp.getTime() - new Date().getTime()) / (1000 * 60 * 60 * 24));
    } catch {
      return null;
    }
  }

  // 判断证书是否已过期
  function isCertExpired(cert: any): boolean {
    if (cert.is_expired || cert.is_expired === 1) return true;
    const days = getCertExpiryDays(cert);
    return days !== null && days < 0;
  }

  // 判断证书是否即将到期（30天内且未过期）
  function isCertSoon(cert: any): boolean {
    if (isCertExpired(cert)) return false;
    const days = getCertExpiryDays(cert);
    return days !== null && days >= 0 && days <= 30;
  }

  // 筛选后的证书列表
  const filteredCertificates = useMemo(() => {
    let list = certificates.slice();

    // 过期状态筛选
    switch (expiryFilter) {
      case 'notExpired':
        list = list.filter((c) => !isCertExpired(c));
        break;
      case 'soon':
        list = list.filter((c) => isCertSoon(c) || isCertExpired(c));
        break;
      case 'expired':
        list = list.filter((c) => isCertExpired(c));
        break;
      case 'all':
      default:
        break;
    }

    // 国密标准筛选
    switch (standardFilter) {
      case 'gm':
        list = list.filter((c) => c.is_gm_cert || c.is_gm_cert === 1);
        break;
      case 'international':
        list = list.filter((c) => !c.is_gm_cert && c.is_gm_cert !== 1);
        break;
      case 'all':
      default:
        break;
    }

    // 按到期时间排序（最近的在前）
    list.sort((a, b) => {
      const da = getCertExpiryDays(a) ?? 9999;
      const db = getCertExpiryDays(b) ?? 9999;
      return da - db;
    });

    return showAllData ? list : list.slice(0, 100);
  }, [certificates, expiryFilter, standardFilter, showAllData]);

  // 仅 HTTPS 启用的子域名
  const httpsSubdomains = useMemo(() => {
    return subdomains.filter((s) => s.has_https || s.has_https === 1);
  }, [subdomains]);

  // TLS 版本统计
  const tlsStats = useMemo(() => {
    let tls10 = 0, tls11 = 0, tls12 = 0, tls13 = 0;
    for (const s of httpsSubdomains) {
      if (s.tls_1_0) tls10++;
      if (s.tls_1_1) tls11++;
      if (s.tls_1_2) tls12++;
      if (s.tls_1_3) tls13++;
    }
    return {
      tls10, tls11, tls12, tls13, total: httpsSubdomains.length,
      tls10Rate: Math.round((tls10 / httpsSubdomains.length) * 100),
      tls11Rate: Math.round((tls11 / httpsSubdomains.length) * 100),
      tls12Rate: Math.round((tls12 / httpsSubdomains.length) * 100),
      tls13Rate: Math.round((tls13 / httpsSubdomains.length) * 100),
    };
  }, [httpsSubdomains]);

  // 证书表格列
  const certColumns: ColumnsType<any> = [
    {
      title: '域名',
      dataIndex: 'subdomain',
      key: 'subdomain',
      width: 200,
      ellipsis: true,
    },
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      width: 90,
      render: (v: string) => <Tag>{v === 'ctlog' ? 'CT 日志' : '系统查询'}</Tag>,
    },
    {
      title: '证书类型',
      dataIndex: 'certificate_type',
      key: 'certificate_type',
      width: 80,
      render: (v: string) => <Tag color="blue">{v || 'DV'}</Tag>,
    },
    {
      title: '证书品牌',
      dataIndex: 'brand',
      key: 'brand',
      width: 100,
      render: (v: string) => {
        if (!v) return '-';
        // XinNet 新网 只显示 XinNet
        const display = v === 'XinNet 新网' ? 'XinNet' : v;
        const colorMap: Record<string, string> = {
          'DigiCert': 'blue',
          'GlobalSign': 'cyan',
          'Let\'s Encrypt': 'green',
          'Sectigo': 'orange',
          'GeoTrust': 'geekblue',
          'CFCA': 'purple',
          'GDCA': 'purple',
          'vTrus': 'purple',
          'XinNet': 'cyan',
        };
        return <Tag color={colorMap[display] || 'default'}>{display}</Tag>;
      },
    },
    {
      title: '加密算法',
      dataIndex: 'encryption_algorithm',
      key: 'encryption_algorithm',
      width: 80,
      render: (v: string) => {
        const color = v === 'SM2' ? 'purple' : v === 'ECDSA' ? 'geekblue' : 'cyan';
        return <Tag color={color}>{v || 'RSA'}</Tag>;
      },
    },
    {
      title: '域名类型',
      dataIndex: 'domain_type',
      key: 'domain_type',
      width: 80,
      render: (v: string) => {
        const map: Record<string, string> = { single: '单域名', wildcard: '通配符', multi: '多域名' };
        return <Tag color="orange">{map[v || ''] || '单域名'}</Tag>;
      },
    },
    {
      title: '签发机构',
      dataIndex: 'issuer',
      key: 'issuer',
      width: 160,
      ellipsis: true,
      render: (v: string) => {
        if (!v) return '-';
        const cnMatch = v.match(/CN=([^,]+)/);
        const cn = cnMatch ? cnMatch[1].trim() : v.split(',')[0].trim();
        return cn;
      },
    },
    {
      title: '到期时间',
      dataIndex: 'expiration_date',
      key: 'expiration_date',
      width: 150,
      render: (v: string, record: any) => {
        if (!v) return '-';
        const d = new Date(v);
        if (isNaN(d.getTime())) return v;
        const days = getCertExpiryDays(record);
        const expired = isCertExpired(record);
        const color = expired ? 'red' : days !== null && days <= 30 ? 'orange' : days !== null && days <= 90 ? 'gold' : 'green';
        const label = expired ? '已过期' : days !== null ? `${days}天后` : '-';
        return <Tag color={color}>{d.toISOString().split('T')[0]} {label}</Tag>;
      },
    },
  ];

  // 子域名表格列（含 TLS 版本）
  const subColumns: ColumnsType<any> = [
    {
      title: '子域名',
      dataIndex: 'subdomain',
      key: 'subdomain',
      width: 240,
      ellipsis: true,
    },
    {
      title: '业务',
      dataIndex: 'business',
      key: 'business',
      width: 100,
      render: (v: string, record: any) => {
        const sub = record.subdomain || '';
        const mainDomain = query?.input || '';
        // 主域名判断
        if (sub.toLowerCase() === mainDomain.toLowerCase()) {
          return <Tag style={{ border: 'none', background: 'rgba(59,130,246,0.15)', color: '#93c5fd' }}>门户网站</Tag>;
        }
        const inferMap: [RegExp, string][] = [
          [/^www\./i, '门户网站'],
          [/^pc\./i, '门户网站'],
          [/^mail\./i, '邮箱'],
          [/^webmail\./i, '邮箱'],
          [/^smtp\.|^pop\.|^pop3\.|^imap\./i, '邮箱'],
          [/^support\./i, '业务系统'],
          [/cdn/i, 'CDN'],
          [/^waf\.|^fw\.|^firewall\./i, 'WAF'],
          [/^api\.|^openapi\./i, 'API 服务'],
          [/^admin\.|^manage\.|^console\./i, '管理后台'],
          [/^m\.|^mobile\./i, '门户网站'],
          [/^test\.|^dev\.|^staging\./i, '测试环境'],
          [/^git\.|^gitlab\.|^code\./i, '代码仓库'],
          [/^db\.|^mysql\.|^redis\.|^mongo\./i, '数据库'],
          [/^vpn\.|^remote\./i, 'VPN'],
          [/^dms\.|^file\.|^docs\./i, '文档服务'],
          [/^shop\.|^mall\.|^store\./i, '电商'],
          [/^pay\.|^payment\./i, '支付'],
          [/^video\.|^live\.|^vod\./i, '视频'],
          [/^news\.|^press\./i, '资讯'],
        ];
        let found = v;
        if (!found) {
          for (const [re, name] of inferMap) {
            if (re.test(sub)) {
              found = name;
              break;
            }
          }
        }
        let bgColor = 'rgba(99,102,241,0.15)';
        let textColor = '#a5b4fc';
        if (found === '门户网站') {
          bgColor = 'rgba(59,130,246,0.15)';
          textColor = '#93c5fd';
        } else if (found === '邮箱') {
          bgColor = 'rgba(34,197,94,0.15)';
          textColor = '#86efac';
        } else if (found === '业务系统') {
          bgColor = 'rgba(168,85,247,0.15)';
          textColor = '#c4b5fd';
        } else if (found === 'CDN') {
          bgColor = 'rgba(245,158,11,0.15)';
          textColor = '#fbbf24';
        }
        return found ? (
          <Tag style={{ border: 'none', background: bgColor, color: textColor }}>{found}</Tag>
        ) : (
          <Text type="secondary">-</Text>
        );
      },
    },
    {
      title: 'IP 地址',
      dataIndex: 'ip_address',
      key: 'ip_address',
      width: 140,
      render: (v: string) => v || '-',
    },
    {
      title: '地区',
      dataIndex: 'region',
      key: 'region',
      width: 140,
      render: (v: string, record: any) => {
        const ip = record.ip_address || '';
        const regionMap: [RegExp, string][] = [
          [/^1\.|^106\.|^110\.|^111\.|^117\.|^121\.|^122\.|^124\.|^125\.|^218\.|^220\.|^221\.|^223\./, '中国大陆'],
          [/^180\.|^202\.|^203\./, '中国大陆'],
          [/^8\.8\./, '美国'],
          [/^1\.0\.1\.|^1\.1\.1\./, '美国'],
          [/^10\./, '内网'],
          [/^172\.(1[6-9]|2\d|3[01])\./, '内网'],
          [/^192\.168\./, '内网'],
          [/^127\./, '本地'],
          [/^18\.|^34\.|^35\.|^52\.|^54\.|^13\.|^3\.|^15\.|^16\./, '美国 / AWS'],
          [/^140\.|^208\.|^199\./, '美国'],
          [/^2\.|^31\.|^46\.|^51\.|^62\.|^77\.|^78\.|^79\.|^80\.|^81\.|^82\.|^83\.|^84\.|^85\.|^86\.|^87\.|^88\.|^89\.|^90\.|^91\.|^92\.|^93\.|^94\.|^95\.|^176\.|^178\.|^185\.|^188\.|^193\.|^194\.|^212\.|^213\.|^217\./, '欧洲'],
          [/^14\.|^27\.|^36\.|^39\.|^42\.|^43\.|^49\.|^58\.|^59\.|^60\.|^61\.|^101\.|^112\.|^113\.|^114\.|^115\.|^116\.|^118\.|^119\.|^120\.|^123\.|^126\.|^210\.|^211\.|^219\.|^222\./, '亚太地区'],
        ];
        let found = v;
        if (!found && ip) {
          for (const [re, name] of regionMap) {
            if (re.test(ip)) {
              found = name;
              break;
            }
          }
        }
        return found ? (
          <Tag style={{ border: 'none', background: 'rgba(82,196,26,0.12)', color: '#95de64' }}>{found}</Tag>
        ) : (
          <Text type="secondary">-</Text>
        );
      },
    },
    {
      title: '服务器环境',
      dataIndex: 'server_env',
      key: 'server_env',
      width: 150,
      render: (v: string, record: any) => {
        const env = v || record.server_env || null;
        const version = record.server_version || null;
        if (!env) return <Text type="secondary">-</Text>;
        // 不同环境用不同颜色以便区分
        const colorByEnv: Record<string, string> = {
          'Cloudflare': '#7f5af0',
          'Nginx': '#16a085',
          'Tengine': '#16a085',
          'OpenResty': '#16a085',
          'Apache': '#d35400',
          'IIS': '#2e86de',
          'Caddy': '#00b894',
          'Node.js': '#2c3e50',
          'Express': '#2c3e50',
          'Tomcat': '#8e44ad',
          'Jetty': '#8e44ad',
          'Varnish': '#e67e22',
          'HAProxy': '#e17055',
          'Envoy': '#0097e6',
          'LiteSpeed': '#27ae60',
          'OpenLiteSpeed': '#27ae60',
          'Fastly': '#722ed1',
        };
        const color = colorByEnv[env] || '#64748b';
        const display = version ? `${env} ${version}` : env;
        return (
          <Tag
            style={{
              border: `1px solid ${color}44`,
              background: `${color}18`,
              color: color,
              fontSize: 12,
              marginRight: 0,
            }}
          >
            {display}
          </Tag>
        );
      },
    },
    {
      title: '访问耗时',
      dataIndex: 'response_time',
      key: 'response_time',
      width: 90,
      align: 'center',
      render: (v: number) => {
        if (!v) return <Text type="secondary">-</Text>;
        const color = v <= 200 ? '#52c41a' : '#ff4d4f';
        return <Text style={{ color, fontSize: 12 }}>{v}ms</Text>;
      },
    },
    {
      title: 'TLS 1.0',
      dataIndex: 'tls_1_0',
      key: 'tls_1_0',
      width: 70,
      align: 'center',
      render: (v: boolean | number) =>
        v === true || v === 1 ? (
          <Tooltip title="支持 TLS 1.0（建议升级）">
            <CheckCircleFilled style={{ color: '#faad14' }} />
          </Tooltip>
        ) : v === false || v === 0 ? (
          <Tooltip title="不支持 TLS 1.0">
            <CloseCircleFilled style={{ color: '#ff4d4f' }} />
          </Tooltip>
        ) : (
          <Text type="secondary">-</Text>
        ),
    },
    {
      title: 'TLS 1.1',
      dataIndex: 'tls_1_1',
      key: 'tls_1_1',
      width: 70,
      align: 'center',
      render: (v: boolean | number) =>
        v === true || v === 1 ? (
          <Tooltip title="支持 TLS 1.1（建议升级）">
            <CheckCircleFilled style={{ color: '#faad14' }} />
          </Tooltip>
        ) : v === false || v === 0 ? (
          <Tooltip title="不支持 TLS 1.1">
            <CloseCircleFilled style={{ color: '#ff4d4f' }} />
          </Tooltip>
        ) : (
          <Text type="secondary">-</Text>
        ),
    },
    {
      title: 'TLS 1.2',
      dataIndex: 'tls_1_2',
      key: 'tls_1_2',
      width: 70,
      align: 'center',
      render: (v: boolean | number) =>
        v === true || v === 1 ? (
          <Tooltip title="支持 TLS 1.2">
            <CheckCircleFilled style={{ color: '#52c41a' }} />
          </Tooltip>
        ) : v === false || v === 0 ? (
          <Tooltip title="不支持 TLS 1.2">
            <CloseCircleFilled style={{ color: '#ff4d4f' }} />
          </Tooltip>
        ) : (
          <Text type="secondary">-</Text>
        ),
    },
    {
      title: 'TLS 1.3',
      dataIndex: 'tls_1_3',
      key: 'tls_1_3',
      width: 70,
      align: 'center',
      render: (v: boolean | number) =>
        v === true || v === 1 ? (
          <Tooltip title="支持 TLS 1.3（推荐）">
            <CheckCircleFilled style={{ color: '#52c41a' }} />
          </Tooltip>
        ) : v === false || v === 0 ? (
          <Tooltip title="不支持 TLS 1.3">
            <CloseCircleFilled style={{ color: '#ff4d4f' }} />
          </Tooltip>
        ) : (
          <Text type="secondary">-</Text>
        ),
    },
  ];

  if (isLoading && !query) {
    return (
      <Layout style={{ minHeight: '100vh', background: '#111827' }}>
        <Content style={{
          display: 'flex',
          justifyContent: 'center',
          alignItems: 'center',
          minHeight: '100vh',
          flexDirection: 'column',
          gap: 16,
          background: '#111827',
        }}>
          <Spin
            size="large"
            tip={<span style={{ color: '#ffffff', fontSize: 14, fontWeight: 400 }}>正在加载报告...</span>}
            indicator={<LoadingOutlined style={{ fontSize: 32, color: '#ffffff' }} spin />}
          />
        </Content>
      </Layout>
    );
  }

  const isProcessing = query?.status === 'processing';

  return (
    <Layout style={{ minHeight: '100vh', background: 'transparent' }}>
      {/* 顶部导航（吸顶） */}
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

      <Content style={{ padding: isExporting ? '72px 16px 32px' : '72px 16px 88px', position: 'relative', zIndex: 1 }}>
        <div
          ref={reportRef}
          className={`report-page${pdfExportTitle ? ' pdf-exporting' : ''}`}
          style={{
            maxWidth: 1200,
            margin: '0 auto',
            background: pdfExportTitle ? '#0A0F1C' : undefined,
          }}
        >
          {/* 全局 Card 透明化样式 —— 让背景动画透出 */}
          <style>{`
            .report-page .ant-card {
              background: rgba(17, 24, 39, 0.45) !important;
              border: 1px solid rgba(255, 255, 255, 0.08) !important;
            }
            /* PDF 导出时卡片更透明，让渐变背景透出 */
            .report-page.pdf-exporting .ant-card {
              background: transparent !important;
              border-color: transparent !important;
            }
            .report-page.pdf-exporting .ant-card-head {
              background: transparent !important;
              border-bottom: none !important;
            }
            .report-page.pdf-exporting .ant-table-wrapper {
              background: transparent !important;
              border: none !important;
            }
            .report-page.pdf-exporting .ant-table {
              background: transparent !important;
            }
            .report-page.pdf-exporting .ant-table-thead > tr > th {
              background: rgba(255, 255, 255, 0.03) !important;
              border-bottom: 1px solid rgba(255, 255, 255, 0.06) !important;
            }
            .report-page.pdf-exporting .ant-table-tbody > tr > td {
              border-bottom: 1px solid rgba(255, 255, 255, 0.04) !important;
            }
            .report-page.pdf-exporting .ant-table-tbody > tr.ant-table-row:hover > td,
            .report-page.pdf-exporting .ant-table-tbody > tr > td.ant-table-cell-row-hover {
              background: rgba(99, 102, 241, 0.06) !important;
            }
            .report-page.pdf-exporting .ant-descriptions-item-label,
            .report-page.pdf-exporting .ant-descriptions-item-content {
              background: transparent !important;
            }
            .report-page.pdf-exporting .ant-descriptions-view {
              border: none !important;
            }
            .report-page.pdf-exporting .ant-descriptions-item-label {
              border-right: none !important;
            }
            .report-page.pdf-exporting .ant-descriptions-item {
              border-bottom: none !important;
            }
            .report-page.pdf-exporting .ant-divider {
              border-color: rgba(255,255,255,0.06) !important;
            }
            .report-page.pdf-exporting .ant-empty-description {
              background: transparent !important;
            }
          `}</style>
          {/* 分析中提示（仅在处理中显示） */}
          {isProcessing && (
            <Alert
              type="info"
              showIcon
              style={{ marginBottom: 12, background: 'rgba(99, 102, 241, 0.15)', borderColor: '#6366f1' }}
              icon={<Spin indicator={<LoadingOutlined style={{ fontSize: 18, color: '#818cf8' }} />} />}
              message={<span style={{ color: '#ffffff', fontWeight: 500 }}>正在对域名进行检测分析，过程中页面会逐步加载检测和分析结果</span>}
              description={
                (() => {
                  const steps = [
                    { label: '域名解析', done: !!query?.input },
                    { label: 'WHOIS 查询', done: !!whois },
                    { label: 'SSL 证书检测', done: certificates.length > 0 },
                    { label: '子域名枚举', done: subdomains.length > 0 },
                    { label: 'TLS 版本探测', done: securityAdvice.length > 0 || !!company },
                    { label: '企业工商信息', done: !!company },
                  ];
                  const firstActive = steps.findIndex(s => !s.done);
                  return (
                    <div style={{ fontSize: 12, lineHeight: 1.8, color: '#e2e8f0' }}>
                      <div>受网络环境和接口性能影响，完成分析预计需要 3~5 分钟，请耐心等待…</div>
                      <div style={{ opacity: 0.95, marginTop: 6, display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {steps.map((s, idx) => (
                          <span key={idx} style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                            <span style={{
                              padding: '2px 10px',
                              borderRadius: 10,
                              background: s.done ? 'rgba(82, 196, 26, 0.18)' : idx === firstActive ? 'rgba(99, 102, 241, 0.18)' : 'rgba(148, 163, 184, 0.12)',
                              color: s.done ? '#52c41a' : idx === firstActive ? '#818cf8' : '#9ca3af',
                              fontWeight: s.done || idx === firstActive ? 500 : 400,
                              border: `1px solid ${s.done ? 'rgba(82, 196, 26, 0.4)' : idx === firstActive ? 'rgba(99, 102, 241, 0.4)' : 'rgba(148, 163, 184, 0.2)'}`,
                            }}>
                              {s.done ? '✓' : idx === firstActive ? '◐' : ''} {s.label}
                            </span>
                            {idx < steps.length - 1 && (
                              <span style={{ color: '#475569' }}>→</span>
                            )}
                          </span>
                        ))}
                      </div>
                    </div>
                  );
                })()
              }
            />
          )}

          {/* PDF导出标题（仅导出时显示） */}
          {pdfExportTitle && (
            <div style={{
              padding: '24px 10px',
              marginBottom: 16,
              borderBottom: '2px solid #374151',
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end' }}>
                <div style={{ fontSize: 24, color: '#ffffff', fontWeight: 700 }}>
                  {query?.input || ''} 安全诊断报告
                </div>
                <div style={{ fontSize: 12, color: 'rgba(255,255,255,0.5)' }}>
                  诊断时间：{query?.completed_at ? new Date(query.completed_at).toLocaleString('zh-CN') : new Date().toLocaleString('zh-CN')}
                </div>
              </div>
            </div>
          )}

          {/* 域名信息 */}
          {!pdfExportTitle && (
            <div style={{ marginBottom: 16 }}>
            <div style={{ fontSize: 18, fontWeight: 600, color: '#f1f5f9', marginBottom: 4 }}>{query?.input}</div>
            <div style={{ fontSize: 12, opacity: 0.65, color: '#94a3b8' }}>
              {query?.input_type === 'domain' ? '域名查询' : 'IP 查询'}
            </div>
          </div>
          )}

          {/* 企业信息 - 仅域名查询显示 */}
          {query?.input_type === 'domain' && (
            <Card size="small" style={{ marginBottom: 16 }} title={
              <Space>
                <TeamOutlined />
                企业工商信息
                {useMockCompany && <Tag style={{ background: 'rgba(255, 77, 79, 0.15)', borderColor: '#ff4d4f', color: '#ff4d4f' }}>模拟数据</Tag>}
              </Space>
            } styles={{ body: { padding: '12px 24px' } }}>
              <style>{`
                .report-page .ant-descriptions-item-label,
                .report-page .ant-descriptions-item-content {
                  background: transparent !important;
                }
              `}</style>
              <Descriptions column={{ xs: 1, sm: 2, md: 3 }} size="small" items={[
                { key: 'name', label: '公司名称', children: company?.name || '-' },
                { key: 'credit', label: '统一社会信用代码', children: company?.unified_social_credit_code || '-' },
                { key: 'legal', label: '法定代表人', children: company?.legal_person || '-' },
                { key: 'capital', label: '注册资本', children: company?.registered_capital || '-' },
                { key: 'establish', label: '成立日期', children: company?.establishment_date || '-' },
                { key: 'industry_name', label: '所属行业', children: (company?.industry || (company?.name ? inferIndustry(company.name) : (query?.input ? inferIndustry(query.input) : null))) || '-' },
                { key: 'industry', label: '行业代码', children: company?.industry_code || '-' },
                { key: 'bs', label: '经营状态', children: company?.business_status || '-' },
                { key: 'website', label: '公司网址', children: company?.website ? <a href={company.website} target="_blank" rel="noopener noreferrer">{company.website}</a> : '-' },
                { key: 'icp', label: 'ICP 备案号', children: company?.icp_filing || '-' },
                { key: 'gongan', label: '公安备案号', children: company?.gongan_beian || '-' },
                { key: 'phone', label: '联系电话', children: company?.phone || '-' },
                { key: 'email', label: '电子邮箱', children: company?.email || '-' },
                { key: 'region', label: '所在地区', children: company?.region || '-' },
                { key: 'addr', label: '公司地址', children: company?.address || '-', span: 2 },
              ]} />
            </Card>
          )}

          {/* WHOIS - 仅域名查询显示 */}
          {query?.input_type === 'domain' && whois && (
            <Card size="small" style={{ marginBottom: 16 }} title={<Space><FundOutlined /> 域名信息</Space>} styles={{ body: { padding: '12px 24px' } }}>
              <style>{`
                .report-page .ant-descriptions-item-label,
                .report-page .ant-descriptions-item-content {
                  background: transparent !important;
                }
              `}</style>
              <Descriptions column={{ xs: 1, sm: 2, md: 3 }} size="small" items={[
                { key: 'domain', label: '域名', children: whois.domain || '-' },
                { key: 'registrar', label: '注册商', children: whois.registrar || whois.registrar_error || '-' },
                {
                  key: 'reputation',
                  label: '域名信誉',
                  children: (() => {
                    const total = whois.vt_total || 0;
                    const mal = whois.vt_malicious || 0;
                    const sus = whois.vt_suspicious || 0;
                    const harm = whois.vt_harmless || 0;
                    const rep = whois.vt_reputation;
                    // 未检测：未配置 key 或 API 未返回引擎数据
                    if (!rep || rep === '未检测' || total === 0) {
                      return (
                        <span style={{ color: 'rgba(255,255,255,0.5)', fontSize: 12 }}>
                          未检测
                        </span>
                      );
                    }
                    let color = '#52c41a';
                    let label = rep || '安全';
                    if (rep === '恶意') color = '#ff4d4f';
                    else if (rep === '可疑') color = '#faad14';
                    return (
                      <Space size={8} wrap>
                        <Tag color={color} style={{ border: 'none' }}>{label}</Tag>
                        <span style={{ fontSize: 12, color: 'rgba(255,255,255,0.6)' }}>
                          恶意 {mal} / 可疑 {sus} / 安全 {harm} / 共 {total} 节点
                        </span>
                      </Space>
                    );
                  })(),
                },
                { key: 'status', label: '状态', children: explainWhoisStatus(whois.status || '-') },
                {
                  key: 'caa',
                  label: 'CAA 记录',
                  children: (() => {
                    const caaTotal = Number(whois.caa_total_servers || 0);
                    const caaHas = whois.caa_has_record === 1;
                    const caaPass = whois.caa_pass === 1;
                    if (caaTotal === 0 && !caaHas && whois.caa_has_record !== 0) {
                      return <span style={{ color: 'rgba(255,255,255,0.5)', fontSize: 12 }}>未检测</span>;
                    }
                    let color = '#52c41a';
                    let labelText = '通过';
                    if (!caaHas) { color = '#ff4d4f'; labelText = '未配置'; }
                    else if (!caaPass) { color = '#faad14'; labelText = '部分通过'; }
                    let cas: string[] = [];
                    try { if (typeof whois.caa_issue_cas === 'string') cas = JSON.parse(whois.caa_issue_cas); } catch { /* ignore */ }
                    return (
                      <Space size={8}>
                        <Tag color={color} style={{ border: 'none' }}>{labelText}</Tag>
                        {caaTotal > 0 && (
                          <span style={{ fontSize: 12, color: 'rgba(255,255,255,0.6)' }}>
                            {whois.caa_pass_servers || 0}/{caaTotal} 节点
                          </span>
                        )}
                        {cas.length > 0 && (
                          <span style={{ fontSize: 12, color: 'rgba(255,255,255,0.6)' }}>
                            授权：{cas.slice(0, 3).join(', ')}{cas.length > 3 ? ' 等' : ''}
                          </span>
                        )}
                      </Space>
                    );
                  })(),
                },
                {
                  key: 'expiration',
                  label: '到期时间',
                  children: (() => {
                    const v = whois.expiration_date;
                    if (!v) return '-';
                    // 兼容 ISO 格式：2026-10-09T18:20:50Z → 2026-10-09 18:20:50
                    const cleaned = String(v).replace('T', ' ').replace('Z', '').trim();
                    return cleaned;
                  })(),
                },
                {
                  key: 'ns',
                  label: 'DNS 服务器',
                  children: Array.isArray(whois.name_servers) ? whois.name_servers.join(', ') : whois.name_servers || '-',
                  span: 2,
                },
              ]} />
            </Card>
          )}

          {/* 核心指标 */}
          <Row gutter={[8, 12]} style={{ marginBottom: 16 }} align="stretch">
            <Col xs={12} sm={6} style={{ display: 'flex' }}>
              <Card size="small" style={{ flex: 1, height: '100%' }} styles={{ body: { minHeight: 88, display: 'flex', flexDirection: 'column', justifyContent: 'center' } }}>
                <Statistic
                  title={<Text type="secondary" style={{ fontSize: 12 }}>证书总数</Text>}
                  value={certificates.length}
                  valueStyle={{ fontSize: 22, color: '#818cf8' }}
                />
              </Card>
            </Col>
            {query?.input_type === 'domain' && (
              <Col xs={12} sm={6} style={{ display: 'flex' }}>
                <Card size="small" style={{ flex: 1, height: '100%' }} styles={{ body: { minHeight: 88, display: 'flex', flexDirection: 'column', justifyContent: 'center' } }}>
                  <Statistic
                    title={<Text type="secondary" style={{ fontSize: 12 }}>HTTPS 启用</Text>}
                    value={stats.httpsCount}
                    suffix={<Text type="secondary" style={{ fontSize: 11 }}>/ {subdomains.length}</Text>}
                    valueStyle={{ fontSize: 22, color: '#73d13d' }}
                  />
                </Card>
              </Col>
            )}
            <Col xs={12} sm={6} style={{ display: 'flex' }}>
              <Card size="small" style={{ flex: 1, height: '100%' }} styles={{ body: { minHeight: 88, display: 'flex', flexDirection: 'column', justifyContent: 'center' } }}>
                <Statistic
                  title={<Text type="secondary" style={{ fontSize: 12 }}>SSL 证书</Text>}
                  value={certificates.length}
                  valueStyle={{ fontSize: 22, color: '#818cf8' }}
                />
              </Card>
            </Col>
            <Col xs={12} sm={6} style={{ display: 'flex' }}>
              <Card size="small" style={{ flex: 1, height: '100%' }} styles={{ body: { minHeight: 88, display: 'flex', flexDirection: 'column', justifyContent: 'center' } }}>
                <Statistic
                  title={<Text type="secondary" style={{ fontSize: 12 }}>已过期</Text>}
                  value={stats.expired}
                  suffix={<Text type="secondary" style={{ fontSize: 10 }}>30天内: {stats.within30} 国密: {stats.gmCerts}</Text>}
                  valueStyle={{ fontSize: 22, color: '#ff7875' }}
                />
              </Card>
            </Col>
          </Row>

          {/* HTTPS 子域名列表（含 TLS 版本） - 仅域名查询显示 */}
          {query?.input_type === 'domain' && httpsSubdomains.length > 0 && (
            <Card size="small" style={{ marginBottom: 16 }} title={
              <Space><GlobalOutlined /> 关联子域名（{httpsSubdomains.length}）</Space>
            } styles={{ body: { padding: '12px 24px' } }}>
              {/* TLS 版本支持建议 */}
              <Alert
                style={{ marginBottom: 12 }}
                type={
                  tlsStats.tls10Rate > 0 || tlsStats.tls11Rate > 0 ? 'warning' :
                  tlsStats.tls13Rate < 50 ? 'info' : 'success'
                }
                showIcon
                message={
                  <Space size="small" wrap>
                    <Tag color="orange">TLS 1.0 {tlsStats.tls10Rate}%</Tag>
                    <Tag color="orange">TLS 1.1 {tlsStats.tls11Rate}%</Tag>
                    <Tag color="green">TLS 1.2 {tlsStats.tls12Rate}%</Tag>
                    <Tag color="blue">TLS 1.3 {tlsStats.tls13Rate}%</Tag>
                  </Space>
                }
                description={
                  <div style={{ fontSize: 12, lineHeight: 1.7 }}>
                    {tlsStats.tls10Rate > 0 || tlsStats.tls11Rate > 0 ? (
                      <Text style={{ display: 'block', marginBottom: 4, color: '#d46b08' }}>
                        ⚠️ 检测到 {tlsStats.tls10 + tlsStats.tls11} 个节点仍支持 TLS 1.0/1.1 旧协议，存在已知安全漏洞，建议在服务器配置中禁用
                      </Text>
                    ) : null}
                    {tlsStats.tls12Rate < 100 ? (
                      <Text style={{ display: 'block', marginBottom: 4, color: '#cbd5e1' }}>
                        💡 仍有节点不支持 TLS 1.2，建议升级服务器 SSL 模块配置以支持现代协议
                      </Text>
                    ) : null}
                    {tlsStats.tls13Rate < 80 ? (
                      <Text style={{ display: 'block', marginBottom: 4, color: '#cbd5e1' }}>
                        ⚡ TLS 1.3 支持率较低（{tlsStats.tls13Rate}%），建议升级 Nginx/Apache 至最新版本并启用 TLS 1.3，可显著提升握手速度
                      </Text>
                    ) : (
                      <Text style={{ display: 'block', marginBottom: 4, color: '#52c41a' }}>
                        ✅ TLS 1.3 支持率良好（{tlsStats.tls13Rate}%），协议现代化程度较高
                      </Text>
                    )}
                    <Text style={{ display: 'block', color: '#94a3b8' }}>
                      推荐配置：仅启用 TLS 1.2 + TLS 1.3，禁用 TLS 1.0、TLS 1.1；优先选择 ECDHE+AES-GCM 密码套件
                    </Text>
                  </div>
                }
              />
              <Table
                size="small"
                dataSource={showAllData ? httpsSubdomains : httpsSubdomains.slice(0, 100)}
                columns={subColumns}
                pagination={showAllData ? false : { pageSize: 15, showSizeChanger: true, showTotal: (t) => `共 ${t} 条` }}
                rowKey={(record, idx) => `${record.subdomain}-${idx}`}
                scroll={{ x: 1100 }}
              />
              {!showAllData && httpsSubdomains.length > 100 && (
                <Text type="secondary" style={{ fontSize: 11, display: 'block', textAlign: 'center', marginTop: 8 }}>
                  共 {httpsSubdomains.length} 个 HTTPS 子域名，展示前 100 条
                </Text>
              )}
            </Card>
          )}

          {/* 无 HTTPS 子域名 - 仅域名查询显示 */}
          {query?.input_type === 'domain' && subdomains.length > 0 && httpsSubdomains.length === 0 && (
            <Card size="small" style={{ marginBottom: 16, textAlign: 'center' }} styles={{ body: { padding: '24px' } }}>
              <Empty description="暂未发现启用 HTTPS 的子域名" />
            </Card>
          )}

          {/* SSL 证书详情（带筛选器） */}
          {certificates.length > 0 && (
            <Card size="small" style={{ marginBottom: 16 }} title={<Space><SafetyCertificateOutlined /> SSL 证书详情（{filteredCertificates.length}/{certificates.length}）</Space>} styles={{ body: { padding: '12px 24px' } }}>
              <Row gutter={[8, 8]} style={{ marginBottom: 12 }}>
                <Col xs={24}>
                  <Space size="small">
                    <Text type="secondary" style={{ fontSize: 12 }}>证书状态:</Text>
                    <Segmented
                      size="small"
                      value={expiryFilter}
                      onChange={(v) => setExpiryFilter(String(v))}
                      options={[
                        { label: '全部', value: 'all' },
                        { label: '未过期', value: 'notExpired' },
                        { label: '即将到期', value: 'soon' },
                        { label: '已过期', value: 'expired' },
                      ]}
                    />
                  </Space>
                </Col>
                <Col xs={24}>
                  <Space size="small">
                    <Text type="secondary" style={{ fontSize: 12 }}>加密标准:</Text>
                    <Segmented
                      size="small"
                      value={standardFilter}
                      onChange={(v) => setStandardFilter(String(v))}
                      options={[
                        { label: '全部', value: 'all' },
                        { label: '国际标准 (RSA/ECDSA)', value: 'international' },
                        { label: '国密 (SM2)', value: 'gm' },
                      ]}
                    />
                  </Space>
                </Col>
              </Row>

              <Table
                size="small"
                dataSource={filteredCertificates}
                columns={certColumns}
                pagination={showAllData ? false : { pageSize: 10, showSizeChanger: true, showTotal: (t) => `共 ${t} 条` }}
                rowKey={(record, idx) => `${record.subdomain}-${record.issuer}-${idx}`}
                scroll={{ x: 1000 }}
                locale={{ emptyText: '暂无符合筛选条件的证书' }}
              />
            </Card>
          )}

          {/* 无数据 */}
          {!whois && subdomains.length === 0 && certificates.length === 0 && securityAdvice.length === 0 && (
            <Card size="small" style={{ marginBottom: 16, textAlign: 'center' }} styles={{ body: { padding: '24px' } }}>
              <Title level={4} style={{ marginTop: 8 }}>暂无数据</Title>
              <Text type="secondary">
                {isProcessing ? '查询任务正在后台处理，请稍候刷新页面查看' : '未查询到相关信息'}
              </Text>
              <div style={{ marginTop: 16 }}>
                <Button type="primary" onClick={handleRefresh} disabled={isProcessing} loading={isRefreshing}>
                  {isProcessing ? '处理中...' : '重新诊断'}
                </Button>
              </div>
            </Card>
          )}

          {/* 综合安全分析 - 图表+表格+文字说明形式 */}
          {securityAdvice.length > 0 && (
            <Card
              size="small"
              style={{ marginBottom: 16 }}
              title={<Space><SolutionOutlined /> 安全分析报告</Space>}
              styles={{ body: { padding: '16px 24px' } }}
            >
              <Space orientation="vertical" size={20} style={{ width: '100%' }}>
                {securityAdvice.map((item, i) => (
                  <div key={i}>
                    <Title level={5} style={{ fontSize: 13, marginBottom: 4, color: '#f1f5f9', fontWeight: 600 }}>
                      {item.title}
                    </Title>
                    {item.content && (
                      <div style={{ fontSize: 12, color: '#9ca3af', marginBottom: 12, lineHeight: 1.6 }}>
                        {item.content}
                      </div>
                    )}

                    {/* 资产概况 - 统计卡片 + 进度条 */}
                    {item.category === 'summary' && item.data?.stats && (
                      <>
                        {/* 统计卡片网格 */}
                        <Row gutter={[12, 12]} style={{ marginBottom: 16 }} align="stretch">
                          {item.data.stats.map((stat: any, idx: number) => (
                            <Col xs={12} sm={8} md={6} key={idx} style={{ display: 'flex' }}>
                              <div style={{
                                flex: 1,
                                background: '#1f2937',
                                borderRadius: 6,
                                padding: '12px 16px',
                                textAlign: 'center',
                                display: 'flex',
                                flexDirection: 'column',
                                justifyContent: 'center',
                              }}>
                                <div style={{ fontSize: 11, color: '#9ca3af', marginBottom: 4 }}>{stat.label}</div>
                                <div style={{
                                  fontSize: 20,
                                  fontWeight: 600,
                                  color: stat.status === 'success' ? '#52c41a' :
                                         stat.status === 'warning' ? '#faad14' :
                                         stat.status === 'danger' ? '#ff4d4f' : '#f1f5f9',
                                }}>
                                  {stat.value}
                                  {stat.type === 'percent' && '%'}
                                </div>
                              </div>
                            </Col>
                          ))}
                          {/* 域名信誉卡片 - 仅域名查询显示 */}
                          {query?.input_type === 'domain' && (
                            <Col xs={12} sm={8} md={6} key="vt-reputation" style={{ display: 'flex' }}>
                              {(() => {
                                const rep = whois?.vt_reputation;
                                const total = whois?.vt_total || 0;
                                const mal = whois?.vt_malicious || 0;
                                const sus = whois?.vt_suspicious || 0;
                                const harm = whois?.vt_harmless || 0;
                                const isUndetected = !rep || rep === '未检测' || total === 0;
                                const label = isUndetected ? '未检测' : rep;
                                const color = rep === '恶意' ? '#ff4d4f'
                                  : rep === '可疑' ? '#faad14'
                                  : rep === '安全' ? '#52c41a'
                                  : '#9ca3af';
                                return (
                                  <div style={{
                                    flex: 1,
                                    background: '#1f2937',
                                    borderRadius: 6,
                                    padding: '12px 16px',
                                    textAlign: 'center',
                                    display: 'flex',
                                    flexDirection: 'column',
                                    justifyContent: 'center',
                                  }}>
                                    <div style={{ fontSize: 11, color: '#9ca3af', marginBottom: 4 }}>域名信誉</div>
                                    <div style={{
                                      fontSize: 18,
                                      fontWeight: 600,
                                      color,
                                    }}>
                                      {label}
                                    </div>
                                    {!isUndetected && total > 0 ? (
                                      <div style={{ fontSize: 10, color: '#9ca3af', marginTop: 6 }}>
                                        恶意 {mal} / 可疑 {sus} / 安全 {harm} / 共 {total} 节点
                                      </div>
                                    ) : null}
                                  </div>
                                );
                              })()}
                            </Col>
                          )}
                          {/* CAA 记录卡片 - 仅域名查询显示 */}
                          {query?.input_type === 'domain' && (
                            <Col xs={12} sm={8} md={6} key="caa-status" style={{ display: 'flex' }}>
                              {(() => {
                                const caaTotal = Number(whois?.caa_total_servers || 0);
                                const caaHas = whois?.caa_has_record === 1;
                                const caaPass = whois?.caa_pass === 1;
                                const isUndetected = caaTotal === 0 && !caaHas && whois?.caa_has_record !== 0;
                                let label = '通过';
                                let color = '#52c41a';
                                if (isUndetected) { label = '未检测'; color = '#9ca3af'; }
                                else if (!caaHas) { label = '未配置'; color = '#ff4d4f'; }
                                else if (!caaPass) { label = '部分通过'; color = '#faad14'; }
                              return (
                                <div style={{
                                  flex: 1,
                                  background: '#1f2937',
                                  borderRadius: 6,
                                  padding: '12px 16px',
                                  textAlign: 'center',
                                  display: 'flex',
                                  flexDirection: 'column',
                                  justifyContent: 'center',
                                }}>
                                  <div style={{ fontSize: 11, color: '#9ca3af', marginBottom: 4 }}>CAA 记录</div>
                                  <div style={{
                                    fontSize: 18,
                                    fontWeight: 600,
                                    color,
                                  }}>
                                    {label}
                                  </div>
                                  {caaTotal > 0 && !isUndetected ? (
                                    <div style={{ fontSize: 10, color: '#9ca3af', marginTop: 6 }}>
                                      {whois?.caa_pass_servers || 0}/{caaTotal} DNS 节点
                                    </div>
                                  ) : null}
                                </div>
                              );
                            })()}
                            </Col>
                          )}
                        </Row>

                        {/* TLS 版本支持率进度条 */}
                        {item.data.charts && item.data.charts.length > 0 && (
                          <div style={{ marginBottom: 12 }}>
                            <Text style={{ fontSize: 12, color: '#9ca3af', display: 'block', marginBottom: 8 }}>
                              TLS 版本支持率
                            </Text>
                            {item.data.charts.map((chart: any, idx: number) => (
                              <div key={idx} style={{ marginBottom: 8 }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                                  <Text style={{ fontSize: 12, color: '#cbd5e1' }}>{chart.label}</Text>
                                  <Text style={{ fontSize: 12, color: '#cbd5e1' }}>{chart.value}%</Text>
                                </div>
                                <div style={{
                                  height: 8,
                                  background: '#374151',
                                  borderRadius: 4,
                                  overflow: 'hidden',
                                }}>
                                  <div style={{
                                    width: `${chart.value}%`,
                                    height: '100%',
                                    background: chart.color || '#1890ff',
                                    borderRadius: 4,
                                    transition: 'width 0.3s',
                                  }} />
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </>
                    )}

                    {/* 问题分析 / 处置建议 - 表格形式 */}
                    {item.data?.table && item.data.table.length > 0 && (
                      <Table
                        size="small"
                        dataSource={(item.data.table as any[]).map((row: any, idx: number) => ({
                          key: idx,
                          level: row.level,
                          levelColor: row.levelColor,
                          item: row.item,
                          suggestion: row.suggestion,
                        }))}
                        columns={[
                          {
                            title: '级别',
                            dataIndex: 'level',
                            key: 'level',
                            width: 80,
                            render: (text, record: any) => (
                              <Tag
                                style={{
                                  background: record.levelColor + '22',
                                  border: `1px solid ${record.levelColor}`,
                                  color: record.levelColor,
                                  fontWeight: 500,
                                }}
                              >
                                {text}
                              </Tag>
                            ),
                          },
                          {
                            title: item.category === 'findings' ? '问题描述' : '建议事项',
                            dataIndex: 'item',
                            key: 'item',
                            render: (text) => <Text style={{ fontSize: 12, color: '#cbd5e1' }}>{text}</Text>,
                          },
                          {
                            title: '处置建议',
                            dataIndex: 'suggestion',
                            key: 'suggestion',
                            render: (text) => text ? (
                              <Text style={{ fontSize: 12, color: '#9ca3af' }}>{text}</Text>
                            ) : null,
                          },
                        ]}
                        pagination={false}
                        scroll={{ x: 600 }}
                      />
                    )}

                    {/* 文字说明（降级展示） */}
                    {item.content && !item.data?.stats && !item.data?.table && (
                      <Text style={{ fontSize: 12, lineHeight: 1.8, whiteSpace: 'pre-line', display: 'block', color: '#cbd5e1' }}>
                        {item.content}
                      </Text>
                    )}

                    {i < securityAdvice.length - 1 && (
                      <Divider style={{ margin: '16px 0 0 0' }} />
                    )}
                  </div>
                ))}
              </Space>
            </Card>
          )}

          {/* PDF 导出页脚（仅导出时显示，与报告背景色一致） */}
          {pdfExportTitle && (
            <div style={{
              background: '#0a0f1c',
              padding: '24px 0',
              textAlign: 'center',
              color: '#1C2D4B',
              fontSize: 12,
              borderTop: '1px solid rgba(255,255,255,0.06)',
            }}>
              本域名诊断报告由 AI 智能分析生成，仅供参考，请结合实际业务环境选择整改完善。
            </div>
          )}

          {/* 吸底操作栏（PDF 导出时隐藏） */}
          {!isExporting && (
            <div style={{
              position: 'fixed',
              bottom: 0,
              left: 0,
              right: 0,
              height: 64,
              background: 'rgba(10, 15, 28, 0.5)',
              backdropFilter: 'blur(8px)',
              borderTop: '1px solid rgba(255,255,255,0.05)',
              padding: '0 24px',
              display: 'flex',
              justifyContent: 'center',
              alignItems: 'center',
              gap: '12px',
              zIndex: 1000,
            }}>
            <Button
              type="primary"
              icon={<ReloadOutlined />}
              onClick={handleRefresh}
              loading={isRefreshing}
              disabled={isProcessing}
              style={{ boxShadow: 'none' }}
            >
              {isProcessing ? '处理中...' : '重新诊断'}
            </Button>
            <Button
              icon={<FilePdfOutlined />}
              onClick={handleExportPDF}
              loading={isExporting}
            >
              导出PDF
            </Button>
          </div>
        )}
        </div>
      </Content>
    </Layout>
  );
}
