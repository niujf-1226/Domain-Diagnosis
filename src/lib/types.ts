// 类型定义

export interface Query {
  id: string;
  input: string;
  input_type: 'domain' | 'ip';
  status: 'pending' | 'processing' | 'completed' | 'failed';
  created_at: string;
  completed_at?: string;
  error_message?: string;
}

export type StepKey =
  | 'whois'
  | 'subdomains'
  | 'ssl'
  | 'ctlogs'
  | 'company'
  | 'security_headers'
  | 'dns_audit'
  | 'mailsec'
  | 'advice';

export interface QueryProgress {
  query_id: string;
  step: StepKey;
  status: 'pending' | 'processing' | 'completed' | 'failed' | 'skipped';
  message?: string;
  created_at?: string;
  updated_at?: string;
}

export interface WhoisInfo {
  id?: number;
  query_id: string;
  domain: string;
  registrar?: string;
  registrar_error?: string; // 注册商查询失败原因
  registrant?: string;
  name_servers: string[];
  creation_date?: string;
  expiration_date?: string;
  status?: string;
  备案信息?: string;
  vt_reputation?: string;        // VirusTotal 信誉等级：安全/可疑/恶意/未知
  vt_malicious?: number;         // 标记为恶意的引擎数
  vt_suspicious?: number;        // 标记为可疑的引擎数
  vt_harmless?: number;          // 标记为无害的引擎数
  vt_total?: number;             // 参与检测的引擎总数
  vt_last_check?: string;        // 最近检测时间
  caa_pass?: number;             // CAA 记录是否通过（0/1）
  caa_has_record?: number;       // 是否存在 CAA 记录（0/1）
  caa_total_servers?: number;    // 参与检查的 DNS 服务器数
  caa_pass_servers?: number;     // 成功响应的 DNS 服务器数
  caa_fail_servers?: number;     // 失败的 DNS 服务器数
  caa_issue_cas?: string;        // JSON: issue 授权的 CA
  caa_issue_wildcard_cas?: string; // JSON: issuewild 授权的 CA
  caa_has_iodef?: number;        // 是否配置 iodef/contactemail 通报（0/1）
  caa_checked_at?: string;       // CAA 检查时间
}

export interface Subdomain {
  id?: number;
  query_id: string;
  subdomain: string;
  has_https?: boolean;
  ip_address?: string;
  response_time?: number; // 响应时间（毫秒）
  sslv3?: boolean;
  tls_1_0?: boolean;
  tls_1_1?: boolean;
  tls_1_2?: boolean;
  tls_1_3?: boolean;
  server_env?: string;      // 服务器环境（标准化后：Nginx / Apache / IIS / Cloudflare...）
  server_version?: string;  // 服务器版本号（从响应头提取的原始版本）
  icp_filing?: string;      // ICP备案号抓取自页面（形如"京ICP备XXXXXXX号"）
  gongan_beian?: string;    // 公安备案号（形如"京公网安备XXXXXXXXXXXXXX号"）
}

export interface SSLCertificate {
  id?: number;
  query_id: string;
  subdomain: string;
  ip_address?: string;
  source: 'direct' | 'ctlog' | 'ctlog_gm' | 'ctlog_tencent' | 'api';
  brand?: string;
  encryption_algorithm?: 'RSA' | 'ECDSA' | 'SM2';
  certificate_type?: 'DV' | 'OV' | 'EV';
  domain_type?: 'single' | 'wildcard' | 'multi';
  expiration_date?: string;
  organization_name?: string;
  issuer?: string;
  serial_number?: string;
  subject_alternative_names?: string[];
  created_at?: string;
  is_expired: boolean;
  is_gm_cert?: boolean;
  // —— 以下为增强字段（证书链/算法强度/密码套件 ——
  key_size?: number;
  signature_algorithm?: string;
  has_forward_secrecy?: number;
  weak_cipher_found?: number;
  cipher_suites?: string;
  chain_complete?: number;
  chain_trusted?: number;
  self_signed?: number;
  cert_valid_too_long?: number;
}

export interface Company {
  id?: number;
  query_id: string;
  name?: string;
  source: 'crm' | 'qcc';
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
  icp_filing?: string;    // ICP 备案号
  gongan_beian?: string;    // 公安备案号
  phone?: string;
  email?: string;
  crm_synced: boolean;
}

// 安全建议中的结构化数据
export interface AdviceStatItem {
  label: string;
  value: string | number;
  type?: 'text' | 'percent' | 'count';
  status?: 'success' | 'warning' | 'danger' | 'info';
}

export interface AdviceChartItem {
  label: string;
  value: number;
  max?: number;
  unit?: string;
  color?: string;
}

export interface AdviceTableItem {
  level: string;
  levelColor: string;
  item: string;
  suggestion?: string;
}

export interface AdviceData {
  stats?: AdviceStatItem[];
  charts?: AdviceChartItem[];
  table?: AdviceTableItem[];
}

export interface SecurityAdvice {
  id?: number;
  query_id: string;
  category: 'certificate' | 'subdomain' | 'cloud' | 'basic' | 'summary' | 'findings' | 'suggestion';
  title: string;
  content: string;
  data?: AdviceData;
  priority: 'high' | 'medium' | 'low';
  created_at?: string;
}

export interface FullReport {
  query: Query;
  progress: QueryProgress[];
  whois?: WhoisInfo;
  subdomains: Subdomain[];
  certificates: SSLCertificate[];
  company?: Company;
  security_advice: SecurityAdvice[];
}

// API Response types
export interface QueryResponse {
  query_id: string;
  status: string;
}

export interface HistoryRecord {
  id: string;
  input: string;
  input_type: 'domain' | 'ip';
  status: 'pending' | 'processing' | 'completed' | 'failed';
  created_at: string;
  certificate_count: number;
  subdomain_count: number;
}

export interface ProgressResponse {
  query: Query;
  steps: QueryProgress[];
  isComplete: boolean;
  hasError: boolean;
  currentStep?: QueryProgress;
}

// ==================== 新增：HTTP 安全响应头检测
export interface SecurityHeaderCheck {
  id?: number;
  query_id: string;
  subdomain: string;
  hsts?: string | null;       // Strict-Transport-Security: max-age=...
  hsts_ok?: number;        // 0/1
  csp?: string | null;          // Content-Security-Policy 原文
  csp_ok?: number;           // 0/1
  x_frame_options?: string | null;
  x_frame_ok?: number;
  x_content_type_options?: string | null;
  x_content_type_ok?: number;
  referrer_policy?: string | null;
  referrer_policy_ok?: number;
  permissions_policy?: string | null;
  permissions_policy_ok?: number;
  cookie_secure?: number;       // 检测到的 Set-Cookie 中是否有 Secure
  cookie_httponly?: number;
  cookie_samesite?: number;
  x_xss_protection?: string | null;
  total_headers_found: number;  // 命中的安全响应头数量（满分 5+）
  checked_at?: string;
  error_message?: string;
}

// ==================== 新增：DNS 记录审计
export interface DNSRecordCheck {
  id?: number;
  query_id: string;
  domain: string;          // 被检测的域名（主域名或子域名）
  a_records?: string;       // JSON: A 记录 IP 列表
  aaaa_records?: string;   // JSON: AAAA 记录
  is_cloudflare?: number; // 是否经过 Cloudflare
  is_cdn?: number;          // 是否使用 CDN（0/1）
  cdn_provider?: string | null;  // Cloudflare / AWS CloudFront / 阿里云 CDN / 腾讯云 CDN 等
  exposes_real_ip?: number;       // 是否暴露真实 IP（0/1，非 CDN 且为非保留 IP
  ns_records?: string;       // JSON: NS 记录列表
  ns_provider?: string | null; // DNS 服务商
  mx_records?: string;       // JSON: MX 记录
  has_mx?: number;         // 是否有 MX 记录
  txt_spf?: string | null;  // SPF 记录原文（从 TXT 中提取）
  txt_dmarc?: string | null;   // DMARC 记录原文
  dkim_selector?: string | null;  // 尝试的 DKIM 选择器
  dkim_public_key?: string | null;
  dkim_ok?: number;
  error_message?: string;
  checked_at?: string;
}

// ==================== 新增：邮件安全（SPF/DMARC/DKIM）
export interface EmailSecurityCheck {
  id?: number;
  query_id: string;
  domain: string;
  has_spf?: number;        // 0/1
  spf_record?: string | null;  // 原文
  spf_policy?: string | null;     // -all / ~all / ?all / +all / 其他
  spf_include_count?: number; // include 机制数量
  spf_dns_lookups?: number; // DNS 查询次数（RFC 7208 规定上限 10）
  has_dmarc?: number;
  dmarc_record?: string | null; // 原文
  dmarc_policy?: string | null; // none / quarantine / reject
  dmarc_percent?: number;   // pct 字段
  dmarc_has_report?: number;   // 是否配置 rua 报告
  has_dkim_candidates?: number; // 是否检测到常见 DKIM 选择器
  dkim_selector_test?: string | null; // JSON: 测试过的 DKIM 选择器及结果
  error_message?: string;
  checked_at?: string;
}

// ==================== 新增：子域名接管风险
export interface SubdomainTakeoverRisk {
  id?: number;
  query_id: string;
  subdomain: string;
  cname_target?: string | null;
  a_target?: string | null;
  is_risky_service?: number; //  // 0/1
  service_name?: string | null; // 检测到的高风险服务（GitHub Pages/S3 等
  takeover_possible?: number;
  risk_level?: string | null; // high / medium / low
  details?: string | null;
  checked_at?: string;
}
