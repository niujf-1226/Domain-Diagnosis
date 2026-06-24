import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';

const DATA_DIR = path.join(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'cert_analysis.db');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');

export function initDatabase() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS queries (
      id TEXT PRIMARY KEY,
      input TEXT NOT NULL,
      input_type TEXT NOT NULL CHECK(input_type IN ('domain', 'ip')),
      status TEXT NOT NULL CHECK(status IN ('pending', 'processing', 'completed', 'failed')),
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      completed_at DATETIME,
      error_message TEXT
    );

    CREATE TABLE IF NOT EXISTS query_progress (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      step TEXT NOT NULL CHECK(step IN ('whois', 'subdomains', 'ssl', 'ctlogs', 'company', 'security_headers', 'dns_audit', 'mailsec', 'advice')),
      status TEXT NOT NULL CHECK(status IN ('pending', 'processing', 'completed', 'failed', 'skipped')),
      message TEXT,
      items_found INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS whois_info (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      domain TEXT,
      registrar TEXT,
      registrar_error TEXT,
      registrant TEXT,
      name_servers TEXT,
      creation_date TEXT,
      expiration_date TEXT,
      status TEXT,
      备案信息 TEXT,
      vt_reputation TEXT,
      vt_malicious INTEGER,
      vt_suspicious INTEGER,
      vt_harmless INTEGER,
      vt_total INTEGER,
      vt_last_check TEXT,
      caa_pass INTEGER DEFAULT 0,
      caa_has_record INTEGER DEFAULT 0,
      caa_total_servers INTEGER DEFAULT 0,
      caa_pass_servers INTEGER DEFAULT 0,
      caa_fail_servers INTEGER DEFAULT 0,
      caa_issue_cas TEXT,
      caa_issue_wildcard_cas TEXT,
      caa_has_iodef INTEGER DEFAULT 0,
      caa_checked_at TEXT
    );

    CREATE TABLE IF NOT EXISTS subdomains (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      subdomain TEXT NOT NULL,
      has_https INTEGER DEFAULT 0,
      ip_address TEXT,
      response_time INTEGER,
      sslv3 INTEGER DEFAULT 0,
      tls_1_0 INTEGER DEFAULT 0,
      tls_1_1 INTEGER DEFAULT 0,
      tls_1_2 INTEGER DEFAULT 0,
      tls_1_3 INTEGER DEFAULT 0,
      server_env TEXT,
      server_version TEXT
    );

    CREATE TABLE IF NOT EXISTS ssl_certificates (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      subdomain TEXT,
      ip_address TEXT,
      source TEXT NOT NULL,
      brand TEXT,
      encryption_algorithm TEXT,
      certificate_type TEXT,
      domain_type TEXT,
      expiration_date TEXT,
      organization_name TEXT,
      issuer TEXT,
      serial_number TEXT,
      subject_alternative_names TEXT,
      created_at TEXT,
      is_expired INTEGER DEFAULT 0,
      is_gm_cert INTEGER DEFAULT 0,
      key_size INTEGER,
      signature_algorithm TEXT,
      has_forward_secrecy INTEGER DEFAULT 0,
      weak_cipher_found INTEGER DEFAULT 0,
      cipher_suites TEXT,
      chain_complete INTEGER DEFAULT 0,
      chain_trusted INTEGER DEFAULT 0,
      self_signed INTEGER DEFAULT 0,
      cert_valid_too_long INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS security_header_checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      subdomain TEXT NOT NULL,
      hsts TEXT,
      hsts_ok INTEGER DEFAULT 0,
      csp TEXT,
      csp_ok INTEGER DEFAULT 0,
      x_frame_options TEXT,
      x_frame_ok INTEGER DEFAULT 0,
      x_content_type_options TEXT,
      x_content_type_ok INTEGER DEFAULT 0,
      referrer_policy TEXT,
      referrer_policy_ok INTEGER DEFAULT 0,
      permissions_policy TEXT,
      permissions_policy_ok INTEGER DEFAULT 0,
      cookie_secure INTEGER DEFAULT 0,
      cookie_httponly INTEGER DEFAULT 0,
      cookie_samesite INTEGER DEFAULT 0,
      x_xss_protection TEXT,
      total_headers_found INTEGER DEFAULT 0,
      checked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      error_message TEXT
    );

    CREATE TABLE IF NOT EXISTS dns_record_checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      a_records TEXT,
      aaaa_records TEXT,
      is_cloudflare INTEGER DEFAULT 0,
      is_cdn INTEGER DEFAULT 0,
      cdn_provider TEXT,
      exposes_real_ip INTEGER DEFAULT 0,
      ns_records TEXT,
      ns_provider TEXT,
      mx_records TEXT,
      has_mx INTEGER DEFAULT 0,
      txt_spf TEXT,
      txt_dmarc TEXT,
      dkim_selector TEXT,
      dkim_public_key TEXT,
      dkim_ok INTEGER DEFAULT 0,
      error_message TEXT,
      checked_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS email_security_checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      has_spf INTEGER DEFAULT 0,
      spf_record TEXT,
      spf_policy TEXT,
      spf_include_count INTEGER DEFAULT 0,
      spf_dns_lookups INTEGER DEFAULT 0,
      has_dmarc INTEGER DEFAULT 0,
      dmarc_record TEXT,
      dmarc_policy TEXT,
      dmarc_percent INTEGER DEFAULT 0,
      dmarc_has_report INTEGER DEFAULT 0,
      has_dkim_candidates INTEGER DEFAULT 0,
      dkim_selector_test TEXT,
      error_message TEXT,
      checked_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS companies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      name TEXT,
      source TEXT NOT NULL CHECK(source IN ('crm', 'qcc')),
      unified_social_credit_code TEXT,
      legal_person TEXT,
      registered_capital TEXT,
      establishment_date TEXT,
      business_status TEXT,
      address TEXT,
      icp_filing TEXT,
      gongan_beian TEXT,
      crm_synced INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS security_advice (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      category TEXT NOT NULL,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      priority TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_queries_created_at ON queries(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_queries_status ON queries(status);
    CREATE INDEX IF NOT EXISTS idx_progress_query_id ON query_progress(query_id);
    CREATE INDEX IF NOT EXISTS idx_subdomains_query_id ON subdomains(query_id);
    CREATE INDEX IF NOT EXISTS idx_ssl_certificates_query_id ON ssl_certificates(query_id);
    CREATE INDEX IF NOT EXISTS idx_companies_query_id ON companies(query_id);
    CREATE INDEX IF NOT EXISTS idx_security_advice_query_id ON security_advice(query_id);
  `);
}

initDatabase();

// 兼容旧数据库：确保 subdomains 表有 tls_* 列和 response_time
try {
  const cols = db.prepare("PRAGMA table_info(subdomains)").all() as { name: string }[];
  if (!cols.some((c) => c.name === 'tls_1_0')) {
    db.exec(`
      ALTER TABLE subdomains ADD COLUMN tls_1_0 INTEGER DEFAULT 0;
      ALTER TABLE subdomains ADD COLUMN tls_1_1 INTEGER DEFAULT 0;
      ALTER TABLE subdomains ADD COLUMN tls_1_2 INTEGER DEFAULT 0;
      ALTER TABLE subdomains ADD COLUMN tls_1_3 INTEGER DEFAULT 0;
    `);
  }
  if (!cols.some((c) => c.name === 'response_time')) {
    db.exec(`ALTER TABLE subdomains ADD COLUMN response_time INTEGER`);
  }
  if (!cols.some((c) => c.name === 'sslv3')) {
    db.exec(`ALTER TABLE subdomains ADD COLUMN sslv3 INTEGER DEFAULT 0`);
  }
  if (!cols.some((c) => c.name === 'server_env')) {
    db.exec(`ALTER TABLE subdomains ADD COLUMN server_env TEXT`);
  }
  if (!cols.some((c) => c.name === 'server_version')) {
    db.exec(`ALTER TABLE subdomains ADD COLUMN server_version TEXT`);
  }
} catch {
  // 忽略迁移错误
}

// 兼容旧数据库：确保 whois_info 表有 registrar_error 列
try {
  const cols = db.prepare("PRAGMA table_info(whois_info)").all() as { name: string }[];
  const hasError = cols.some((c) => c.name === 'registrar_error');
  if (!hasError) {
    db.exec(`ALTER TABLE whois_info ADD COLUMN registrar_error TEXT`);
  }
  // VirusTotal 信誉字段迁移
  if (!cols.some((c) => c.name === 'vt_reputation')) db.exec(`ALTER TABLE whois_info ADD COLUMN vt_reputation TEXT`);
  if (!cols.some((c) => c.name === 'vt_malicious')) db.exec(`ALTER TABLE whois_info ADD COLUMN vt_malicious INTEGER`);
  if (!cols.some((c) => c.name === 'vt_suspicious')) db.exec(`ALTER TABLE whois_info ADD COLUMN vt_suspicious INTEGER`);
  if (!cols.some((c) => c.name === 'vt_harmless')) db.exec(`ALTER TABLE whois_info ADD COLUMN vt_harmless INTEGER`);
  if (!cols.some((c) => c.name === 'vt_total')) db.exec(`ALTER TABLE whois_info ADD COLUMN vt_total INTEGER`);
  if (!cols.some((c) => c.name === 'vt_last_check')) db.exec(`ALTER TABLE whois_info ADD COLUMN vt_last_check TEXT`);
  if (!cols.some((c) => c.name === 'caa_pass')) db.exec(`ALTER TABLE whois_info ADD COLUMN caa_pass INTEGER DEFAULT 0`);
  if (!cols.some((c) => c.name === 'caa_has_record')) db.exec(`ALTER TABLE whois_info ADD COLUMN caa_has_record INTEGER DEFAULT 0`);
  if (!cols.some((c) => c.name === 'caa_total_servers')) db.exec(`ALTER TABLE whois_info ADD COLUMN caa_total_servers INTEGER DEFAULT 0`);
  if (!cols.some((c) => c.name === 'caa_pass_servers')) db.exec(`ALTER TABLE whois_info ADD COLUMN caa_pass_servers INTEGER DEFAULT 0`);
  if (!cols.some((c) => c.name === 'caa_fail_servers')) db.exec(`ALTER TABLE whois_info ADD COLUMN caa_fail_servers INTEGER DEFAULT 0`);
  if (!cols.some((c) => c.name === 'caa_issue_cas')) db.exec(`ALTER TABLE whois_info ADD COLUMN caa_issue_cas TEXT`);
  if (!cols.some((c) => c.name === 'caa_issue_wildcard_cas')) db.exec(`ALTER TABLE whois_info ADD COLUMN caa_issue_wildcard_cas TEXT`);
  if (!cols.some((c) => c.name === 'caa_has_iodef')) db.exec(`ALTER TABLE whois_info ADD COLUMN caa_has_iodef INTEGER DEFAULT 0`);
  if (!cols.some((c) => c.name === 'caa_checked_at')) db.exec(`ALTER TABLE whois_info ADD COLUMN caa_checked_at TEXT`);
} catch {
  // 忽略迁移错误
}

// 兼容旧数据库：ssl_certificates 表的增强字段迁移
try {
  const cols = db.prepare("PRAGMA table_info(ssl_certificates)").all() as { name: string }[];
  const addIfMissing = (col: string, def: string) => {
    if (!cols.some((c) => c.name === col)) {
      db.exec(`ALTER TABLE ssl_certificates ADD COLUMN ${col} ${def}`);
    }
  };
  addIfMissing('key_size', 'INTEGER');
  addIfMissing('signature_algorithm', 'TEXT');
  addIfMissing('has_forward_secrecy', 'INTEGER DEFAULT 0');
  addIfMissing('weak_cipher_found', 'INTEGER DEFAULT 0');
  addIfMissing('cipher_suites', 'TEXT');
  addIfMissing('chain_complete', 'INTEGER DEFAULT 0');
  addIfMissing('chain_trusted', 'INTEGER DEFAULT 0');
  addIfMissing('self_signed', 'INTEGER DEFAULT 0');
  addIfMissing('cert_valid_too_long', 'INTEGER DEFAULT 0');
} catch {
  // 忽略迁移错误
}

// 兼容旧数据库：升级 query_progress 表的 step CHECK，新增 security_headers/dns_audit/mailsec
try {
  const def = db.prepare(
    "SELECT sql FROM sqlite_master WHERE type='table' AND name='query_progress'"
  ).get() as { sql?: string } | undefined;

  if (def && !def.sql?.includes('security_headers')) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS query_progress_new (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
        step TEXT NOT NULL CHECK(step IN ('whois', 'subdomains', 'ssl', 'ctlogs', 'company', 'security_headers', 'dns_audit', 'mailsec', 'advice')),
        status TEXT NOT NULL CHECK(status IN ('pending', 'processing', 'completed', 'failed', 'skipped')),
        message TEXT,
        items_found INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );
      INSERT INTO query_progress_new (id, query_id, step, status, message, items_found, created_at, updated_at)
        SELECT id, query_id, step, status, message, items_found, created_at, updated_at FROM query_progress;
      DROP TABLE query_progress;
      ALTER TABLE query_progress_new RENAME TO query_progress;
      CREATE INDEX IF NOT EXISTS idx_progress_query_id ON query_progress(query_id);
    `);
    console.log('[db] query_progress schema upgraded');
  }
} catch (e) {
  console.log('[db] query_progress upgrade skipped:', (e as Error).message);
}

// 兼容旧数据库：确保新增三张检测表存在（即使数据库已存在时也会创建）
try {
  db.exec(`
    CREATE TABLE IF NOT EXISTS security_header_checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      subdomain TEXT NOT NULL,
      hsts TEXT,
      hsts_ok INTEGER DEFAULT 0,
      csp TEXT,
      csp_ok INTEGER DEFAULT 0,
      x_frame_options TEXT,
      x_frame_ok INTEGER DEFAULT 0,
      x_content_type_options TEXT,
      x_content_type_ok INTEGER DEFAULT 0,
      referrer_policy TEXT,
      referrer_policy_ok INTEGER DEFAULT 0,
      permissions_policy TEXT,
      permissions_policy_ok INTEGER DEFAULT 0,
      cookie_secure INTEGER DEFAULT 0,
      cookie_httponly INTEGER DEFAULT 0,
      cookie_samesite INTEGER DEFAULT 0,
      x_xss_protection TEXT,
      total_headers_found INTEGER DEFAULT 0,
      checked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      error_message TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_security_header_checks_query_id ON security_header_checks(query_id);
  `);
} catch (e) {
  console.log('[db] security_header_checks skipped:', (e as Error).message);
}

try {
  db.exec(`
    CREATE TABLE IF NOT EXISTS dns_record_checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      a_records TEXT,
      is_cloudflare INTEGER DEFAULT 0,
      is_cdn INTEGER DEFAULT 0,
      cdn_provider TEXT,
      exposes_real_ip INTEGER DEFAULT 0,
      ns_records TEXT,
      ns_provider TEXT,
      mx_records TEXT,
      has_mx INTEGER DEFAULT 0,
      txt_spf TEXT,
      txt_dmarc TEXT,
      dkim_selector TEXT,
      dkim_public_key TEXT,
      dkim_ok INTEGER DEFAULT 0,
      error_message TEXT,
      checked_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_dns_record_checks_query_id ON dns_record_checks(query_id);
  `);
} catch (e) {
  console.log('[db] dns_record_checks skipped:', (e as Error).message);
}

try {
  db.exec(`
    CREATE TABLE IF NOT EXISTS email_security_checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id TEXT REFERENCES queries(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      has_spf INTEGER DEFAULT 0,
      spf_record TEXT,
      spf_policy TEXT,
      spf_include_count INTEGER DEFAULT 0,
      spf_dns_lookups INTEGER DEFAULT 0,
      has_dmarc INTEGER DEFAULT 0,
      dmarc_record TEXT,
      dmarc_policy TEXT,
      dmarc_percent INTEGER DEFAULT 0,
      dmarc_has_report INTEGER DEFAULT 0,
      has_dkim_candidates INTEGER DEFAULT 0,
      dkim_selector_test TEXT,
      error_message TEXT,
      checked_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_email_security_checks_query_id ON email_security_checks(query_id);
  `);
} catch (e) {
  console.log('[db] email_security_checks skipped:', (e as Error).message);
}

export default db;
