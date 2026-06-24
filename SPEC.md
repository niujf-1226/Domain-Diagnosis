# 证书速查分析平台 - 规格说明

## 1. 项目概述

**项目名称**: 证书速查分析平台
**项目类型**: Next.js 全栈 Web 应用
**核心功能**: 输入域名或公网IP，查询WHOIS信息、子域名、SSL证书、CT日志及企业工商信息，生成安全分析报告
**目标用户**: 公司销售团队
**部署环境**: 自有服务器，支持嵌入企微iframe

---

## 2. 技术架构

### 2.1 技术栈

| 层级 | 技术选型 |
|------|----------|
| 前端框架 | Next.js 14 (App Router) |
| UI组件 | Tailwind CSS + shadcn/ui |
| 后端框架 | Next.js API Routes |
| 数据库 | SQLite (通过 better-sqlite3) |
| PDF导出 | jsPDF + html2canvas |
| HTTP客户端 | Axios |
| SSL查询 | 直接连接443端口获取证书 |
| WHOIS查询 | whois.xmlsyn.com 免费API |
| CT日志 | crt.sh API |
| 企业查询 | 公司CRM API + 企查查API |

### 2.2 项目结构

```
/app
  /page.tsx                 # 首页 - 查询入口
  /report/[id]/page.tsx     # 报告详情页
  /history/page.tsx         # 历史记录页
  /api
    /query/route.ts         # 主查询API
    /whois/route.ts         # WHOIS查询
    /subdomains/route.ts    # 子域名爆破
    /ssl/route.ts           # SSL证书查询
    /ctlogs/route.ts        # CT日志查询
    /company/route.ts       # 企业工商信息查询
    /report/[id]/route.ts   # 获取报告详情
    /history/route.ts       # 历史记录
    /export/pdf/route.ts    # PDF导出
/components
  /ui                       # shadcn/ui组件
  /query-form.tsx           # 查询表单
  /whois-card.tsx           # WHOIS信息卡片
  /subdomain-list.tsx       # 子域名列表
  /ssl-card.tsx             # SSL证书卡片
  /company-card.tsx         # 企业信息卡片
  /report-view.tsx          # 报告查看器
  /security-advice.tsx      # 安全建议组件
/lib
  /db.ts                    # 数据库连接
  /whois.ts                 # WHOIS查询逻辑
  /subdomain.ts             # 子域名爆破逻辑
  /ssl.ts                   # SSL证书获取
  /ctlogs.ts                # CT日志查询
  /company.ts               # 企业信息查询
  /report-generator.ts      # 报告生成
  /types.ts                 # 类型定义
```

---

## 3. 功能模块

### 3.1 域名/IP查询入口

**输入验证**:
- 支持域名格式: `example.com`、`www.example.com`
- 支持公网IP格式: `1.2.3.4`
- 前端实时校验格式

**查询类型判断**:
- 输入包含IP正则匹配 → IP查询模式
- 否则 → 域名查询模式

### 3.2 域名查询流程

#### 3.2.1 WHOIS查询
- 调用 whois.xmlsyn.com API
- 解析并展示:
  - 注册商
  - 注册人/公司
  - DNS服务器
  - 创建时间
  - 到期时间
  - 状态
  - 备案信息（工信部）

#### 3.2.2 子域名爆破
**内置常用前缀字典**:
```
www, mail, smtp, pop, ns1, webmail, ssh, ftp, localhost, webdisk
ns, cdn, mail2, new, mysql, old, lists, forums, news, vote
blog, pop3, dev, www2, admin, forum, news1, secure, mra
exchange, test, ts2, ns2, email, live, mobile, mx, static
docs, beta, shop, sql, secure, cdn1, www1, server, mx1
```

**A记录查询**: 对每个前缀进行DNS A记录查询
**并发控制**: 10个并发，避免请求过快

#### 3.2.3 SSL证书查询
- 对每个域名连接443端口
- 获取证书信息:
  - 证书品牌 (Issuer)
  - 加密算法类型 (RSA/ECDSA)
  - 证书类型 (DV/OV/EV)
  - 域名类型 (单域名/通配符/多域名)
  - 到期时间
  - 证书链信息
  - 所属组织名称

#### 3.2.4 CT日志扫描
- 调用 crt.sh API: `https://crt.sh/?q=%.domain&output=json`
- 获取所有相关证书（含已过期）
- 解析同3.2.3格式

### 3.3 公网IP查询流程

- 直接进行SSL证书查询（如同3.2.3）
- 无WHOIS、无子域名爆破

### 3.4 企业工商信息查询

**查询顺序**:
1. 从SSL证书组织名称 → 查询公司CRM API
2. 如CRM无记录 → 调用企查查API
3. 企查查查到 → 回传CRM

**企查查API**:
- 接口: `https://www.qcc.com/api/search`
- 需要API Key（配置在环境变量）

### 3.5 安全优化建议

**智能分析引擎** 根据数据自动生成四类建议:

#### 证书安全建议
- 到期预警: 30天内到期显示警告
- CA品牌推荐: 基于证书类型推荐
- 证书类型优化: 通配符 vs 多域名对比

#### 子域名建站建议
- 命名规范检查
- CDN加速建议
- 微服务架构建议

#### 云服务产品推荐
- CDN: 基于流量推荐
- WAF: 基于安全风险推荐
- 托管DNS: 基于规模推荐

#### 网站安全基础
- HSTS配置建议
- CSP内容安全策略
- 域名锁定(DNSSEC)

---

## 4. 数据模型

### 4.1 查询记录表 (queries)

```sql
CREATE TABLE queries (
  id TEXT PRIMARY KEY,
  input TEXT NOT NULL,           -- 输入的域名或IP
  input_type TEXT NOT NULL,       -- 'domain' | 'ip'
  status TEXT NOT NULL,           -- 'pending' | 'processing' | 'completed' | 'failed'
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  completed_at DATETIME,
  error_message TEXT
);
```

### 4.2 WHOIS信息表 (whois_info)

```sql
CREATE TABLE whois_info (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  query_id TEXT REFERENCES queries(id),
  domain TEXT,
  registrar TEXT,
  registrant TEXT,
  name_servers TEXT,              -- JSON数组
  creation_date TEXT,
  expiration_date TEXT,
  status TEXT,
 备案信息 TEXT
);
```

### 4.3 子域名表 (subdomains)

```sql
CREATE TABLE subdomains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  query_id TEXT REFERENCES queries(id),
  subdomain TEXT NOT NULL,
  has_https BOOLEAN,
  ip_address TEXT
);
```

### 4.4 SSL证书表 (ssl_certificates)

```sql
CREATE TABLE ssl_certificates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  query_id TEXT REFERENCES queries(id),
  subdomain TEXT,
  ip_address TEXT,
  source TEXT NOT NULL,           -- 'direct' | 'ctlog'
  brand TEXT,                     -- 证书品牌
  encryption_algorithm TEXT,      -- RSA/ECDSA
  certificate_type TEXT,          -- DV/OV/EV
  domain_type TEXT,               -- single/wildcard/multi
  expiration_date TEXT,
  organization_name TEXT,        -- 组织名称
  issuer TEXT,                    -- 颁发机构
  serial_number TEXT,
  subject_alternative_names TEXT, -- JSON数组
  created_at TEXT,
  is_expired BOOLEAN
);
```

### 4.5 企业信息表 (companies)

```sql
CREATE TABLE companies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  query_id TEXT REFERENCES queries(id),
  name TEXT,
  source TEXT,                    -- 'crm' | 'qcc'
  unified_social_credit_code TEXT,
  legal_person TEXT,
  registered_capital TEXT,
  establishment_date TEXT,
  business_status TEXT,
  address TEXT,
  crm_synced BOOLEAN DEFAULT FALSE
);
```

### 4.6 安全建议表 (security_advice)

```sql
CREATE TABLE security_advice (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  query_id TEXT REFERENCES queries(id),
  category TEXT NOT NULL,         -- 'certificate' | 'subdomain' | 'cloud' | 'basic'
  title TEXT NOT NULL,
  content TEXT NOT NULL,
  priority TEXT NOT NULL,          -- 'high' | 'medium' | 'low'
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
```

---

## 5. API接口设计

### 5.1 主查询接口

**POST /api/query**

Request:
```json
{
  "input": "example.com"
}
```

Response:
```json
{
  "query_id": "uuid-xxx",
  "status": "processing"
}
```

### 5.2 查询状态/结果

**GET /api/query/[id]**

Response:
```json
{
  "id": "uuid-xxx",
  "input": "example.com",
  "input_type": "domain",
  "status": "completed",
  "whois": { ... },
  "subdomains": [ ... ],
  "certificates": [ ... ],
  "company": { ... },
  "security_advice": [ ... ],
  "created_at": "...",
  "completed_at": "..."
}
```

### 5.3 历史记录

**GET /api/history?page=1&limit=10**

Response:
```json
{
  "records": [ ... ],
  "total": 100,
  "page": 1,
  "limit": 10
}
```

### 5.4 重新分析

**POST /api/query/[id]/reanalyze**

触发对已有记录重新执行分析流程

### 5.5 PDF导出

**POST /api/export/pdf**

Request:
```json
{
  "query_id": "uuid-xxx"
}
```

Response: PDF文件流

---

## 6. 前端页面

### 6.1 首页 / 查询入口

- 简洁的输入框，居中显示
- 输入框支持域名/IP自动识别
- "查询"按钮
- 下方显示最近查询记录（可选）

### 6.2 报告详情页

- 顶部: 查询输入 + 状态
- 折叠式卡片布局:
  - WHOIS信息卡片
  - 子域名列表卡片
  - SSL证书卡片（每个证书一个卡片）
  - 企业信息卡片
  - 安全建议卡片
- 底部: PDF导出按钮

### 6.3 历史记录页

- 表格展示: 输入 | 类型 | 时间 | 状态 | 操作
- 操作: 查看报告 | 重新分析 | 删除

---

## 7. 响应式设计

- **移动端**: 单列布局，卡片全宽
- **平板**: 双列网格
- **桌面**: 多列布局，侧边导航

### 企微嵌入适配
- 设置合适的 viewport
- 高度自适应 iframe
- 移除不必要的导航元素

---

## 8. PDF报告格式

### 报告结构

```
封面
├── 查询概览
│   ├── 查询类型
│   ├── 查询时间
│   └── 目标
├── 域名信息
│   ├── WHOIS注册信息
│   └── 备案信息
├── 子域名分析
│   ├── 子域名列表
│   └── HTTPS启用情况
├── SSL证书详情
│   ├── 直接查询证书
│   └── CT日志证书（含过期）
├── 企业信息
│   ├── 基本信息
│   └── 工商详情
├── 安全分析
│   ├── 证书安全建议
│   ├── 子域名建站建议
│   ├── 云服务产品推荐
│   └── 网站安全基础建议
└── 附录
    └── 数据来源说明
```

---

## 9. 环境变量

```env
# 数据库
DATABASE_PATH=./data/cert_analysis.db

# 企查查API
QCC_API_KEY=your_api_key

# 公司CRM API
CRM_API_URL=https://crm.example.com/api
CRM_API_KEY=your_crm_key

# 服务器配置
PORT=3000
```

---

## 10. 安全注意事项

- 外部API调用添加超时和重试机制
- 数据库存储需考虑数据脱敏
- 敏感信息（API Key）通过环境变量管理
- 防止SQL注入（使用参数化查询）
- 企微嵌入需设置 X-Frame-Options 或 CSP

---

## 11. 优先级实现计划

### Phase 1: 核心功能
1. 数据库初始化
2. 基础查询API
3. SSL证书查询
4. 报告生成与展示

### Phase 2: 完整功能
5. WHOIS查询
6. 子域名爆破
7. CT日志查询
8. 企业信息查询

### Phase 3: 增强功能
9. 安全建议引擎
10. PDF导出
11. 历史记录管理
12. 响应式优化
