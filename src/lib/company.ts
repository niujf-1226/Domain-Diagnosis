import axios from 'axios';
import { Company } from './types';

// 公司CRM API配置
const CRM_API_URL = process.env.CRM_API_URL || 'https://crm.example.com/api';
const CRM_API_KEY = process.env.CRM_API_KEY || '';

// 企查查API配置
const QCC_API_KEY = process.env.QCC_API_KEY || '';

interface CRMSearchResult {
  success: boolean;
  data?: {
    id: string;
    name: string;
    unified_social_credit_code?: string;
    legal_person?: string;
    registered_capital?: string;
    establishment_date?: string;
    business_status?: string;
    address?: string;
  };
}

interface QCCSearchResult {
  Status: string;
  Result?: {
    Name?: string;
    CreditCode?: string;
    LegalPerson?: string;
    RegisteredCapital?: string;
    EstablismentDate?: string;
    BusinessStatus?: string;
    Address?: string;
  };
}

// 先从CRM查询
export async function searchCRM(companyName: string): Promise<Company | null> {
  if (!CRM_API_KEY) {
    return null;
  }

  try {
    const response = await axios.get<CRMSearchResult>(
      `${CRM_API_URL}/company/search`,
      {
        params: { name: companyName },
        headers: {
          'Authorization': `Bearer ${CRM_API_KEY}`,
          'Content-Type': 'application/json',
        },
        timeout: 10000,
      }
    );

    if (response.data.success && response.data.data) {
      const data = response.data.data;
      return {
        query_id: '',
        name: data.name,
        source: 'crm',
        unified_social_credit_code: data.unified_social_credit_code,
        legal_person: data.legal_person,
        registered_capital: data.registered_capital,
        establishment_date: data.establishment_date,
        business_status: data.business_status,
        address: data.address,
        crm_synced: true,
      };
    }
  } catch (error) {
    console.error('CRM search error:', error);
  }

  return null;
}

// 从企查查查询
export async function searchQCC(companyName: string): Promise<Company | null> {
  if (!QCC_API_KEY) {
    return null;
  }

  try {
    const response = await axios.get<QCCSearchResult>(
      'https://www.qcc.com/api/search',
      {
        params: { key: QCC_API_KEY, word: companyName },
        timeout: 10000,
      }
    );

    if (response.data.Status === '200' && response.data.Result) {
      const result = response.data.Result;
      const company: Company = {
        query_id: '',
        name: result.Name || companyName,
        source: 'qcc',
        unified_social_credit_code: result.CreditCode,
        legal_person: result.LegalPerson,
        registered_capital: result.RegisteredCapital,
        establishment_date: result.EstablismentDate,
        business_status: result.BusinessStatus,
        address: result.Address,
        crm_synced: false,
      };

      // 如果CRM有记录，同步到CRM
      if (CRM_API_KEY) {
        await syncToCRM(company);
      }

      return company;
    }
  } catch (error) {
    console.error('QCC search error:', error);
  }

  return null;
}

// 同步到CRM
async function syncToCRM(company: Company): Promise<boolean> {
  if (!CRM_API_KEY) {
    return false;
  }

  try {
    await axios.post(
      `${CRM_API_URL}/company`,
      {
        name: company.name,
        unified_social_credit_code: company.unified_social_credit_code,
        legal_person: company.legal_person,
        registered_capital: company.registered_capital,
        establishment_date: company.establishment_date,
        business_status: company.business_status,
        address: company.address,
        source: 'qcc',
      },
      {
        headers: {
          'Authorization': `Bearer ${CRM_API_KEY}`,
          'Content-Type': 'application/json',
        },
        timeout: 10000,
      }
    );
    return true;
  } catch (error) {
    console.error('Sync to CRM error:', error);
    return false;
  }
}

// 综合查询函数
export async function searchCompany(companyName: string): Promise<Company | null> {
  if (!companyName) {
    return null;
  }

  // 1. 先查询CRM
  const crmResult = await searchCRM(companyName);
  if (crmResult) {
    return crmResult;
  }

  // 2. CRM无记录，查询企查查
  const qccResult = await searchQCC(companyName);
  if (qccResult) {
    return qccResult;
  }

  return null;
}
