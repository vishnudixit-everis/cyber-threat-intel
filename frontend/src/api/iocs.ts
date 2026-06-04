import apiClient from './client'

export interface IOC {
  id: string
  value: string
  ioc_type: 'ip' | 'domain' | 'hash_md5' | 'hash_sha1' | 'hash_sha256' | 'url' | 'email'
  threat_id?: string
  source?: string
  confidence: 'low' | 'medium' | 'high'
  is_malicious: boolean
  tags?: string[]
  enrichment?: any
  last_enriched?: string
  created_at: string
}

export interface IOCListResponse {
  iocs: IOC[]
  total: number
  page: number
  page_size: number
  pages: number
}

export interface IOCEnrichResponse {
  ioc_id: string
  enrichment: any
  is_malicious: boolean
  confidence: string
  sources_queried: string[]
  enriched_at: string
}

export const iocApi = {
  list: async (params: {
    page?: number
    page_size?: number
    ioc_type?: string
    is_malicious?: boolean
    search?: string
  }): Promise<IOCListResponse> => {
    const response = await apiClient.get('/iocs', { params })
    return response.data
  },
  
  get: async (id: string): Promise<IOC> => {
    const response = await apiClient.get(`/iocs/${id}`)
    return response.data
  },
  
  create: async (data: Partial<IOC>): Promise<IOC> => {
    const response = await apiClient.post('/iocs', data)
    return response.data
  },
  
  bulkCreate: async (data: {
    iocs: Partial<IOC>[]
    threat_id?: string
    source?: string
  }): Promise<any> => {
    const response = await apiClient.post('/iocs/bulk', data)
    return response.data
  },
  
  enrich: async (id: string, sources: string[]): Promise<IOCEnrichResponse> => {
    const response = await apiClient.post(`/iocs/${id}/enrich`, { sources })
    return response.data
  },
  
  delete: async (id: string): Promise<void> => {
    await apiClient.delete(`/iocs/${id}`)
  },
  
  getStats: async (): Promise<any> => {
    const response = await apiClient.get('/iocs/stats/overview')
    return response.data
  },
}
