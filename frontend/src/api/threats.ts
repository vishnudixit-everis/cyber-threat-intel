import apiClient from './client'

export interface Threat {
  id: string
  title: string
  description: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  category: string
  status: string
  source_name?: string
  source_url?: string
  mitre_tactics?: string[]
  mitre_techniques?: string[]
  tags?: string[]
  risk_score?: number
  ai_summary?: string
  created_at: string
  updated_at: string
}

export interface ThreatListResponse {
  threats: Threat[]
  total: number
  page: number
  page_size: number
  pages: number
}

export interface ThreatAnalysisResponse {
  threat_id: string
  severity_assessment: any
  impact_analysis: string
  mitre_mapping?: any
  recommendations: string[]
  confidence: number
  analysis_timestamp: string
}

export const threatApi = {
  list: async (params: {
    page?: number
    page_size?: number
    severity?: string
    category?: string
    search?: string
  }): Promise<ThreatListResponse> => {
    const response = await apiClient.get('/threats', { params })
    return response.data
  },
  
  get: async (id: string): Promise<Threat> => {
    const response = await apiClient.get(`/threats/${id}`)
    return response.data
  },
  
  create: async (data: Partial<Threat>): Promise<Threat> => {
    const response = await apiClient.post('/threats', data)
    return response.data
  },
  
  update: async (id: string, data: Partial<Threat>): Promise<Threat> => {
    const response = await apiClient.put(`/threats/${id}`, data)
    return response.data
  },
  
  analyze: async (
    id: string,
    options: {
      include_mitre_mapping?: boolean
      include_recommendations?: boolean
    }
  ): Promise<ThreatAnalysisResponse> => {
    const response = await apiClient.post(`/threats/${id}/analyze`, options)
    return response.data
  },
  
  getStats: async (): Promise<any> => {
    const response = await apiClient.get('/threats/stats/overview')
    return response.data
  },
}
