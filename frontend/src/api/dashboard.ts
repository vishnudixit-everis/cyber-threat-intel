import apiClient from './client'

export interface DashboardOverview {
  total_threats: number
  total_iocs: number
  total_cves: number
  active_incidents: number
  threats_by_severity: Record<string, number>
  iocs_by_type: Record<string, number>
  cves_by_severity: Record<string, number>
  recent_activity: Array<{
    type: string
    id: string
    title: string
    severity: string
    timestamp: string
  }>
}

export interface ThreatTrend {
  date: string
  count: number
  severity_breakdown: Record<string, number>
}

export interface Alert {
  id: string
  type: string
  severity: string
  title: string
  description: string
  timestamp: string
  source?: string
  is_read: boolean
}

export const dashboardApi = {
  getOverview: async (): Promise<DashboardOverview> => {
    const response = await apiClient.get('/dashboard/overview')
    return response.data
  },
  
  getTrends: async (period: '24h' | '7d' | '30d' | '90d'): Promise<{
    period: string
    trends: ThreatTrend[]
    summary: any
  }> => {
    const response = await apiClient.get('/dashboard/trends', {
      params: { period },
    })
    return response.data
  },
  
  getAlerts: async (params?: {
    page?: number
    severity?: string
    unread_only?: boolean
  }): Promise<{
    alerts: Alert[]
    total: number
    unread_count: number
  }> => {
    const response = await apiClient.get('/dashboard/alerts', { params })
    return response.data
  },
  
  getMetrics: async (): Promise<{
    metrics: Array<{
      title: string
      value: any
      change?: number
      change_period?: string
      trend?: string
    }>
  }> => {
    const response = await apiClient.get('/dashboard/metrics')
    return response.data
  },
}
