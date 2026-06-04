import apiClient from './client'

export interface ChatMessage {
  role: 'user' | 'assistant' | 'system'
  content: string
  timestamp: string
  metadata?: any
}

export interface ChatResponse {
  session_id: string
  message: ChatMessage
  sources: Array<{
    content: string
    source: string
    relevance: number
  }>
  processing_time: number
  tokens_used?: number
}

export interface ChatSession {
  id: string
  title?: string
  message_count: number
  created_at: string
  last_message_at: string
}

export const chatApi = {
  sendMessage: async (data: {
    message: string
    session_id?: string
    use_rag?: boolean
    include_sources?: boolean
  }): Promise<ChatResponse> => {
    const response = await apiClient.post('/chat', data)
    return response.data
  },
  
  getHistory: async (sessionId: string): Promise<{
    session_id: string
    messages: ChatMessage[]
    created_at: string
    updated_at: string
  }> => {
    const response = await apiClient.get(`/chat/history/${sessionId}`)
    return response.data
  },
  
  listSessions: async (): Promise<{
    sessions: ChatSession[]
    total: number
  }> => {
    const response = await apiClient.get('/chat/sessions')
    return response.data
  },
  
  deleteSession: async (sessionId: string): Promise<void> => {
    await apiClient.delete(`/chat/sessions/${sessionId}`)
  },
  
  getSuggestions: async (): Promise<{ suggestions: string[] }> => {
    const response = await apiClient.get('/chat/suggestions')
    return response.data
  },
}
