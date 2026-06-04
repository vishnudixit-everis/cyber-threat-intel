import { useState, useRef, useEffect } from 'react'
import { useQuery, useMutation } from '@tanstack/react-query'
import {
  Box,
  Card,
  CardContent,
  TextField,
  IconButton,
  Typography,
  CircularProgress,
  Chip,
  List,
  ListItem,
  ListItemButton,
  ListItemText,
  Drawer,
  Divider,
  Button,
  Tooltip,
  Paper,
  Avatar,
} from '@mui/material'
import {
  Send,
  Psychology,
  History,
  Add,
  Delete,
  Source,
  ExpandMore,
  ExpandLess,
} from '@mui/icons-material'
import ReactMarkdown from 'react-markdown'
import { Prism as SyntaxHighlighter } from 'react-syntax-highlighter'
import { oneDark } from 'react-syntax-highlighter/dist/esm/styles/prism'
import { chatApi, ChatMessage, ChatSession } from '../api/chat'

interface Message extends ChatMessage {
  sources?: Array<{
    content: string
    source: string
    relevance: number
  }>
}

function ChatMessageBubble({
  message,
  isUser,
}: {
  message: Message
  isUser: boolean
}) {
  const [showSources, setShowSources] = useState(false)

  return (
    <Box
      sx={{
        display: 'flex',
        justifyContent: isUser ? 'flex-end' : 'flex-start',
        mb: 2,
      }}
    >
      {!isUser && (
        <Avatar
          sx={{
            bgcolor: 'primary.main',
            width: 36,
            height: 36,
            mr: 1,
          }}
        >
          <Psychology fontSize="small" />
        </Avatar>
      )}

      <Box sx={{ maxWidth: '75%' }}>
        <Paper
          elevation={0}
          sx={{
            p: 2,
            backgroundColor: isUser ? 'primary.main' : 'background.default',
            borderRadius: 2,
            borderTopRightRadius: isUser ? 0 : 2,
            borderTopLeftRadius: isUser ? 2 : 0,
          }}
        >
          <ReactMarkdown
            components={{
              code({ node, inline, className, children, ...props }: any) {
                const match = /language-(\w+)/.exec(className || '')
                return !inline && match ? (
                  <SyntaxHighlighter
                    style={oneDark}
                    language={match[1]}
                    PreTag="div"
                    {...props}
                  >
                    {String(children).replace(/\n$/, '')}
                  </SyntaxHighlighter>
                ) : (
                  <code
                    className={className}
                    style={{
                      backgroundColor: 'rgba(0,0,0,0.2)',
                      padding: '2px 6px',
                      borderRadius: 4,
                    }}
                    {...props}
                  >
                    {children}
                  </code>
                )
              },
            }}
          >
            {message.content}
          </ReactMarkdown>
        </Paper>

        {message.sources && message.sources.length > 0 && (
          <Box sx={{ mt: 1 }}>
            <Button
              size="small"
              startIcon={showSources ? <ExpandLess /> : <ExpandMore />}
              onClick={() => setShowSources(!showSources)}
            >
              {message.sources.length} Sources
            </Button>

            {showSources && (
              <Box sx={{ mt: 1, pl: 2 }}>
                {message.sources.map((source, index) => (
                  <Paper
                    key={index}
                    sx={{
                      p: 1.5,
                      mb: 1,
                      backgroundColor: 'background.default',
                    }}
                  >
                    <Box
                      sx={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 1,
                        mb: 0.5,
                      }}
                    >
                      <Source fontSize="small" color="primary" />
                      <Typography variant="caption" color="primary">
                        {source.source}
                      </Typography>
                      <Chip
                        label={`${Math.round(source.relevance * 100)}%`}
                        size="small"
                        variant="outlined"
                      />
                    </Box>
                    <Typography variant="body2" color="text.secondary">
                      {source.content}
                    </Typography>
                  </Paper>
                ))}
              </Box>
            )}
          </Box>
        )}

        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ display: 'block', mt: 0.5 }}
        >
          {new Date(message.timestamp).toLocaleTimeString()}
        </Typography>
      </Box>

      {isUser && (
        <Avatar
          sx={{
            bgcolor: 'secondary.main',
            width: 36,
            height: 36,
            ml: 1,
          }}
        >
          U
        </Avatar>
      )}
    </Box>
  )
}

export default function AIChatPage() {
  const [input, setInput] = useState('')
  const [messages, setMessages] = useState<Message[]>([])
  const [sessionId, setSessionId] = useState<string | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const messagesEndRef = useRef<HTMLDivElement>(null)

  const { data: sessions, refetch: refetchSessions } = useQuery({
    queryKey: ['chat-sessions'],
    queryFn: chatApi.listSessions,
  })

  const { data: suggestions } = useQuery({
    queryKey: ['chat-suggestions'],
    queryFn: chatApi.getSuggestions,
  })

  const sendMutation = useMutation({
    mutationFn: (message: string) =>
      chatApi.sendMessage({
        message,
        session_id: sessionId || undefined,
        use_rag: true,
        include_sources: true,
      }),
    onSuccess: (data) => {
      setSessionId(data.session_id)
      setMessages((prev) => [
        ...prev,
        {
          ...data.message,
          sources: data.sources,
        },
      ])
      refetchSessions()
    },
  })

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }

  useEffect(() => {
    scrollToBottom()
  }, [messages])

  const handleSend = () => {
    if (!input.trim() || sendMutation.isPending) return

    const userMessage: Message = {
      role: 'user',
      content: input,
      timestamp: new Date().toISOString(),
    }
    setMessages((prev) => [...prev, userMessage])
    sendMutation.mutate(input)
    setInput('')
  }

  const handleKeyPress = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleSend()
    }
  }

  const startNewChat = () => {
    setSessionId(null)
    setMessages([])
  }

  const loadSession = async (id: string) => {
    try {
      const history = await chatApi.getHistory(id)
      setSessionId(id)
      setMessages(history.messages)
      setDrawerOpen(false)
    } catch (error) {
      console.error('Failed to load session:', error)
    }
  }

  const handleSuggestionClick = (suggestion: string) => {
    setInput(suggestion)
  }

  return (
    <Box sx={{ display: 'flex', height: 'calc(100vh - 128px)' }}>
      {/* Chat History Drawer */}
      <Drawer
        anchor="left"
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        sx={{ '& .MuiDrawer-paper': { width: 300 } }}
      >
        <Box sx={{ p: 2 }}>
          <Box
            sx={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              mb: 2,
            }}
          >
            <Typography variant="h6">Chat History</Typography>
            <IconButton onClick={startNewChat}>
              <Add />
            </IconButton>
          </Box>
          <Divider sx={{ mb: 2 }} />
          <List>
            {sessions?.sessions.map((session) => (
              <ListItem
                key={session.id}
                disablePadding
                secondaryAction={
                  <IconButton
                    edge="end"
                    onClick={async () => {
                      await chatApi.deleteSession(session.id)
                      refetchSessions()
                    }}
                  >
                    <Delete fontSize="small" />
                  </IconButton>
                }
              >
                <ListItemButton onClick={() => loadSession(session.id)}>
                  <ListItemText
                    primary={session.title || 'New Chat'}
                    secondary={`${session.message_count} messages`}
                  />
                </ListItemButton>
              </ListItem>
            ))}
          </List>
        </Box>
      </Drawer>

      {/* Main Chat Area */}
      <Box sx={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
        {/* Header */}
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            gap: 2,
            mb: 2,
          }}
        >
          <IconButton onClick={() => setDrawerOpen(true)}>
            <History />
          </IconButton>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>
            AI Threat Intelligence Assistant
          </Typography>
          <Tooltip title="New Chat">
            <IconButton onClick={startNewChat}>
              <Add />
            </IconButton>
          </Tooltip>
        </Box>

        {/* Messages Area */}
        <Card sx={{ flex: 1, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
          <CardContent sx={{ flex: 1, overflowY: 'auto', p: 3 }}>
            {messages.length === 0 ? (
              <Box sx={{ textAlign: 'center', py: 4 }}>
                <Psychology sx={{ fontSize: 64, color: 'primary.main', mb: 2 }} />
                <Typography variant="h6" sx={{ mb: 1 }}>
                  How can I help you today?
                </Typography>
                <Typography color="text.secondary" sx={{ mb: 4 }}>
                  Ask me about threats, IOCs, vulnerabilities, or get analysis help.
                </Typography>

                {/* Suggestions */}
                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, justifyContent: 'center' }}>
                  {suggestions?.suggestions.slice(0, 4).map((suggestion, index) => (
                    <Chip
                      key={index}
                      label={suggestion}
                      onClick={() => handleSuggestionClick(suggestion)}
                      sx={{
                        maxWidth: 250,
                        cursor: 'pointer',
                        '&:hover': { backgroundColor: 'primary.dark' },
                      }}
                    />
                  ))}
                </Box>
              </Box>
            ) : (
              <>
                {messages.map((message, index) => (
                  <ChatMessageBubble
                    key={index}
                    message={message}
                    isUser={message.role === 'user'}
                  />
                ))}

                {sendMutation.isPending && (
                  <Box sx={{ display: 'flex', gap: 2, alignItems: 'center' }}>
                    <Avatar sx={{ bgcolor: 'primary.main', width: 36, height: 36 }}>
                      <Psychology fontSize="small" />
                    </Avatar>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                      <CircularProgress size={20} />
                      <Typography color="text.secondary">
                        Analyzing...
                      </Typography>
                    </Box>
                  </Box>
                )}

                <div ref={messagesEndRef} />
              </>
            )}
          </CardContent>

          {/* Input Area */}
          <Box
            sx={{
              p: 2,
              borderTop: '1px solid',
              borderColor: 'divider',
              backgroundColor: 'background.default',
            }}
          >
            <Box sx={{ display: 'flex', gap: 1 }}>
              <TextField
                fullWidth
                multiline
                maxRows={4}
                placeholder="Ask about threats, IOCs, CVEs..."
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyPress={handleKeyPress}
                disabled={sendMutation.isPending}
              />
              <IconButton
                color="primary"
                onClick={handleSend}
                disabled={!input.trim() || sendMutation.isPending}
                sx={{
                  backgroundColor: 'primary.main',
                  '&:hover': { backgroundColor: 'primary.dark' },
                  '&:disabled': { backgroundColor: 'action.disabled' },
                }}
              >
                <Send />
              </IconButton>
            </Box>
          </Box>
        </Card>
      </Box>
    </Box>
  )
}
