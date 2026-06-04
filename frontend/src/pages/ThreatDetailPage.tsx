import { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useQuery, useMutation } from '@tanstack/react-query'
import {
  Box,
  Card,
  CardContent,
  Grid,
  Typography,
  Chip,
  Button,
  Divider,
  LinearProgress,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  IconButton,
  Tabs,
  Tab,
  Alert,
  CircularProgress,
} from '@mui/material'
import {
  ArrowBack,
  Psychology,
  Security,
  LinkOutlined,
  LocalOffer,
  Schedule,
  Source,
  Fingerprint,
  BugReport,
} from '@mui/icons-material'
import ReactMarkdown from 'react-markdown'
import { threatApi, Threat, ThreatAnalysisResponse } from '../api/threats'

const severityColors = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#eab308',
  low: '#22c55e',
}

function TabPanel({
  children,
  value,
  index,
}: {
  children: React.ReactNode
  value: number
  index: number
}) {
  return value === index ? <Box sx={{ pt: 3 }}>{children}</Box> : null
}

export default function ThreatDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [tabValue, setTabValue] = useState(0)

  const { data: threat, isLoading } = useQuery({
    queryKey: ['threat', id],
    queryFn: () => threatApi.get(id!),
    enabled: !!id,
  })

  const analyzeMutation = useMutation({
    mutationFn: () =>
      threatApi.analyze(id!, {
        include_mitre_mapping: true,
        include_recommendations: true,
      }),
  })

  if (isLoading) {
    return <LinearProgress />
  }

  if (!threat) {
    return (
      <Box sx={{ textAlign: 'center', py: 4 }}>
        <Typography>Threat not found</Typography>
        <Button onClick={() => navigate('/threats')} sx={{ mt: 2 }}>
          Back to Threats
        </Button>
      </Box>
    )
  }

  const severityColor = severityColors[threat.severity] || '#64748b'

  return (
    <Box>
      {/* Header */}
      <Box sx={{ mb: 3 }}>
        <Button
          startIcon={<ArrowBack />}
          onClick={() => navigate('/threats')}
          sx={{ mb: 2 }}
        >
          Back to Threats
        </Button>

        <Box
          sx={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'flex-start',
          }}
        >
          <Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 1 }}>
              <Typography variant="h4" sx={{ fontWeight: 700 }}>
                {threat.title}
              </Typography>
              <Chip
                label={threat.severity.toUpperCase()}
                sx={{
                  backgroundColor: severityColor,
                  color: 'white',
                  fontWeight: 600,
                }}
              />
            </Box>
            <Typography variant="body2" color="text.secondary">
              {threat.category} • Created{' '}
              {new Date(threat.created_at).toLocaleString()}
            </Typography>
          </Box>

          <Button
            variant="contained"
            startIcon={
              analyzeMutation.isPending ? (
                <CircularProgress size={20} />
              ) : (
                <Psychology />
              )
            }
            onClick={() => analyzeMutation.mutate()}
            disabled={analyzeMutation.isPending}
          >
            AI Analysis
          </Button>
        </Box>
      </Box>

      <Grid container spacing={3}>
        {/* Main Content */}
        <Grid item xs={12} md={8}>
          <Card>
            <CardContent>
              <Tabs
                value={tabValue}
                onChange={(_, value) => setTabValue(value)}
              >
                <Tab label="Overview" />
                <Tab label="MITRE ATT&CK" />
                <Tab label="IOCs" />
                <Tab label="AI Analysis" />
              </Tabs>

              <TabPanel value={tabValue} index={0}>
                <Typography variant="h6" sx={{ mb: 2, fontWeight: 600 }}>
                  Description
                </Typography>
                <Typography
                  variant="body1"
                  sx={{ whiteSpace: 'pre-wrap', mb: 3 }}
                >
                  {threat.description}
                </Typography>

                {threat.source_url && (
                  <Box sx={{ mb: 3 }}>
                    <Typography
                      variant="h6"
                      sx={{ mb: 1, fontWeight: 600 }}
                    >
                      Source
                    </Typography>
                    <Button
                      href={threat.source_url}
                      target="_blank"
                      startIcon={<LinkOutlined />}
                    >
                      {threat.source_name || 'View Source'}
                    </Button>
                  </Box>
                )}

                {threat.tags && threat.tags.length > 0 && (
                  <Box>
                    <Typography
                      variant="h6"
                      sx={{ mb: 1, fontWeight: 600 }}
                    >
                      Tags
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                      {threat.tags.map((tag) => (
                        <Chip
                          key={tag}
                          label={tag}
                          icon={<LocalOffer />}
                          variant="outlined"
                        />
                      ))}
                    </Box>
                  </Box>
                )}
              </TabPanel>

              <TabPanel value={tabValue} index={1}>
                <Typography variant="h6" sx={{ mb: 2, fontWeight: 600 }}>
                  MITRE ATT&CK Mapping
                </Typography>

                {threat.mitre_tactics && threat.mitre_tactics.length > 0 ? (
                  <>
                    <Typography
                      variant="subtitle2"
                      color="text.secondary"
                      sx={{ mb: 1 }}
                    >
                      Tactics
                    </Typography>
                    <Box
                      sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, mb: 3 }}
                    >
                      {threat.mitre_tactics.map((tactic) => (
                        <Chip
                          key={tactic}
                          label={tactic}
                          color="primary"
                          variant="outlined"
                        />
                      ))}
                    </Box>

                    <Typography
                      variant="subtitle2"
                      color="text.secondary"
                      sx={{ mb: 1 }}
                    >
                      Techniques
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                      {threat.mitre_techniques?.map((technique) => (
                        <Chip
                          key={technique}
                          label={technique}
                          color="secondary"
                          variant="outlined"
                        />
                      ))}
                    </Box>
                  </>
                ) : (
                  <Alert severity="info">
                    No MITRE ATT&CK mapping available. Run AI Analysis to
                    generate.
                  </Alert>
                )}
              </TabPanel>

              <TabPanel value={tabValue} index={2}>
                <Typography variant="h6" sx={{ mb: 2, fontWeight: 600 }}>
                  Associated IOCs
                </Typography>
                <Alert severity="info">
                  IOC correlation coming soon. Run AI Analysis to extract IOCs.
                </Alert>
              </TabPanel>

              <TabPanel value={tabValue} index={3}>
                {analyzeMutation.isSuccess ? (
                  <Box>
                    <Alert severity="success" sx={{ mb: 3 }}>
                      Analysis completed with{' '}
                      {Math.round(
                        (analyzeMutation.data?.confidence || 0) * 100
                      )}
                      % confidence
                    </Alert>

                    <Typography variant="h6" sx={{ mb: 2, fontWeight: 600 }}>
                      AI Analysis Summary
                    </Typography>
                    <Typography sx={{ mb: 3 }}>
                      {analyzeMutation.data?.impact_analysis}
                    </Typography>

                    {analyzeMutation.data?.recommendations && (
                      <>
                        <Typography
                          variant="h6"
                          sx={{ mb: 2, fontWeight: 600 }}
                        >
                          Recommendations
                        </Typography>
                        <List>
                          {analyzeMutation.data.recommendations.map(
                            (rec, index) => (
                              <ListItem key={index}>
                                <ListItemIcon>
                                  <Security color="primary" />
                                </ListItemIcon>
                                <ListItemText primary={rec} />
                              </ListItem>
                            )
                          )}
                        </List>
                      </>
                    )}
                  </Box>
                ) : threat.ai_summary ? (
                  <Box>
                    <Typography variant="h6" sx={{ mb: 2, fontWeight: 600 }}>
                      AI Summary
                    </Typography>
                    <ReactMarkdown>{threat.ai_summary}</ReactMarkdown>
                  </Box>
                ) : (
                  <Alert severity="info">
                    No AI analysis available yet. Click "AI Analysis" to
                    generate.
                  </Alert>
                )}
              </TabPanel>
            </CardContent>
          </Card>
        </Grid>

        {/* Sidebar */}
        <Grid item xs={12} md={4}>
          <Card sx={{ mb: 2 }}>
            <CardContent>
              <Typography variant="h6" sx={{ mb: 2, fontWeight: 600 }}>
                Threat Details
              </Typography>
              <List dense>
                <ListItem>
                  <ListItemIcon>
                    <Security />
                  </ListItemIcon>
                  <ListItemText
                    primary="Severity"
                    secondary={
                      <Chip
                        label={threat.severity}
                        size="small"
                        sx={{
                          backgroundColor: severityColor,
                          color: 'white',
                        }}
                      />
                    }
                  />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <LocalOffer />
                  </ListItemIcon>
                  <ListItemText
                    primary="Category"
                    secondary={threat.category}
                  />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <Schedule />
                  </ListItemIcon>
                  <ListItemText
                    primary="Status"
                    secondary={threat.status}
                  />
                </ListItem>
                {threat.risk_score && (
                  <ListItem>
                    <ListItemIcon>
                      <BugReport />
                    </ListItemIcon>
                    <ListItemText
                      primary="Risk Score"
                      secondary={`${threat.risk_score.toFixed(1)} / 10`}
                    />
                  </ListItem>
                )}
                <ListItem>
                  <ListItemIcon>
                    <Source />
                  </ListItemIcon>
                  <ListItemText
                    primary="Source"
                    secondary={threat.source_name || 'Unknown'}
                  />
                </ListItem>
              </List>
            </CardContent>
          </Card>

          <Card>
            <CardContent>
              <Typography variant="h6" sx={{ mb: 2, fontWeight: 600 }}>
                Quick Actions
              </Typography>
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                <Button variant="outlined" startIcon={<Fingerprint />} fullWidth>
                  Extract IOCs
                </Button>
                <Button variant="outlined" startIcon={<Psychology />} fullWidth>
                  Generate Report
                </Button>
                <Button variant="outlined" startIcon={<LinkOutlined />} fullWidth>
                  Find Related
                </Button>
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
