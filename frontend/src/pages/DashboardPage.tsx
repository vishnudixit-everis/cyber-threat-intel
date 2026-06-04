import { useQuery } from '@tanstack/react-query'
import {
  Box,
  Grid,
  Card,
  CardContent,
  Typography,
  Chip,
  LinearProgress,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  IconButton,
  Tooltip,
} from '@mui/material'
import {
  TrendingUp,
  TrendingDown,
  Security,
  BugReport,
  Fingerprint,
  Warning,
  Refresh,
  ArrowForward,
} from '@mui/icons-material'
import { useNavigate } from 'react-router-dom'
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  Title,
  Tooltip as ChartTooltip,
  Legend,
  ArcElement,
} from 'chart.js'
import { Line, Doughnut } from 'react-chartjs-2'
import { dashboardApi, DashboardOverview } from '../api/dashboard'

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  Title,
  ChartTooltip,
  Legend,
  ArcElement
)

const severityColors = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#eab308',
  low: '#22c55e',
  info: '#3b82f6',
}

function MetricCard({
  title,
  value,
  change,
  trend,
  icon,
  color = 'primary',
}: {
  title: string
  value: number | string
  change?: number
  trend?: 'up' | 'down'
  icon: React.ReactNode
  color?: string
}) {
  return (
    <Card sx={{ height: '100%' }}>
      <CardContent>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
          <Box
            sx={{
              p: 1.5,
              borderRadius: 2,
              backgroundColor: `${color}.main`,
              opacity: 0.2,
            }}
          >
            {icon}
          </Box>
          {change !== undefined && (
            <Chip
              size="small"
              icon={trend === 'up' ? <TrendingUp /> : <TrendingDown />}
              label={`${change > 0 ? '+' : ''}${change}%`}
              color={trend === 'up' ? 'error' : 'success'}
              variant="outlined"
            />
          )}
        </Box>
        <Typography variant="h4" sx={{ fontWeight: 700, mb: 0.5 }}>
          {value}
        </Typography>
        <Typography variant="body2" color="text.secondary">
          {title}
        </Typography>
      </CardContent>
    </Card>
  )
}

function SeverityChart({ data }: { data: Record<string, number> }) {
  const chartData = {
    labels: Object.keys(data).map(
      (key) => key.charAt(0).toUpperCase() + key.slice(1)
    ),
    datasets: [
      {
        data: Object.values(data),
        backgroundColor: Object.keys(data).map(
          (key) => severityColors[key as keyof typeof severityColors] || '#64748b'
        ),
        borderWidth: 0,
      },
    ],
  }

  return (
    <Box sx={{ height: 200 }}>
      <Doughnut
        data={chartData}
        options={{
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: 'right',
              labels: {
                color: '#e2e8f0',
              },
            },
          },
        }}
      />
    </Box>
  )
}

export default function DashboardPage() {
  const navigate = useNavigate()

  const { data: overview, isLoading, refetch } = useQuery({
    queryKey: ['dashboard-overview'],
    queryFn: dashboardApi.getOverview,
  })

  const { data: trends } = useQuery({
    queryKey: ['dashboard-trends', '7d'],
    queryFn: () => dashboardApi.getTrends('7d'),
  })

  const { data: alerts } = useQuery({
    queryKey: ['dashboard-alerts'],
    queryFn: () => dashboardApi.getAlerts({ page: 1 }),
  })

  const trendChartData = {
    labels: trends?.trends.map((t) => t.date) || [],
    datasets: [
      {
        label: 'Threats',
        data: trends?.trends.map((t) => t.count) || [],
        borderColor: '#3b82f6',
        backgroundColor: 'rgba(59, 130, 246, 0.1)',
        fill: true,
        tension: 0.4,
      },
    ],
  }

  if (isLoading) {
    return (
      <Box>
        <LinearProgress />
        <Typography sx={{ mt: 2 }}>Loading dashboard...</Typography>
      </Box>
    )
  }

  return (
    <Box>
      <Box
        sx={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          mb: 3,
        }}
      >
        <Typography variant="h4" sx={{ fontWeight: 700 }}>
          Dashboard
        </Typography>
        <Tooltip title="Refresh">
          <IconButton onClick={() => refetch()}>
            <Refresh />
          </IconButton>
        </Tooltip>
      </Box>

      {/* Metric Cards */}
      <Grid container spacing={3} sx={{ mb: 4 }}>
        <Grid item xs={12} sm={6} md={3}>
          <MetricCard
            title="Total Threats"
            value={overview?.total_threats || 0}
            change={12}
            trend="up"
            icon={<Security />}
            color="error"
          />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <MetricCard
            title="Active IOCs"
            value={overview?.total_iocs || 0}
            icon={<Fingerprint />}
            color="warning"
          />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <MetricCard
            title="CVEs Tracked"
            value={overview?.total_cves || 0}
            icon={<BugReport />}
            color="info"
          />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <MetricCard
            title="Active Incidents"
            value={overview?.active_incidents || 0}
            change={-5}
            trend="down"
            icon={<Warning />}
            color="success"
          />
        </Grid>
      </Grid>

      <Grid container spacing={3}>
        {/* Threat Trend Chart */}
        <Grid item xs={12} md={8}>
          <Card>
            <CardContent>
              <Typography variant="h6" sx={{ mb: 2, fontWeight: 600 }}>
                Threat Trend (7 Days)
              </Typography>
              <Box sx={{ height: 300 }}>
                <Line
                  data={trendChartData}
                  options={{
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                      x: {
                        grid: { color: '#334155' },
                        ticks: { color: '#94a3b8' },
                      },
                      y: {
                        grid: { color: '#334155' },
                        ticks: { color: '#94a3b8' },
                      },
                    },
                    plugins: {
                      legend: { display: false },
                    },
                  }}
                />
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Severity Distribution */}
        <Grid item xs={12} md={4}>
          <Card sx={{ height: '100%' }}>
            <CardContent>
              <Typography variant="h6" sx={{ mb: 2, fontWeight: 600 }}>
                Threats by Severity
              </Typography>
              <SeverityChart data={overview?.threats_by_severity || {}} />
            </CardContent>
          </Card>
        </Grid>

        {/* Recent Activity */}
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Box
                sx={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  mb: 2,
                }}
              >
                <Typography variant="h6" sx={{ fontWeight: 600 }}>
                  Recent Activity
                </Typography>
                <IconButton size="small" onClick={() => navigate('/threats')}>
                  <ArrowForward />
                </IconButton>
              </Box>
              <List dense>
                {overview?.recent_activity?.slice(0, 5).map((activity) => (
                  <ListItem
                    key={activity.id}
                    sx={{
                      borderRadius: 1,
                      mb: 1,
                      backgroundColor: 'background.default',
                    }}
                  >
                    <ListItemIcon>
                      {activity.type === 'threat' ? (
                        <Security color="error" />
                      ) : (
                        <Fingerprint color="warning" />
                      )}
                    </ListItemIcon>
                    <ListItemText
                      primary={activity.title}
                      secondary={new Date(
                        activity.timestamp
                      ).toLocaleString()}
                    />
                    <Chip
                      size="small"
                      label={activity.severity}
                      sx={{
                        backgroundColor:
                          severityColors[
                            activity.severity as keyof typeof severityColors
                          ] || '#64748b',
                        color: 'white',
                      }}
                    />
                  </ListItem>
                ))}
              </List>
            </CardContent>
          </Card>
        </Grid>

        {/* Active Alerts */}
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Box
                sx={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  mb: 2,
                }}
              >
                <Typography variant="h6" sx={{ fontWeight: 600 }}>
                  Active Alerts ({alerts?.unread_count || 0} unread)
                </Typography>
              </Box>
              <List dense>
                {alerts?.alerts?.slice(0, 5).map((alert) => (
                  <ListItem
                    key={alert.id}
                    sx={{
                      borderRadius: 1,
                      mb: 1,
                      backgroundColor: alert.is_read
                        ? 'background.default'
                        : 'rgba(59, 130, 246, 0.1)',
                      borderLeft: `3px solid ${
                        severityColors[
                          alert.severity as keyof typeof severityColors
                        ] || '#64748b'
                      }`,
                    }}
                  >
                    <ListItemIcon>
                      <Warning
                        sx={{
                          color:
                            severityColors[
                              alert.severity as keyof typeof severityColors
                            ] || '#64748b',
                        }}
                      />
                    </ListItemIcon>
                    <ListItemText
                      primary={alert.title}
                      secondary={alert.description?.substring(0, 60) + '...'}
                    />
                  </ListItem>
                ))}
              </List>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
