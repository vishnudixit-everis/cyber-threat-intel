import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import {
  Box,
  Card,
  CardContent,
  Grid,
  Typography,
  TextField,
  Select,
  MenuItem,
  FormControl,
  InputLabel,
  Chip,
  IconButton,
  Pagination,
  InputAdornment,
  Button,
  Tooltip,
  LinearProgress,
} from '@mui/material'
import {
  Search,
  FilterList,
  Refresh,
  OpenInNew,
  Psychology,
} from '@mui/icons-material'
import { threatApi, Threat } from '../api/threats'

const severityColors = {
  critical: { bg: '#dc2626', text: 'white' },
  high: { bg: '#ea580c', text: 'white' },
  medium: { bg: '#eab308', text: 'black' },
  low: { bg: '#22c55e', text: 'white' },
}

function ThreatCard({ threat }: { threat: Threat }) {
  const navigate = useNavigate()
  const severity = severityColors[threat.severity] || { bg: '#64748b', text: 'white' }

  return (
    <Card
      sx={{
        height: '100%',
        cursor: 'pointer',
        transition: 'all 0.2s',
        '&:hover': {
          transform: 'translateY(-2px)',
          boxShadow: 4,
          borderColor: 'primary.main',
        },
      }}
      onClick={() => navigate(`/threats/${threat.id}`)}
    >
      <CardContent>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
          <Chip
            label={threat.severity.toUpperCase()}
            size="small"
            sx={{
              backgroundColor: severity.bg,
              color: severity.text,
              fontWeight: 600,
            }}
          />
          <Typography variant="caption" color="text.secondary">
            {new Date(threat.created_at).toLocaleDateString()}
          </Typography>
        </Box>

        <Typography variant="h6" sx={{ mb: 1, fontWeight: 600 }}>
          {threat.title}
        </Typography>

        <Typography
          variant="body2"
          color="text.secondary"
          sx={{
            mb: 2,
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            display: '-webkit-box',
            WebkitLineClamp: 3,
            WebkitBoxOrient: 'vertical',
          }}
        >
          {threat.description}
        </Typography>

        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5, mb: 2 }}>
          {threat.tags?.slice(0, 3).map((tag) => (
            <Chip
              key={tag}
              label={tag}
              size="small"
              variant="outlined"
              sx={{ fontSize: '0.7rem' }}
            />
          ))}
          {(threat.tags?.length || 0) > 3 && (
            <Chip
              label={`+${(threat.tags?.length || 0) - 3}`}
              size="small"
              variant="outlined"
            />
          )}
        </Box>

        <Box
          sx={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
          }}
        >
          <Typography variant="caption" color="text.secondary">
            {threat.category}
          </Typography>
          {threat.source_name && (
            <Typography variant="caption" color="primary">
              {threat.source_name}
            </Typography>
          )}
        </Box>

        {threat.ai_summary && (
          <Box
            sx={{
              mt: 2,
              pt: 2,
              borderTop: '1px solid',
              borderColor: 'divider',
            }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 1 }}>
              <Psychology fontSize="small" color="primary" />
              <Typography variant="caption" color="primary">
                AI Summary
              </Typography>
            </Box>
            <Typography variant="body2" color="text.secondary">
              {threat.ai_summary.substring(0, 100)}...
            </Typography>
          </Box>
        )}
      </CardContent>
    </Card>
  )
}

export default function ThreatFeedPage() {
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('')
  const [category, setCategory] = useState('')
  const pageSize = 12

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['threats', page, search, severity, category],
    queryFn: () =>
      threatApi.list({
        page,
        page_size: pageSize,
        search: search || undefined,
        severity: severity || undefined,
        category: category || undefined,
      }),
  })

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault()
    setPage(1)
    refetch()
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
          Threat Intelligence Feed
        </Typography>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Tooltip title="Refresh">
            <IconButton onClick={() => refetch()}>
              <Refresh />
            </IconButton>
          </Tooltip>
          <Button variant="contained" startIcon={<FilterList />}>
            Advanced Filters
          </Button>
        </Box>
      </Box>

      {/* Search and Filters */}
      <Card sx={{ mb: 3 }}>
        <CardContent>
          <form onSubmit={handleSearch}>
            <Grid container spacing={2} alignItems="center">
              <Grid item xs={12} md={5}>
                <TextField
                  fullWidth
                  placeholder="Search threats..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  InputProps={{
                    startAdornment: (
                      <InputAdornment position="start">
                        <Search />
                      </InputAdornment>
                    ),
                  }}
                />
              </Grid>
              <Grid item xs={6} md={2}>
                <FormControl fullWidth>
                  <InputLabel>Severity</InputLabel>
                  <Select
                    value={severity}
                    label="Severity"
                    onChange={(e) => setSeverity(e.target.value)}
                  >
                    <MenuItem value="">All</MenuItem>
                    <MenuItem value="critical">Critical</MenuItem>
                    <MenuItem value="high">High</MenuItem>
                    <MenuItem value="medium">Medium</MenuItem>
                    <MenuItem value="low">Low</MenuItem>
                  </Select>
                </FormControl>
              </Grid>
              <Grid item xs={6} md={2}>
                <FormControl fullWidth>
                  <InputLabel>Category</InputLabel>
                  <Select
                    value={category}
                    label="Category"
                    onChange={(e) => setCategory(e.target.value)}
                  >
                    <MenuItem value="">All</MenuItem>
                    <MenuItem value="malware">Malware</MenuItem>
                    <MenuItem value="apt">APT</MenuItem>
                    <MenuItem value="phishing">Phishing</MenuItem>
                    <MenuItem value="ransomware">Ransomware</MenuItem>
                  </Select>
                </FormControl>
              </Grid>
              <Grid item xs={12} md={3}>
                <Button
                  fullWidth
                  variant="contained"
                  type="submit"
                  startIcon={<Search />}
                >
                  Search
                </Button>
              </Grid>
            </Grid>
          </form>
        </CardContent>
      </Card>

      {/* Results */}
      {isLoading ? (
        <LinearProgress />
      ) : (
        <>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
            Showing {data?.threats.length || 0} of {data?.total || 0} threats
          </Typography>

          <Grid container spacing={3}>
            {data?.threats.map((threat) => (
              <Grid item xs={12} sm={6} md={4} key={threat.id}>
                <ThreatCard threat={threat} />
              </Grid>
            ))}
          </Grid>

          {/* Pagination */}
          {data && data.pages > 1 && (
            <Box sx={{ display: 'flex', justifyContent: 'center', mt: 4 }}>
              <Pagination
                count={data.pages}
                page={page}
                onChange={(_, value) => setPage(value)}
                color="primary"
              />
            </Box>
          )}
        </>
      )}
    </Box>
  )
}
