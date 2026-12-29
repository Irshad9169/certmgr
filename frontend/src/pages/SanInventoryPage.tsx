import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import {
  Box,
  Chip,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material'
import { api } from '../lib/api'
import { ErrorBox, Loading, PageHeader, StatusChip, daysColor } from '../components/Shared'
import type { Certificate, Page } from '../types'

export default function SanInventoryPage() {
  const navigate = useNavigate()
  const [search, setSearch] = useState('')

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['certificates', 'san-inventory'],
    queryFn: () =>
      api
        .get<Page<Certificate>>('/certificates', {
          params: { page: 1, page_size: 500, sort_by: 'valid_until', sort_dir: 'asc' },
        })
        .then((r) => r.data),
  })

  const rows = useMemo(() => {
    const all = data?.items ?? []
    if (!search.trim()) return all
    const needle = search.trim().toLowerCase()
    return all.filter(
      (c) =>
        c.domain.toLowerCase().includes(needle) ||
        (c.cert_name ?? '').toLowerCase().includes(needle) ||
        c.sans.some((s) => s.toLowerCase().includes(needle)),
    )
  }, [data, search])

  return (
    <Box>
      <PageHeader
        title="Certificate SAN inventory"
        subtitle="Every certificate with its full list of SANs and expiry, sorted soonest-expiring first"
      />

      <TextField
        label="Search certificate or SAN"
        size="small"
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        sx={{ mb: 2, width: 360 }}
      />

      {isLoading && <Loading />}
      {error && <ErrorBox message="Failed to load certificates" onRetry={refetch} />}

      {!isLoading && !error && (
        <TableContainer component={Paper}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Certificate</TableCell>
                <TableCell>SANs</TableCell>
                <TableCell>Expiry / Validity</TableCell>
                <TableCell>Days</TableCell>
                <TableCell>Status</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map((cert) => (
                <TableRow
                  key={cert.id}
                  hover
                  sx={{ cursor: 'pointer' }}
                  onClick={() => navigate(`/certificates/${cert.id}`)}
                >
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      {cert.cert_name || cert.domain}
                    </Typography>
                    {cert.is_wildcard && (
                      <Chip size="small" variant="outlined" label="wildcard" sx={{ fontSize: 10, mt: 0.5 }} />
                    )}
                  </TableCell>
                  <TableCell>
                    <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap', maxWidth: 480 }}>
                      {cert.sans.length ? (
                        cert.sans.map((san) => (
                          <Chip key={san} size="small" variant="outlined" label={san} sx={{ fontSize: 11 }} />
                        ))
                      ) : (
                        <Typography variant="caption" color="text.secondary">—</Typography>
                      )}
                    </Box>
                  </TableCell>
                  <TableCell>
                    <Typography variant="caption">
                      {cert.valid_until ? new Date(cert.valid_until).toLocaleDateString() : '—'}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ color: daysColor(cert.days_remaining), fontWeight: 600 }}>
                      {cert.days_remaining ?? '—'}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <StatusChip value={cert.status} />
                  </TableCell>
                </TableRow>
              ))}
              {rows.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5}>
                    <Typography variant="body2" color="text.secondary" sx={{ py: 2, textAlign: 'center' }}>
                      No certificates match that search.
                    </Typography>
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>
      )}

      {data && (
        <Typography variant="caption" color="text.secondary" sx={{ mt: 1, display: 'block' }}>
          Showing {rows.length} of {data.total} certificates
          {data.total > 500 ? ' (capped at 500 — narrow with search if you have more)' : ''}.
        </Typography>
      )}
    </Box>
  )
}
