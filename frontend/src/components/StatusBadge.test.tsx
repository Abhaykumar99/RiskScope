import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { StatusBadge } from './StatusBadge'

describe('StatusBadge (SRS FR-47 lifecycle)', () => {
  it.each([
    ['queued', 'Queued'],
    ['cloning', 'Cloning'],
    ['scanning', 'Scanning'],
    ['correlating', 'Correlating'],
    ['scoring', 'Scoring'],
    ['complete', 'Complete'],
    ['completed', 'Complete'],
    ['partial', 'Partial'],
    ['failed', 'Failed'],
    ['timed-out', 'Timed out'],
    ['timed_out', 'Timed out'],
  ])('renders %s as %s', (status, label) => {
    render(<StatusBadge status={status} />)
    expect(screen.getByText(label)).toBeInTheDocument()
  })
})
