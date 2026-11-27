import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { LoginPage } from './Login'

const signIn = vi.fn()

vi.mock('../store/auth', () => ({
  useAuth: () => ({
    user: null,
    ready: true,
    isAuthenticated: false,
    signIn,
    signOut: vi.fn(),
    refreshUser: vi.fn(),
  }),
}))

function renderLogin() {
  return render(
    <MemoryRouter>
      <LoginPage />
    </MemoryRouter>,
  )
}

describe('LoginPage', () => {
  it('renders the sign-in form and the GitHub button', () => {
    renderLogin()
    expect(screen.getByLabelText('Email')).toBeInTheDocument()
    expect(screen.getByLabelText('Password')).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Sign in' }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Sign in with GitHub' }),
    ).toHaveAttribute('href', expect.stringContaining('/auth/github'))
  })

  it('shows client-side validation errors for empty fields', async () => {
    const user = userEvent.setup()
    renderLogin()
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(screen.getByText('Enter your email address.')).toBeInTheDocument()
    expect(screen.getByText('Enter your password.')).toBeInTheDocument()
    expect(signIn).not.toHaveBeenCalled()
  })

  it('shows a generic error on failed sign-in (FR-03)', async () => {
    const user = userEvent.setup()
    signIn.mockRejectedValueOnce(new Error('bad credentials'))
    renderLogin()
    await user.type(screen.getByLabelText('Email'), 'a@example.com')
    await user.type(screen.getByLabelText('Password'), 'WrongPass1!')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText(/Could not sign you in/)).toBeInTheDocument()
    // Generic wording: never reveals whether the email exists.
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Check your email and password',
    )
  })
})
