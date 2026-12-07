import { useEffect, useState, type FormEvent } from 'react';
import { CheckCircle2, Loader2, LockKeyhole, Shield } from 'lucide-react';
import { authConfig, type AuthConfig } from '../services/authApi';

export default function AuthScreen({
  initialError,
  onLogin,
  onRegister,
}: {
  initialError?: string;
  onLogin: (email: string, password: string) => Promise<void>;
  onRegister: (email: string, password: string, registrationKey: string) => Promise<void>;
}) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [registrationKey, setRegistrationKey] = useState('');
  const [config, setConfig] = useState<AuthConfig>({
    registration_enabled: true,
    registration_key_required: false,
    min_password_length: 8,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    let mounted = true;
    authConfig().then(loaded => {
      if (mounted) setConfig(loaded);
    });
    return () => {
      mounted = false;
    };
  }, []);

  const minLen = config.min_password_length || 8;

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    setNotice('');

    if (mode === 'register' && password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setBusy(true);
    const trimmedEmail = email.trim();
    const secret = password;
    const registrationSecret = registrationKey;

    try {
      if (mode === 'register') {
        await onRegister(trimmedEmail, secret, registrationSecret);
        setPassword('');
        setConfirmPassword('');
        setRegistrationKey('');
        setMode('login');
        setNotice(`Account created for ${trimmedEmail}. Sign in with your email and password.`);
      } else {
        await onLogin(trimmedEmail, secret);
        setPassword('');
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not authenticate. Try again.');
    } finally {
      setBusy(false);
    }
  }

  const submitDisabled =
    busy ||
    !email.trim() ||
    password.length < minLen ||
    (mode === 'register' && confirmPassword.length < minLen) ||
    (mode === 'register' && config.registration_key_required && registrationKey.length < 32);

  return (
    <main className="auth-page">
      <section className="auth-panel" aria-labelledby="auth-title">
        <div className="auth-brand">
          <span className="brand-mark"><Shield size={20} /></span>
          <span><strong>Spot the Fake</strong><small>Account security</small></span>
        </div>
        <div className="auth-heading">
          <span className="auth-icon"><LockKeyhole size={19} /></span>
          <div>
            <h1 id="auth-title">{mode === 'login' ? 'Sign in to your account' : 'Create your account'}</h1>
            <p>Access your Spot the Fake security workspace.</p>
          </div>
        </div>

        {notice && (
          <p className="notice success" role="status">
            <CheckCircle2 size={16} />
            <span>{notice}</span>
          </p>
        )}
        {(initialError || error) && (
          <p className="notice error" role="alert">
            {error || initialError}
          </p>
        )}

        <form className="auth-form" onSubmit={submit}>
          <label htmlFor="auth-email">Email address</label>
          <input
            id="auth-email"
            type="email"
            autoComplete="username"
            maxLength={254}
            value={email}
            onChange={event => setEmail(event.target.value)}
            required
            disabled={busy}
          />

          <label htmlFor="auth-password">Password</label>
          <input
            id="auth-password"
            type="password"
            autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
            minLength={minLen}
            maxLength={72}
            value={password}
            onChange={event => setPassword(event.target.value)}
            required
            disabled={busy}
          />

          {mode === 'register' && (
            <>
              <label htmlFor="auth-confirm-password">Confirm password</label>
              <input
                id="auth-confirm-password"
                type="password"
                autoComplete="new-password"
                minLength={minLen}
                maxLength={72}
                value={confirmPassword}
                onChange={event => setConfirmPassword(event.target.value)}
                required
                disabled={busy}
              />
              <p className="auth-hint">Use at least {minLen} characters (up to 72 bytes).</p>
              {config.registration_key_required && (
                <>
                  <label htmlFor="auth-registration-key">Registration code</label>
                  <input
                    id="auth-registration-key"
                    type="password"
                    autoComplete="off"
                    minLength={32}
                    maxLength={256}
                    value={registrationKey}
                    onChange={event => setRegistrationKey(event.target.value)}
                    required
                    disabled={busy}
                  />
                  <p className="auth-hint">Enter the invite code configured by the administrator.</p>
                </>
              )}
            </>
          )}

          <button type="submit" className="button primary auth-submit" disabled={submitDisabled}>
            {busy ? <Loader2 className="spin" size={17} /> : <LockKeyhole size={16} />}
            {mode === 'login' ? 'Sign in' : 'Create account'}
          </button>
        </form>

        {config.registration_enabled && (
          <p className="auth-switch">
            {mode === 'login' ? 'New to Spot the Fake?' : 'Already have an account?'}{' '}
            <button
              type="button"
              onClick={() => {
                setError('');
                setNotice('');
                setPassword('');
                setConfirmPassword('');
                setMode(mode === 'login' ? 'register' : 'login');
              }}
            >
              {mode === 'login' ? 'Create an account' : 'Sign in'}
            </button>
          </p>
        )}
        <p className="auth-footnote">Your session uses secure HttpOnly cookies.</p>
      </section>
    </main>
  );
}
