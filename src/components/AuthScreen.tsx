import { useState, type FormEvent } from 'react';
import { Loader2, LockKeyhole, Shield } from 'lucide-react';

export default function AuthScreen({
  initialError, onLogin, onRegister,
}: {
  initialError?: string;
  onLogin: (email: string, password: string) => Promise<void>;
  onRegister: (email: string, password: string, registrationKey: string) => Promise<void>;
}) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [registrationKey, setRegistrationKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    setBusy(true);
    const secret = password;
    const registrationSecret = registrationKey;
    setPassword('');
    setRegistrationKey('');
    try {
      if (mode === 'register') await onRegister(email.trim(), secret, registrationSecret);
      else await onLogin(email.trim(), secret);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not authenticate. Try again.');
    } finally {
      setPassword('');
      setRegistrationKey('');
      setBusy(false);
    }
  }

  return <main className="auth-page">
    <section className="auth-panel" aria-labelledby="auth-title">
      <div className="auth-brand"><span className="brand-mark"><Shield size={20} /></span><span><strong>Spot the Fake</strong><small>Account security</small></span></div>
      <div className="auth-heading"><span className="auth-icon"><LockKeyhole size={19} /></span><div><h1 id="auth-title">{mode === 'login' ? 'Sign in to your account' : 'Create your account'}</h1><p>Access your Spot the Fake security workspace.</p></div></div>
      {(initialError || error) && <p className="notice error" role="alert">{error || initialError}</p>}
      <form className="auth-form" onSubmit={submit}>
        <label htmlFor="auth-email">Email address</label>
        <input id="auth-email" type="email" autoComplete="username" maxLength={254} value={email} onChange={event => setEmail(event.target.value)} required disabled={busy} />
        <label htmlFor="auth-password">Password</label>
        <input id="auth-password" type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} minLength={12} maxLength={72} value={password} onChange={event => setPassword(event.target.value)} required disabled={busy} />
        {mode === 'register' && <><label htmlFor="auth-registration-key">Registration code</label><input id="auth-registration-key" type="password" autoComplete="off" minLength={32} maxLength={256} value={registrationKey} onChange={event => setRegistrationKey(event.target.value)} required disabled={busy} /><p className="auth-hint">Use the one-time code configured by the service administrator. Use at least 12 characters for your password.</p></>}
        <button type="submit" className="button primary auth-submit" disabled={busy || !email.trim() || password.length < 12 || (mode === 'register' && registrationKey.length < 32)}>{busy ? <Loader2 className="spin" size={17} /> : <LockKeyhole size={16} />}{mode === 'login' ? 'Sign in' : 'Create account'}</button>
      </form>
      <p className="auth-switch">{mode === 'login' ? 'New to Spot the Fake?' : 'Already have an account?'} <button type="button" onClick={() => { setError(''); setMode(mode === 'login' ? 'register' : 'login'); }}>{mode === 'login' ? 'Create an account' : 'Sign in'}</button></p>
      <p className="auth-footnote">Your session uses secure HttpOnly cookies. Authentication requires the configured backend and MongoDB.</p>
    </section>
  </main>;
}
