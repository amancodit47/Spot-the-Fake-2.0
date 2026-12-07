let csrfToken = '';

export function authApiBase(): string {
  if (import.meta.env.PROD) return '/api';
  const configured = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';
  const parsed = new URL(configured);
  if (
    !['http:', 'https:'].includes(parsed.protocol) ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    !['', '/'].includes(parsed.pathname)
  ) {
    throw new Error('API base URL must be a plain HTTP or HTTPS origin.');
  }
  if (parsed.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname)) {
    throw new Error('A remote backend must use HTTPS.');
  }
  return parsed.origin;
}

export function authApiUrl(path: string): string {
  return import.meta.env.PROD ? `${authApiBase()}${path}` : `${authApiBase()}/api${path}`;
}

export async function bootstrapCsrf(): Promise<string> {
  if (csrfToken) return csrfToken;
  const response = await fetch(authApiUrl('/v1/auth/csrf'), {
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) return '';
  const body = await response.json();
  if (typeof body?.csrf_token !== 'string') return '';
  csrfToken = body.csrf_token;
  return csrfToken;
}
