import { Readable } from 'node:stream';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { proxyApiRequest, restoreApiRequestUrl } from './proxy-handler.mjs';

export const config = { api: { bodyParser: false } };
const SUPPORTED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

export default async function handler(req: IncomingMessage, res: ServerResponse) {
  const method = (req.method || 'GET').toUpperCase();
  if (!SUPPORTED_METHODS.has(method)) {
    res.statusCode = 405;
    res.setHeader('Allow', [...SUPPORTED_METHODS].join(', '));
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'private, no-store');
    res.end(JSON.stringify({ detail: 'Method not allowed.' }));
    return;
  }

  const incomingUrl = req.url || '/';
  const directUrl = new URL(incomingUrl, 'https://vercel.invalid');
  const directApiRequest = /^\/api\/(?:v1(?:\/|$)|health$)/.test(directUrl.pathname);
  const originalUrl = directApiRequest ? directUrl.href : restoreApiRequestUrl(incomingUrl);
  if (!originalUrl) {
    res.statusCode = 400;
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'private, no-store');
    res.end(JSON.stringify({ detail: 'Invalid API route.' }));
    return;
  }

  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (value !== undefined) {
      headers.set(name, Array.isArray(value) ? value.join(name.toLowerCase() === 'cookie' ? '; ' : ', ') : value);
    }
  }

  const hasBody = !['GET', 'HEAD'].includes(method);
  const body = hasBody ? Readable.toWeb(Readable.from(req)) as ReadableStream<Uint8Array> : undefined;
  const request = new Request(originalUrl, {
    method,
    headers,
    ...(body ? { body, duplex: 'half' as const } : {}),
  });
  const result = await proxyApiRequest(request);
  res.statusCode = result.status;
  result.headers.forEach((value, name) => res.setHeader(name, value));
  if (result.setCookies.length) res.setHeader('Set-Cookie', result.setCookies);
  if (typeof result.body === 'string') res.end(result.body);
  else res.end(result.body || undefined);
}
