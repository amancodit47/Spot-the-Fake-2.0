import { Readable } from 'node:stream';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { proxyApiRequest } from './proxy.mjs';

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
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (value !== undefined) headers.set(name, Array.isArray(value) ? value.join(', ') : value);
  }

  const incomingUrl = req.url || '/';
  const hasBody = !['GET', 'HEAD'].includes(method);
  const body = hasBody ? Readable.toWeb(Readable.from(req)) as ReadableStream<Uint8Array> : undefined;
  const request = new Request(`https://vercel.invalid${incomingUrl}`, {
    method,
    headers,
    ...(body ? { body, duplex: 'half' as const } : {}),
  });
  const result = await proxyApiRequest(request);
  res.statusCode = result.status;
  result.headers.forEach((value, name) => res.setHeader(name, value));
  if (result.setCookies.length) res.setHeader('Set-Cookie', result.setCookies);
  if (typeof result.body === 'string') {
    res.end(result.body);
  } else if (!result.body) {
    res.end();
  } else {
    res.end(result.body);
  }
}
