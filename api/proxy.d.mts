export interface ProxyResult {
  status: number;
  headers: Headers;
  setCookies: string[];
  body: Uint8Array | string | null;
}
export function proxyApiRequest(request: Request, fetchImpl?: typeof fetch): Promise<ProxyResult>;
export function restoreApiRequestUrl(functionUrl: string): string | null;
export const proxyConfiguration: Readonly<{ upstreamOrigin: string; allowedMethods: string[] }>;
