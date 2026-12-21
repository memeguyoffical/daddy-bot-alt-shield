export const BASE_CSP =
  "default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

export const VERIFY_CSP =
  "default-src 'none'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; style-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

export function applySecurityHeaders(headers: Headers, csp = BASE_CSP, cacheControl = 'no-store, max-age=0'): void {
  headers.set('Content-Security-Policy', csp);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  headers.set('Cache-Control', cacheControl);
}

type HeaderExtras = Record<string, string | string[]>;

function setExtraHeaders(headers: Headers, extras: HeaderExtras | undefined): void {
  if (!extras) return;
  for (const [key, value] of Object.entries(extras)) {
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, item);
    } else {
      headers.set(key, value);
    }
  }
}

export function htmlResponse(
  html: string,
  status = 200,
  options: { csp?: string; extraHeaders?: HeaderExtras } = {},
): Response {
  const headers = new Headers({ 'Content-Type': 'text/html; charset=utf-8' });
  setExtraHeaders(headers, options.extraHeaders);
  applySecurityHeaders(headers, options.csp ?? BASE_CSP);
  return new Response(html, { status, headers });
}

export function jsonResponse(
  body: unknown,
  status = 200,
  options: { extraHeaders?: HeaderExtras } = {},
): Response {
  const headers = new Headers({ 'Content-Type': 'application/json; charset=utf-8' });
  setExtraHeaders(headers, options.extraHeaders);
  applySecurityHeaders(headers, BASE_CSP);
  return new Response(JSON.stringify(body), { status, headers });
}

export function redirectResponse(location: string, extraHeaders: HeaderExtras = {}): Response {
  const headers = new Headers({ Location: location });
  setExtraHeaders(headers, extraHeaders);
  applySecurityHeaders(headers, BASE_CSP);
  return new Response(null, { status: 302, headers });
}

export function parseCookies(header: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index <= 0) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(value);
    } catch {
      out[key] = value;
    }
  }
  return out;
}

export function serializeCookie(
  name: string,
  value: string,
  maxAgeSeconds: number,
  options: { httpOnly?: boolean; sameSite?: 'Lax' | 'Strict' } = {},
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
    'Secure',
    `SameSite=${options.sameSite ?? 'Lax'}`,
  ];
  if (options.httpOnly !== false) parts.push('HttpOnly');
  return parts.join('; ');
}

export function isSnowflake(value: string | null | undefined): value is string {
  return typeof value === 'string' && /^\d{17,20}$/.test(value);
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function bearerToken(request: Request): string | null {
  const auth = request.headers.get('Authorization');
  if (!auth || !auth.startsWith('Bearer ')) return null;
  return auth.slice(7).trim() || null;
}

export async function safeJsonBody(request: Request, maxBytes = 8192): Promise<unknown | null> {
  const length = Number(request.headers.get('Content-Length') ?? '0');
  if (Number.isFinite(length) && length > maxBytes) return null;
  try {
    const text = await request.text();
    if (text.length > maxBytes) return null;
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}
