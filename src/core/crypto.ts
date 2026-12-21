const encoder = new TextEncoder();
const decoder = new TextDecoder();

export type SignalKind = 'ip' | 'cookie' | 'fp' | 'phone';

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

function fromHex(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(text: string): Uint8Array | null {
  try {
    const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4);
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return toHex(new Uint8Array(signature));
}

/** Normalize only where it cannot change identity. Opaque tokens keep their casing. */
export function normalizeSignalValue(kind: SignalKind, rawValue: string): string {
  const value = rawValue.trim();
  if (kind === 'ip') {
    let ip = value.toLowerCase();
    if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
    const zone = ip.indexOf('%');
    if (zone !== -1) ip = ip.slice(0, zone);
    if (ip.startsWith('::ffff:') && ip.includes('.')) ip = ip.slice(7);
    return ip;
  }
  if (kind === 'phone') return value.replace(/[^\d+]/g, '');
  return value;
}

/** HMAC-SHA256(secret, `${kind}:${guildId}:${normalizedValue}`). */
export async function hashSignal(
  kind: SignalKind,
  rawValue: string,
  guildId: string,
  secret: string,
): Promise<string> {
  const normalized = normalizeSignalValue(kind, rawValue);
  return hmacSha256Hex(secret, `${kind}:${guildId}:${normalized}`);
}

/** Constant-time comparison for equal-length hex strings. Malformed input returns false. */
export function timingSafeEqualHex(a: string, b: string): boolean {
  const left = fromHex(a);
  const right = fromHex(b);
  if (!left || !right) return false;
  const length = Math.max(left.length, right.length);
  let diff = left.length ^ right.length;
  for (let i = 0; i < length; i++) {
    diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return diff === 0;
}

function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  const length = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

/** Derive a purpose-specific HMAC key from the single server secret. */
export async function deriveKeyHex(secret: string, purpose: string): Promise<string> {
  return hmacSha256Hex(secret, `daddy-alt:key:${purpose}`);
}

export function randomToken(byteLength = 32): string {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  return toBase64Url(bytes);
}

export interface SignedTokenEnvelope<T> {
  payload: T;
  exp: number;
}

/** Signs `base64url(payload).base64url(hmac)` with a purpose-bound derived key. */
export async function signToken<T extends { exp: number }>(
  secret: string,
  purpose: string,
  payload: T,
  _nowMs?: number,
): Promise<string> {
  const key = await deriveKeyHex(secret, purpose);
  const body = toBase64Url(encoder.encode(JSON.stringify(payload)));
  const signature = await hmacSha256Hex(key, body);
  return `${body}.${toBase64Url(fromHex(signature)!)}`;
}

export async function verifyToken<T extends { exp: number }>(
  secret: string,
  purpose: string,
  token: string,
  nowMs = Date.now(),
): Promise<T | null> {
  try {
    const dot = token.indexOf('.');
    if (dot <= 0 || dot !== token.lastIndexOf('.')) return null;
    const body = token.slice(0, dot);
    const signatureBytes = fromBase64Url(token.slice(dot + 1));
    if (!signatureBytes) return null;
    const key = await deriveKeyHex(secret, purpose);
    const expected = fromHex(await hmacSha256Hex(key, body));
    if (!expected || !timingSafeEqualBytes(signatureBytes, expected)) return null;
    const payload = JSON.parse(decoder.decode(fromBase64Url(body) ?? new Uint8Array())) as T;
    if (!payload || typeof payload.exp !== 'number' || payload.exp <= nowMs) return null;
    return payload;
  } catch {
    return null;
  }
}

const GROUP_ALPHABET = '0123456789ABCDEF';

export function randomGroupTag(length = 6): string {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  let out = '';
  for (const byte of bytes) out += GROUP_ALPHABET[byte % 16];
  return out;
}
