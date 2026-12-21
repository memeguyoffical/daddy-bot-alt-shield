export interface TurnstileVerifyInput {
  token: string;
  secret: string;
  remoteIp?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

/** Server-side Turnstile validation. Returns only a boolean; provider output is never logged. */
export async function verifyTurnstile(input: TurnstileVerifyInput): Promise<boolean> {
  const token = input.token.trim();
  const secret = input.secret.trim();
  if (!token || !secret) return false;
  const fetchImpl = input.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), input.timeoutMs ?? 5000);
  try {
    const form = new URLSearchParams();
    form.set('secret', secret);
    form.set('response', token);
    if (input.remoteIp) form.set('remoteip', input.remoteIp);
    const response = await fetchImpl('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
      signal: controller.signal,
    });
    if (!response.ok) return false;
    const data = (await response.json()) as { success?: unknown };
    return data.success === true;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}
