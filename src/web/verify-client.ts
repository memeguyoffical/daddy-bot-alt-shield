import FingerprintJS from '@fingerprintjs/fingerprintjs';

interface TurnstileApi {
  render(element: string | HTMLElement, options: Record<string, unknown>): string;
  getResponse(widgetId?: string): string | undefined;
  reset(widgetId?: string): void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

const root = document.getElementById('verify-root');
const button = document.getElementById('verify-btn') as HTMLButtonElement | null;
const statusEl = document.getElementById('verify-status');
const turnstileEl = document.getElementById('turnstile');

let widgetId: string | undefined;
let turnstileToken = '';
let done = false;

function setStatus(message: string, kind: 'success' | 'error' | 'warning' | '' = ''): void {
  if (!statusEl) return;
  statusEl.textContent = message;
  statusEl.className = `status ${kind}`.trim();
}

if (root && button && turnstileEl) {
  const guildId = root.dataset.guild ?? '';
  const siteKey = root.dataset.sitekey ?? '';

  const fingerprintPromise = FingerprintJS.load()
    .then((fp) => fp.get())
    .then((result) => result.visitorId)
    .catch(() => null);

  let renderAttempts = 0;
  const renderTurnstile = () => {
    if (done) return;
    if (!window.turnstile) {
      renderAttempts++;
      if (renderAttempts > 60) {
        setStatus(
          'The verification check could not load. Disable content blockers for this page and reload.',
          'error',
        );
        button.disabled = true;
        return;
      }
      window.setTimeout(renderTurnstile, 200);
      return;
    }
    try {
      widgetId = window.turnstile.render(turnstileEl, {
        sitekey: siteKey,
        theme: 'dark',
        callback: (token: string) => {
          turnstileToken = token;
          setStatus('');
        },
        'expired-callback': () => {
          turnstileToken = '';
          setStatus('The verification check expired. Please complete it again.', 'warning');
        },
        'error-callback': () => {
          turnstileToken = '';
          setStatus('The verification check failed to load. Reload the page and try again.', 'error');
        },
      });
    } catch {
      setStatus('The verification check could not start. Reload the page and try again.', 'error');
    }
  };

  const resetChallenge = () => {
    turnstileToken = '';
    if (widgetId && window.turnstile) {
      try {
        window.turnstile.reset(widgetId);
      } catch {
        // ignore reset failure
      }
    }
  };

  button.addEventListener('click', async () => {
    if (done || button.disabled) return;
    const token =
      turnstileToken || (widgetId && window.turnstile ? window.turnstile.getResponse(widgetId) ?? '' : '');
    if (!token) {
      setStatus('Please complete the verification check above first.', 'warning');
      return;
    }
    button.disabled = true;
    setStatus('Checking your account…');

    const fingerprint = await fingerprintPromise;
    try {
      const response = await fetch('/api/verify/submit', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          guild: guildId,
          turnstileToken: token,
          fpVisitorId: fingerprint,
        }),
      });
      const data = (await response.json().catch(() => null)) as
        | { status?: string; message?: string }
        | null;
      const result = data?.status ?? 'error';
      if (response.ok && result === 'verified') {
        done = true;
        setStatus(data?.message ?? 'You are verified. You can return to Discord.', 'success');
        button.disabled = true;
        button.hidden = true;
        return;
      }
      if (response.ok && (result === 'review' || result === 'quarantined')) {
        done = true;
        setStatus(data?.message ?? 'Verification received. Staff will review your account.', 'warning');
        button.disabled = true;
        button.hidden = true;
        return;
      }
      setStatus(
        data?.message ?? 'Verification could not be completed. Please try again.',
        result === 'blocked_vpn' ? 'warning' : 'error',
      );
    } catch {
      setStatus('Network error. Check your connection and try again.', 'error');
    }
    resetChallenge();
    button.disabled = false;
  });

  renderTurnstile();
}
