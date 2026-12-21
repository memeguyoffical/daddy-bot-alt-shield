import { escapeHtml } from './http.js';

function shell(title: string, body: string, scripts = ''): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>${escapeHtml(title)}</title>
  <link rel="stylesheet" href="/assets/verify.css">
</head>
<body>
  <main class="card">
${body}
  </main>
  ${scripts}
</body>
</html>`;
}

const PRIVACY_LIST = `<ul class="privacy-list">
  <li><strong>Network address</strong> — used to check whether your network is a known VPN/proxy and stored only as a keyed one-way hash.</li>
  <li><strong>Browser device cookie</strong> — a random token in an HTTP-only cookie, stored only as a keyed one-way hash.</li>
  <li><strong>Browser fingerprint</strong> — a FingerprintJS visitor ID generated in your browser, stored only as a keyed one-way hash.</li>
</ul>`;

export function landingPage(guildId: string): string {
  const continueUrl = `/auth/discord?guild=${encodeURIComponent(guildId)}`;
  return shell(
    'Verify your account',
    `    <p class="eyebrow">Server verification</p>
    <h1>Verify your account</h1>
    <p class="lead">This server uses Discord sign-in and a quick browser check to keep out alt accounts and ban evaders.</p>
    <section class="notice" aria-labelledby="privacy-title">
      <h2 id="privacy-title">Privacy notice</h2>
      <p>The following signals are processed <strong>solely to prevent alt accounts and ban evasion</strong>:</p>
      ${PRIVACY_LIST}
      <p>Raw IP addresses, cookies, browser IDs, OAuth tokens, and phone numbers are <strong>never stored or logged</strong>. Signals are hashed immediately with a server-side secret. Sign-in requests only your Discord user ID, username, and avatar (<code>identify</code> scope); the access token is discarded after sign-in. Staff see only account links and risk labels, never raw signals. Ask a server administrator to purge your stored hashes at any time.</p>
    </section>
    <a class="button" href="${continueUrl}">Continue with Discord</a>
    <p class="fine">By continuing, you agree to this processing for server moderation.</p>`,
  );
}

export function verifyPage(input: {
  guildId: string;
  username: string;
  siteKey: string;
}): string {
  return shell(
    'Complete verification',
    `    <p class="eyebrow">Almost done</p>
    <h1>Verify as ${escapeHtml(input.username)}</h1>
    <p class="lead">Complete the quick check below. It usually takes a few seconds.</p>
    <section class="notice">
      <h2>What happens now</h2>
      <p>We hash your network and browser signals on the server to check for alt accounts and ban evasion, as described in the privacy notice. Raw values are not stored. If you are an approved shared household member, staff can whitelist your accounts.</p>
    </section>
    <div id="verify-root" data-guild="${escapeHtml(input.guildId)}" data-sitekey="${escapeHtml(input.siteKey)}">
      <div id="turnstile" class="turnstile" aria-label="Verification challenge"></div>
      <button id="verify-btn" class="button" type="button">Verify Account</button>
      <p id="verify-status" class="status" role="status" aria-live="polite"></p>
    </div>
    <noscript><p class="status error">JavaScript is required for the verification check.</p></noscript>
    <p class="fine">Protected by Cloudflare Turnstile. No third-party advertising or analytics scripts are used.</p>`,
    '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer></script>\n    <script src="/assets/verify.js" defer></script>',
  );
}

export function messagePage(heading: string, message: string, link?: { href: string; label: string }): string {
  return shell(
    'Verification',
    `    <p class="eyebrow">Verification</p>
    <h1>${escapeHtml(heading)}</h1>
    <p class="lead">${escapeHtml(message)}</p>
    ${link ? `<a class="button" href="${escapeHtml(link.href)}">${escapeHtml(link.label)}</a>` : ''}`,
  );
}

export function rawMessagePage(title: string, heading: string, message: string): string {
  return messagePage(heading, message);
}

export { PRIVACY_LIST };
