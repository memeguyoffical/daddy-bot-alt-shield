# Daddy Bot Alt Shield

Anti-alt verification portal and Discord moderation bot for a single Discord server per guild record. It runs on free tiers: a Cloudflare Worker serves the verification site, Turso stores keyed hashes and moderation state, and a Node gateway bot posts Components V2 alert panels and runs timed mutes and role retries.

The workspace contained no existing Daddy Bot source, so this repository is a standalone module. It does not include other Daddy Bot features (scam shields, starboard, suggestions, staff applications).

## Automatic server setup

Deploying the Worker and starting the bot is enough. On startup for every guild, and whenever the bot joins a guild, `src/bot/auto-setup.ts` runs:

- Registers `/alt` and `Check Alts` as guild slash commands. They appear immediately; no separate registration command is needed.
- Creates the roles `Verified`, `Unverified`, `Quarantine`, `Muted`, and `Alt Moderator` when missing. Existing roles with those names (and not bot-managed) are adopted instead of duplicated. Created roles carry no guild-level permissions; channel overwrites and the bot's role hierarchy do the work.
- Creates three text channels:
  - `#verify`: `@everyone` can view and read history but not post; the bot can post; `Quarantine` is hidden and `Muted` cannot post.
  - `#alt-staff`: hidden from `@everyone`; `Alt Moderator` and the bot can view and post. Panels and Shared Network Notices go here.
  - `#mod-log`: hidden from `@everyone`; `Alt Moderator` can read, the bot can post.
- Adds explicit deny overwrites for `Quarantine` (view, send, voice connect/speak) and `Muted` (send, voice connect/speak) to every other channel where those denies are missing. It never changes `@everyone` access on existing channels. Without these overwrites a Quarantine or Muted role does nothing, so they are applied automatically.
- Saves all IDs in `alt_guild_config` and posts or edits the Components V2 Verify card in `#verify`.

The run is idempotent: a second start reuses saved IDs, makes no new roles, channels, or channel locks, and edits the existing Verify card in place. If the bot lacks **Manage Roles** or **Manage Channels**, or a role sits above the bot's highest role, the bot saves what it could, logs a warning, and `/alt setup` shows the same warnings. Grant the permission or move the bot role, then run `/alt setup` or restart the bot to finish.

If `DISCORD_GUILD_ID` is set in the bot environment, auto-setup and command registration run only for that guild. Leave it empty to configure every guild the bot is in. `/alt setup` can always be run manually by a server manager to change roles, channels, or policies; any missing pieces are still created automatically.

## How verification works

1. A new member joins. The bot assigns `unverified_role_id`, records the join and invite code, and DMs the `/verify?guild=<id>` link.
2. `GET /verify` shows the privacy notice before any signal is collected.
3. `GET /auth/discord` stores a single-use state nonce in `alt_verify_nonces` (10 minute TTL) and redirects to Discord with `scope=identify` only.
4. `GET /auth/discord/callback` consumes the nonce, exchanges the code, reads `/users/@me`, discards the token, checks guild membership through the bot REST API, and sets:
   - `__Host-daddy_sess`: HMAC-signed session cookie, `Max-Age=600`, `HttpOnly; Secure; SameSite=Lax; Path=/`.
   - `__Host-daddy_dev`: 32 random bytes, `Max-Age=31536000`, same flags. Reused if the browser already has one.
5. The page loads bundled FingerprintJS v5 from `/assets/verify.js`, Cloudflare Turnstile, and one **Verify Account** button.
6. `POST /api/verify/submit` checks the `Origin`/`Sec-Fetch-Site` headers and session cookie, then runs the pipeline in this order: rate limit (5 attempts per 10 minutes per user and per IP bucket) -> Turnstile `siteverify` -> proxycheck cache/API -> HMAC hashes -> scoring -> database writes -> Discord roles -> staff notification.

Verification returns one of `verified`, `review`, `quarantined`, `blocked_vpn`, `rate_limited`, `turnstile_failed`, or `error`.

### Scoring

Weights live in `src/core/scoring.ts`:

| Signal | Points |
| --- | --- |
| Active/left match on cookie and fingerprint | 75 |
| Active/left match on cookie only | 55 |
| Active/left match on fingerprint only | 45 |
| Active/left match on optional phone hash | 75 |
| Banned match on cookie, fingerprint, or phone | 90, forces `ban_evasion` |
| Active/left IP-only match | 20 |
| Banned IP-only match | 35 |
| `asn_flag` is `vpn`, `proxy`, or `tor` | 20 |
| Account younger than `min_account_age_hours` | 15 |
| Default avatar | 10 |
| Join burst (5+ joins in 30 s) or raid mode | 15 |
| Recently banned user's invite code or similar username | 15 |

Accounts older than `trust_bypass_days` in normal mode ignore the new-account and VPN points unless a device or banned match exists. Whitelisted pairs are removed before scoring, and they are skipped for cluster merging.

| Tier | Rule | Result |
| --- | --- | --- |
| `clean` | Score 0-25 and no IP-only match | Verified; verified role added, unverified and quarantine removed |
| `shared_ip` | Score 26-60, or any IP-only match under 26 | Verified with a Shared Network Notice. `vpn_policy=block_verify` stops VPN users before anything is stored. In raid mode the member stays in Unverified. A banned-account IP-only match is quarantined for review instead |
| `likely_alt` | Score 61-85 | Quarantined (or Unverified when no quarantine role), cluster merged, Components V2 alert panel posted |
| `ban_evasion` | Score 86+ or banned device match | Quarantined, alert panel posted. With `auto_action_ban_evasion` on, the bot applies a 24 hour timeout, falls back to a kick, and never bans automatically |

Only cookie, fingerprint, and phone matches merge clusters. IP-only links never merge clusters, and the candidate keeps its own group tag.

## Commands

| Command | Who | Effect |
| --- | --- | --- |
| `/alt setup` | Manage Server | Auto-creates or adjusts roles and channels, applies missing Quarantine/Muted locks, saves VPN policy, thresholds and auto action, and posts or edits the Components V2 Verify card |
| `/alt panel user:<user>` | Staff | Opens or refreshes the cluster panel in `staff_alert_channel` |
| `/alt group tag:<tag>` | Staff | Opens a panel by group tag |
| `/alt stats` | Staff | Shows verified users, tracked identities, flagged clusters, quarantined users, proxycheck calls today, raid mode |
| `/alt raid mode:<on\|off>` | Manage Server | Toggles raid mode |
| `/alt whitelist add\|remove\|list` | Staff | Manages shared-device exceptions. Adding a pair does not release existing roles |
| `/alt purge user_id:<id>` | Server admin | Deletes the identity, hashes, signal events, joins, whitelist pairs, timed actions, and sync jobs for that user |
| `/alt check-perms` | Staff | Read-only report of channels where `@everyone` can post or connect, or where Quarantine/Muted lack explicit Denied overrides |
| `Check Alts` (user context menu) | Staff | Opens the panel for the selected member |

Staff means the guild owner, Administrator, Moderate Members, Ban Members, or the configured `alt_mod_role_id`. Ban needs the native `BanMembers` permission; the alt moderator role alone is not enough.

### Panel actions

Every target must be selected in the String Select menu first. Selections are stored per moderator in `alt_action_selections` and expire after 10 minutes.

- **Timeout**: modal with `10m`, `1h`, `24h`, `7d`, or `28d` and an optional reason. Uses Discord's native timeout.
- **Mute**: applies `muted_role_id` and server mute. A duration creates a row in `alt_timed_actions`; leaving it blank mutes until manual release. The bot scheduler removes the role and server mute when the timer expires.
- **Unmute / Release**: clears timeout, server mute, muted role, quarantine role, and unverified role; restores verified role; marks the identity verified.
- **Ban**: modal requires typing `BAN`, plus `0`, `86400`, or `604800` for message deletion. Records the normalized username for 30 days of similarity checks.
- **Whitelist**: removes quarantine/muted and restores verified, then writes every pair between the target and the rest of the cluster into `alt_whitelist_pairs`.

Before each action `guardAltAction` rejects the guild owner, the actor themselves, targets with a role equal to or higher than the moderator (unless the moderator is the owner), and targets with a role equal to or higher than the bot's highest role, and requires both role position above the target. Each successful target writes `alt_mod_actions` and posts to `mod_log_channel_id`; failures are reported per target while other targets still run. The panel message is edited after each action with the new status pills and last action line.

## Privacy

Stored in Turso:

- Discord guild and user IDs, role/channel configuration, moderation records, whitelist pairs.
- HMAC-SHA256 values of IP, device cookie, FingerprintJS visitor ID, and optional phone number, keyed by `ALT_HMAC_SECRET` with the input `kind:guildId:normalizedValue` (`src/core/crypto.ts`). `alt_identity_signals` keeps every hash previously seen for an account so changing browsers does not erase old links.
- Normalized usernames of banned accounts for 30 days in `alt_banned_names`.

Never stored or logged: raw IP addresses, raw cookies, FingerprintJS visitor IDs, OAuth access tokens, OAuth authorization codes, client secrets, phone numbers. A cookie named `__Host-daddy_dev` stays in the browser; the server stores only its hash. Discord staff panels show account IDs, status, account age, invite code, and relative verification time. No hashes or raw values appear in panel text, audit logs, or moderation log messages.

`ALT_HMAC_SECRET` must be identical in the Worker and the bot: the Worker hashes signals and the bot reads the same database, and rotating it breaks matching against existing hashes.

The server administrator handles purge requests with `/alt purge`. The purge keeps `alt_mod_actions` rows (moderator, target, action, reason) because they contain no hashes.

## Free-tier limits

- **proxycheck.io**: the Worker caches definitive answers (`clean`, `vpn`, `proxy`, `tor`) in `alt_ip_cache` by IP hash for 24 hours. It counts calls in `alt_api_usage` per UTC day and stops at 980 calls (1000 minus a 20-call margin). Requests time out after 3 seconds. Errors, timeouts, a missing key, or the cap return `asn_flag = unknown` and verification continues. Outages are not cached. Calls made directly with the same API key outside this app are not counted.
- **Cloudflare Turnstile and Workers**: free plans can change their limits. Nothing here guarantees "unlimited" capacity.
- **Turso**: the free plan's storage and row read limits apply. Hash history grows with distinct devices per account.
- **SMS OTP**: off. `ENABLE_PHONE_OTP` defaults to `false`; `src/core/phone-otp.ts` defines a `PhoneOtpAdapter` interface and nothing calls a provider unless an adapter is passed in code.

## Requirements

- Node.js 22 or newer, npm.
- Cloudflare account with Workers and Turnstile enabled; Wrangler 4 is installed as a dev dependency.
- Turso database and token.
- Discord application with a bot user and OAuth2 redirect URI `https://<worker-domain>/auth/discord/callback`.
- Optional proxycheck.io API key.

## Setup

```bash
npm install
cp .env.example .env            # fill in values
npm run migrate                 # applies migrations/0001_alt_verification.sql
npm test
npm run typecheck
npm run build
```

`npm run migrate` splits the SQL file on `;` and runs each statement. Every statement uses `IF NOT EXISTS` and the script is safe to run again.

### 1. Turso

```bash
turso db create daddy-alt
turso db show daddy-alt --url          # -> DB_URL
turso db tokens create daddy-alt       # -> DB_AUTH_TOKEN
```

Set `DB_URL` and `DB_AUTH_TOKEN` in `.env` and run `npm run migrate`.

### 2. Cloudflare Worker

Edit `[vars]` in `wrangler.toml`:

- `VERIFY_BASE_URL`: the Worker's public HTTPS origin, no trailing slash.
- `TURNSTILE_SITE_KEY`: from Cloudflare Dashboard -> Turnstile.
- `ENABLE_PHONE_OTP`: keep `"false"`.

Set secrets (PowerShell examples use `echo` piped into Wrangler):

```powershell
npm run build:web
openssl rand -hex 32 | wrangler secret put ALT_HMAC_SECRET
wrangler secret put DB_URL
wrangler secret put DB_AUTH_TOKEN
wrangler secret put DISCORD_CLIENT_ID
wrangler secret put DISCORD_CLIENT_SECRET
wrangler secret put DISCORD_BOT_TOKEN
wrangler secret put TURNSTILE_SECRET_KEY
wrangler secret put PROXYCHECK_API_KEY     # optional
npm run deploy:worker
```

The same `ALT_HMAC_SECRET`, `DB_URL`, and `DB_AUTH_TOKEN` go into the bot's environment. `npm run build:worker` runs a local dry-run bundle into `dist/worker` without deploying.

The Worker cron `17 * * * *` runs `cleanupExpired`, deleting expired nonces, IP cache rows, rate-limit buckets, selections, banned names, old join rows (older than one hour), and stale timed actions.

### 3. Discord Developer Portal

1. OAuth2 -> Redirects: add `https://<worker-domain>/auth/discord/callback`.
2. Bot -> enable **Server Members Intent** (required for join/leave events and member lookups). Message Content Intent is not needed.
3. OAuth2 -> URL Generator: select scopes `bot` and `applications.commands`, then permissions View Channels, Send Messages, Embed Links, **Manage Channels**, **Manage Roles**, Moderate Members, Ban Members, Kick Members. Manage Server is not required for the bot. Open the generated URL and invite it. When it joins, it creates and places the roles below its own role, so no manual role setup is required, and `/alt` plus `Check Alts` appear immediately. If you later reuse pre-existing roles that sit above the bot's role, move the bot's role above them.
4. Copy the Application ID, OAuth2 Client Secret, and Bot Token into `.env`, and the same values into Wrangler secrets.

No command registration step is required: the running bot registers `/alt` and `Check Alts` in every guild it starts in or joins. `npm run register-commands` remains available if you want to register globally (`DISCORD_GUILD_ID` empty) or for one guild explicitly.

### 4. Bot process

The Worker cannot receive Discord gateway events, so the bot in `src/bot` must run as an always-on cloud process. Any container host that runs a long-lived Node process works, including a free or low-cost container tier. Free container providers change their plans; pick one that allows a persistent process.

With Docker:

```bash
docker build -t daddy-alt-bot .
docker run -d --restart unless-stopped --env-file .env daddy-alt-bot
```

Without Docker:

```bash
npm run build:bot
npm ci --omit=dev
npm start
```

The bot logs only its own status, auto-setup counts, and permission warnings; it never logs env values, tokens, or member data. It exits on `SIGINT`/`SIGTERM`. On its first start it registers commands and creates the roles, channels, channel locks, and Verify card by itself. Startup output includes a line such as `Auto-setup in "<server>": created 5 role(s) and 3 channel(s) ...`. If a warning says a permission is missing, fix the bot's role in Discord and restart it or run `/alt setup`.

### 5. Optional tuning after the first start

1. The bot created `#verify`, `#alt-staff`, `#mod-log` and the five roles. Check that the Verify card is in `#verify` and its button opens `/verify?guild=<id>`.
2. Give `#alt-staff` and `#mod-log` to human staff: either assign them the `Alt Moderator` role, or let Administrators see them (Administrators bypass overwrites). `Alt Moderator` holders can moderate through panels but still need native Ban Members / Moderate Members for those Discord actions.
3. Decide who can post in your normal community channels. The bot only locks down Quarantine and Muted there; it does not restrict `@everyone` on existing channels, because that would break normal chat. If your server should be read-only for unverified or new members, set that up in the channels or via roles, then run `/alt check-perms` to see remaining `@everyone` posting/voice access.
4. Leave `auto_action_ban_evasion` off until you have watched a few panels. Change policies with `/alt setup`, for example `/alt setup vpn_policy:block_verify`. Every option is optional; omitted pieces stay as they are.

## Local development

```bash
npm run dev:worker     # wrangler dev on http://localhost:8787 using .dev.vars
npm run bot            # tsx --env-file=.env src/bot/index.ts (reads .env)
```

For local Worker runs, copy `.dev.vars.example` to `.dev.vars` and set `VERIFY_BASE_URL=http://localhost:8787`. The example Turnstile keys always pass. Discord OAuth still requires a public HTTPS redirect URI registered in the Developer Portal, so full sign-in testing needs a deployed Worker or tunnel whose URL matches `VERIFY_BASE_URL`.

## Tests and checks

```bash
npm test
npm run typecheck
npm run build
npm run build:worker
```

The test suite uses Vitest with in-memory libSQL databases and mocked Discord, Turnstile, and proxycheck endpoints. It covers hashing and token signing, scoring and whitelist suppression, permissions and hierarchy, libSQL queries, cluster merging, IP reputation cache and caps, the Worker routes and full landing -> OAuth -> callback -> submit flow, verification outcomes (clean, shared IP notice, quarantine panel, banned device match, banned IP-only review, VPN block, Turnstile failure, rate limits, role-sync queueing), panel pagination and live edits, verify card publish, auto-provisioning (roles, channels, overwrites, channel locks, idempotence, missing permission recovery, command registration, `DISCORD_GUILD_ID` allow-list), role sync planning, and the maintenance scheduler.

## Manual QA checklist

Run these on a private test server with two ordinary Discord accounts and the bot's `auto_action_ban_evasion` off first.

1. **Automatic setup**: invite the bot with Manage Channels and Manage Roles and start it. Expect the startup log to report created roles and channels, `/alt` and `Check Alts` to appear immediately, roles `Verified`, `Unverified`, `Quarantine`, `Muted`, `Alt Moderator` to exist, and channels `#verify`, `#alt-staff`, `#mod-log` to exist with the overwrites described above. The Components V2 Verify card should be in `#verify`. Restart the bot and confirm the log reports no new roles or channels and no duplicate messages.
2. **Missing permission recovery**: remove Manage Channels from the bot role, restart (it logs a warning and does not create channels), grant it again, run `/alt setup`, and confirm the missing channels and Verify card appear.
3. **Clean join**: join with a new account, receive the DM or open the Verify card, complete Discord sign-in and Turnstile. Expect the Verify page to confirm success, Verified role added, Unverified removed, no staff message. `/alt stats` shows one more verified user.
4. **Quarantine effect**: quarantine a test member or target a non-staff test account, then confirm it cannot view or post in normal channels, including voice.
5. **Modal and hierarchy**: open `/alt panel user:<member>` from staff. Confirm the bot denies actions when the moderator has no role above the target or the bot role is too low, and allows them once hierarchy is fixed.
6. **Incognito alt test**: on the same browser use a second account after clearing only Discord cookies but keeping the site's device cookie or same browser profile. Expect Quarantine (or Unverified without a quarantine role) and a Components V2 panel in the staff channel showing `Cookie Match` / `Browser FP Match` and both accounts. Confirm the panel text holds no hashes.
7. **Shared IP test**: verify two unrelated accounts from the same network with separate browsers. Expect both to verify and a plain-text Shared Network Notice, with no quarantine and separate group tags.
8. **Panel actions**: select a target in the menu, then run Timeout `10m`, Mute with `10m`, Unmute / Release, Whitelist, and Ban (type `BAN`, delete `0`). Confirm the panel edits after each action, `alt_mod_actions` and the mod log receive one entry per target, and the timed mute is removed about a minute after expiry.
9. **Whitelist**: `/alt whitelist add user_a user_b`, then re-verify an account from the same browser as the other. Expect a clean verification with no notice or panel. `/alt whitelist remove` removes the pair.
10. **VPN policy**: set `vpn_policy=block_verify` and verify through a known VPN/proxy. Expect the `blocked_vpn` message, no role change, and no stored identity row. Switch to `review` and confirm no quarantine by itself.
11. **Raid mode**: `/alt raid mode:on`, verify an account sharing an IP with an existing member. Expect the account to stay in Unverified with `review` status, plus the Shared Network Notice with the raid-mode wording. Turn raid mode off afterward.
12. **Privacy purge**: `/alt purge user_id:<id>`, then check Turso that `alt_identities`, `alt_identity_signals`, and `alt_signal_events` have no rows for that ID and the cluster panel refreshed.
13. **Permission audit**: run `/alt check-perms` and confirm it reports only real gaps (typically `@everyone` posting or voice access you chose to keep), with no Quarantine/Muted gaps on channels the bot manages, and that it changes nothing.
14. **Replay checks**: reuse an OAuth callback URL and submit with an expired session. Expect a 400 "expired or was already used" page and a 401 JSON response.

## Project layout

```text
migrations/0001_alt_verification.sql   Turso schema (base tables plus support tables)
src/core/                              crypto, scoring, permissions, IP reputation, Discord REST, panels, role sync
src/core/db/                           libSQL queries shared by Worker and bot
src/worker/                            Cloudflare Worker entry, OAuth, Turnstile, pages, verification pipeline
src/web/                               FingerprintJS v5 + Turnstile submit client and CSS
src/bot/                               discord.js gateway bot, auto-setup, commands, panel interactions, scheduler
scripts/                               migration, command registration, esbuild bundles
tests/                                 Vitest suites and fakes
wrangler.toml, Dockerfile              Deployment configuration
```

## Extra schema tables

These tables support the required behavior beyond the base schema in the specification:

- `alt_alert_panels`: one persistent panel message per cluster, including tier, score, signals, page, and last action.
- `alt_action_selections`: per-moderator target selection with 10 minute expiry.
- `alt_identity_signals`: every device hash seen per account, so re-verifying on a new browser keeps old links.
- `alt_rate_limits`, `alt_api_usage`: submission rate limits and proxycheck daily usage.
- `alt_banned_names`: normalized banned usernames with expiry for similarity checks.
- `alt_joins`: join timestamps for the 30 second join-burst check; pruned after one hour.
- `alt_timed_actions`: timed unmute jobs processed by the bot scheduler.
- `alt_guild_assets`: location of the Verify card message so setup edits it in place.
- `alt_sync_jobs`: role updates that failed and are retried by the bot scheduler up to 10 attempts.

## Assumptions and limits

- The repository had no Daddy Bot source, so nothing was integrated with existing bot modules or an existing migration runner. Migration and command registration are new scripts.
- Live deployment was not performed: no Cloudflare, Turso, or Discord credentials are available in this environment. `npm run build:worker` only confirms the Worker bundles locally.
- FingerprintJS and device cookies can be blocked or reset; verification still works without a fingerprint, and matches then rely on cookie, IP, and account signals.
- Staff panels link accounts transitively through shared device hashes, capped at 200 identities per cluster query.
- The bot process must stay online for join DMs, timed mutes, role retry jobs, ban/leave status updates, first-time auto-setup, and the first start after the bot is invited. The Worker handles verification without the bot being online.
- Auto-setup edits channel permission overwrites for Quarantine and Muted on existing channels. It does not edit `@everyone` access on existing channels and does not touch roles or channels outside the five roles and three channels listed above. Re-run `/alt setup` if you later add channels and want the Quarantine/Muted locks applied there too.
- Auto-setup matches existing roles and channels by saved ID first, then by exact name (`Verified`, `Unverified`, `Quarantine`, `Muted`, `Alt Moderator`, `verify`, `alt-staff`, `mod-log`). Rename those or pass different ones in `/alt setup` if they collide with unrelated server items.
