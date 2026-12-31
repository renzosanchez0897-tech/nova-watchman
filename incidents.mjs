// One report for each security warning: what happened, when, from where, how it reached the app, what it means, what to do
// now, and how to protect the app more. It is made from what the watchman remembers, and only reads. The steps in it are for
// you to take, or for Claude with your yes. Names, emails, pages and typed text come from other people, so everything is
// escaped and the page runs no code.
import { createHash } from 'node:crypto';
import { EVENTS } from './log.mjs';
import { countryName, isHosting } from './traffic.mjs';

const LIVE = 'https://novacoachingapp.vercel.app';
const APP = 'novacoachingapp.vercel.app';
const AUTH = 'syiwhtpzediejyyznxym.supabase.co';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const MOST_LINES = 60;
export const LEVELS = ['Low', 'Medium', 'High', 'Critical'];

const time = (iso) => new Date(iso).getTime();
const escape = (text) => String(text ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const local = (iso) => new Date(iso).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' });
const utc = (iso) => `${new Date(iso).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
const both = (iso) => `${local(iso)} (${utc(iso)})`;
const count = (n, one, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
const IP = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:.]+)$/i;
const ipsIn = (text) => String(text).split(/[\s,]+/).filter((word) => IP.test(word));

const technique = (id, name) => ({ id, name, url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/` });

// How each kind of warning reaches NOVA. NOVA has no port of its own: everything comes in over HTTPS on port 443.
const ROUTES = {
  web: `HTTPS on port 443 to ${APP}, through Vercel's network and its firewall. Port 80 (plain HTTP) only sends visitors on to 443.`,
  signIn: `HTTPS on port 443: a NOVA page on ${APP} sends the email and password to the Supabase sign-in service (${AUTH}), also on port 443.`,
  direct: `HTTPS on port 443, straight to the Supabase sign-in service (${AUTH}), without any NOVA page. Programs can do this with the public app key that every browser gets with NOVA.`,
  typed: `HTTPS on port 443: typed into a NOVA page on ${APP}, and saved in the Supabase database through the app.`,
  signedIn: `HTTPS on port 443: done in NOVA on ${APP} by someone who was signed in.`,
};
const NOT_SEEN = 'The watchman sees web traffic and the sign-in log. It cannot see tries on the database ports of Supabase (5432 and 6543). Those need the database password, which is not in the app.';

const BLOCK = (ips) => ips.length > 0 && `Block ${ips.length === 1 ? 'the address' : 'the addresses'} in Vercel: novacoachingapp → Firewall → IP Blocking, add ${ips.join(', ')}. Or ask Claude to block ${ips.length === 1 ? 'it' : 'them'}, with your yes.`;
const CAPTCHA = 'Turn on CAPTCHA in Supabase: Authentication → Attack Protection. NOVA\'s sign-in, join and Forgot password forms then need the matching check; ask Claude to add it.';
const RATE = 'Lower how often one address may try in Supabase: Authentication → Rate Limits.';
const TWO_STEP = 'Add two-step sign-in (a code from an authenticator app) for coach logins. Supabase supports it; NOVA needs a change to use it.';
const OWASP = 'Turn on the OWASP Core Ruleset in Vercel Firewall if it is off (Firewall → Managed Rulesets, or `vercel firewall managed-rulesets enable owasp`). It stops common attacks before they reach NOVA. Your plan may not include it.';
const BOTS = 'Keep Bot Protection on in Vercel Firewall (Managed Rulesets). It challenges programs that are not a browser.';
const PASSWORD = (emails) => `If ${emails.length > 0 ? emails.join(', ') : 'the login'} ${emails.length > 1 ? 'are' : 'is'} yours or a client's and the sign-in was not them: change the password now (Settings → Change password, or Forgot password). Changing it signs out the other devices.`;
const USERS = 'If you do not know the login, find it in Supabase → Authentication → Users and delete it. Or ask Claude, with your yes.';

// Every rule the watchman has. Each says what it watches, which MITRE ATT&CK technique it is, how serious it starts, and what
// to do.
export const RULES = [
  {
    id: 'failed', name: 'Password guessing', watches: '3 or more wrong passwords from one address, each within an hour of the one before. 5 is like an attack.',
    technique: technique('T1110.001', 'Brute Force: Password Guessing'), tactic: 'Credential Access', route: 'signIn', after: 'The password of a NOVA login.',
    level: (item, c) => (item.urgent ? 3 : c.tries >= 10 ? 2 : 1),
    now: (c) => {
      if (c.worked) return [PASSWORD(c.emails), BLOCK(c.ips)];
      // A few wrong passwords are often a client who forgot theirs. Their home address should not be blocked.
      if (c.tries < 5) return [`If ${c.emails.length > 0 ? `${c.emails.join(' or ')} is` : 'it was'} your client and forgot the password, nothing has to be done: Forgot password lets them pick a new one.`, `If you do not know who it was: ${BLOCK(c.ips).replace(/^Block/, 'block')}`];
      return [BLOCK(c.ips), c.emails.length > 0 && `Tell ${c.emails.join(', ')} that someone tried their password, and to pick a new one if it is used anywhere else.`];
    },
    protect: [CAPTCHA, RATE, TWO_STEP],
  },
  {
    id: 'spread', name: 'Password spraying', watches: '20 or more wrong passwords within an hour, from 5 or more addresses.',
    technique: technique('T1110.003', 'Brute Force: Password Spraying'), tactic: 'Credential Access', route: 'signIn', after: 'Any login with a weak or reused password.',
    level: (item) => (item.urgent ? 3 : 2),
    now: (c) => [c.worked && PASSWORD(c.emails), BLOCK(c.ips), 'If it goes on, ask Claude to add a Vercel Firewall rule that challenges every visitor to /sign-in for a day.'],
    protect: [CAPTCHA, RATE, 'Leaked password protection in Supabase (Authentication → Attack Protection) refuses passwords that are known from leaks. It needs a paid Supabase plan.', TWO_STEP],
  },
  {
    id: 'direct', name: 'Sign-in without the NOVA page', watches: 'A sign-in, a new login or a wrong password when nobody was on a NOVA sign-in page.',
    technique: technique('T1110', 'Brute Force'), tactic: 'Credential Access', route: 'direct', after: 'Logins, by a program that skips NOVA\'s pages and their limits.',
    level: (item, c) => (c.worked ? 3 : 2),
    now: (c) => [c.worked && PASSWORD(c.emails), c.worked && USERS, BLOCK(c.ips)],
    protect: [CAPTCHA, RATE, TWO_STEP],
  },
  {
    id: 'enum', name: 'Checking which emails have a login', watches: '5 or more Forgot password emails, or 3 or more new logins, from one address within an hour of each other.',
    technique: technique('T1589.002', 'Gather Victim Identity Information: Email Addresses'), tactic: 'Reconnaissance', route: 'signIn', after: 'A list of emails that have a NOVA login, to try passwords on later.',
    level: () => 1,
    now: (c) => [BLOCK(c.ips), c.emails.length > 0 && `If ${c.emails.join(', ')} ${c.emails.length > 1 ? 'are' : 'is'} your clients', they got emails they did not ask for. Tell them to ignore them.`],
    protect: ['NOVA already gives the same answer whether or not an email has a login, so this cannot find out who uses NOVA. Keep it that way.', CAPTCHA, RATE],
  },
  {
    id: 'unknown', name: 'Sign-in outside the app', watches: 'A coach sign-in that the NOVA sign-in page did not note.',
    technique: technique('T1078', 'Valid Accounts'), tactic: 'Initial Access', route: 'direct', after: 'Using a coach\'s password from a program, or a stolen sign-in.',
    level: () => 3,
    now: (c) => [PASSWORD(c.emails), 'Look at the log around that time for an address you do not know.'],
    protect: [TWO_STEP, CAPTCHA],
  },
  {
    id: 'country', name: 'Sign-in from a new country', watches: 'A sign-in from a country nobody signed in from before. The first check only learns.',
    technique: technique('T1078', 'Valid Accounts'), tactic: 'Initial Access', route: 'signIn', after: 'A login, with a password that may be stolen.',
    level: () => 1,
    now: (c) => [`If it was not ${c.emails.length > 0 ? c.emails.join(' or ') : 'you, a coach or a client'} travelling or on a VPN: ${PASSWORD(c.emails).replace(/^If .*?: /, '')}`, BLOCK(c.ips)],
    protect: [TWO_STEP],
  },
  {
    id: 'network', name: 'Coach pages from a new network', watches: 'Coach pages asked for from an internet network that was not seen before. The first check only learns.',
    technique: technique('T1078', 'Valid Accounts'), tactic: 'Initial Access', route: 'web', after: 'Coach pages. They need a coach sign-in, so a stranger only gets the sign-in page.',
    level: () => 0,
    now: () => ['If you or a coach were not on that network (a new phone, a café, a VPN), look in the log for who signed in at that time.'],
    protect: [TWO_STEP],
  },
  {
    id: 'probe', name: 'Looking for weak spots', watches: 'Pages that only break-in programs ask for: settings files (.env, .git), WordPress and PHP pages, admin pages, backups. NOVA has none of them.',
    technique: technique('T1595.003', 'Active Scanning: Wordlist Scanning'), tactic: 'Reconnaissance', route: 'web', after: 'A forgotten file with passwords in it, or an old admin page with a known hole.',
    level: (item, c) => (c.requests >= 100 ? 1 : 0),
    now: (c) => ['Nothing has to be done: NOVA has none of these pages, so there was nothing to find.', c.requests >= 100 && BLOCK(c.ips)],
    protect: [OWASP, BOTS, 'Keep secrets out of the code and out of the public folder. NOVA\'s .env files are never uploaded.'],
  },
  {
    id: 'flood', name: 'Flood of requests', watches: '3,000 or more requests from one address in an hour.',
    technique: technique('T1499.002', 'Endpoint Denial of Service: Service Exhaustion Flood'), tactic: 'Impact', route: 'web', after: 'Slowing NOVA down, or copying everything it shows.',
    level: () => 1,
    now: (c) => [BLOCK(c.ips)],
    protect: ['Ask Claude to add a Vercel Firewall rule that slows down any address asking for more than a few hundred pages a minute.', BOTS, 'Vercel blocks very large floods on its own.'],
  },
  {
    id: 'tool', name: 'Attack tools and scanners', watches: 'Visitors whose browser says it is an attack tool (sqlmap, nikto, nuclei and others), an internet scanner, or, 50 times a day or from a server network, a script such as curl or python. Search engines that Vercel checked are left out.',
    technique: technique('T1595.002', 'Active Scanning: Vulnerability Scanning'), tactic: 'Reconnaissance', route: 'web', after: 'Known holes in web apps, to try later.',
    level: (item) => ({ attack: 1, scanner: 0, script: 0 })[item.tool] ?? 0,
    now: (c, item) => [item.tool === 'attack' ? BLOCK(c.ips) : 'Nothing has to be done for a scanner or a script on its own. Block it if it comes back with other warnings.'],
    protect: [BOTS, OWASP],
  },
  {
    id: 'hosting', name: 'Sign-in page from a server network', watches: 'A sign-in page opened from a network of rented servers or VPNs. It makes other warnings from that address one level more serious.',
    technique: technique('T1090', 'Proxy'), tactic: 'Command and Control', route: 'signIn', after: 'Hiding where the visitor really is.',
    level: () => 0,
    now: () => ['Nothing has to be done on its own. Some coaches and clients use a VPN. Look for other warnings from the same address.'],
    protect: [CAPTCHA],
  },
  {
    id: 'firewall', name: 'Stopped by the firewall', watches: 'An address that the Vercel Firewall blocked or slowed down, or challenged 100 times or more in a day. A few challenges are normal: Bot Protection checks many visitors. Addresses that someone signed in from count only from 100.',
    technique: technique('T1595', 'Active Scanning'), tactic: 'Reconnaissance', route: 'web', after: 'Getting past the firewall with a program.',
    level: (item) => (item.spike ? 1 : 0),
    now: (c, item) => [item.spike ? BLOCK(c.ips) : 'Nothing has to be done: the firewall already stopped it. If you blocked this address, it came back and was stopped again.'],
    protect: [BOTS, OWASP],
  },
  {
    id: 'email', name: 'Join code with another email', watches: 'A client\'s join code tried with an email that is not the one saved for them.',
    technique: technique('T1110', 'Brute Force'), tactic: 'Credential Access', route: 'signIn', after: 'Joining as someone else\'s client.',
    level: () => 1,
    now: () => ['If it is your client with another email, change the email saved for them. If not, give them a new code from their page.'],
    protect: ['Join codes work only with the email you saved for the client. Keep it that way.'],
  },
  {
    id: 'wrong-codes', name: 'Guessing join codes', watches: 'Many wrong join codes in 7 days.',
    technique: technique('T1110', 'Brute Force'), tactic: 'Credential Access', route: 'signIn', after: 'A code that lets them join as a client.',
    level: () => 1,
    now: () => ['Nothing has to be done: a code also needs the client\'s email.', 'Give new codes to clients who have not joined yet, if you are worried.'],
    protect: [CAPTCHA],
  },
  {
    id: 'bulk', name: 'Many clients exported', watches: 'One person exporting many clients within an hour.',
    technique: technique('T1213', 'Data from Information Repositories'), tactic: 'Collection', route: 'signedIn', after: 'Your clients\' data.',
    level: (item) => (item.urgent ? 3 : 2),
    now: () => ['Ask the person who did it. If it was not them, change their password and remove them from your account.'],
    protect: [TWO_STEP],
  },
  {
    id: 'export', name: 'Export by another coach', watches: 'A coach other than you exporting a client\'s data.',
    technique: technique('T1213', 'Data from Information Repositories'), tactic: 'Collection', route: 'signedIn', after: 'A client\'s data.',
    level: () => 0,
    now: () => ['Ask the coach why, if you did not know.'],
    protect: [TWO_STEP],
  },
  {
    id: 'delete', name: 'Client deleted', watches: 'Any client deleted from your account.',
    technique: technique('T1485', 'Data Destruction'), tactic: 'Impact', route: 'signedIn', after: 'Removing a client\'s data.',
    level: () => 0,
    now: () => ['If nobody meant to, a backup can bring the client back. Ask Claude, with your yes.'],
    protect: [TWO_STEP],
  },
  {
    id: 'account', name: 'Coach account made', watches: 'A new coach account other than yours. NOVA no longer lets anyone make one from the app: only an invite, or you.',
    technique: technique('T1136', 'Create Account'), tactic: 'Persistence', route: 'typed', after: 'A way in to NOVA, to try things from the inside.',
    level: (item, c) => (c.attackName ? 2 : 1),
    now: () => ['If you made it for a subscriber, nothing has to be done.', 'If not: find the account in Supabase (Table Editor → accounts) and its owner in Authentication → Users, and delete both. Or ask Claude, with your yes.'],
    protect: ['Keep account making closed to the app. A subscriber gets an account that you make for them.'],
  },
  {
    id: 'attack', name: 'Attack text typed in', watches: 'Database commands, script tags, template, path or shell tricks typed into a name, an email or a message.',
    technique: technique('T1190', 'Exploit Public-Facing Application'), tactic: 'Initial Access', route: 'typed', after: 'Making NOVA run what was typed: change the database, or run code in your browser.',
    level: () => 1,
    now: (c, item) => [item.client ? 'This came from one of your clients\' pages. Ask them, or remove the client if you do not know them.' : 'If it came from an account you do not know, see that account\'s warning.', 'The text is harmless where it is. Delete it if you want it gone.'],
    protect: ['Keep NOVA\'s database calls as they are: they pass typed text as data, never as a command. New code must do the same.', OWASP],
  },
  {
    id: 'sign-in', name: 'New device', watches: 'You or a coach signing in on a device not seen before.',
    technique: technique('T1078', 'Valid Accounts'), tactic: 'Initial Access', route: 'signIn', after: 'A coach login.',
    level: (item) => (item.title.startsWith('You ') ? 0 : 1),
    now: (c) => [`If it was not ${c.emails.length > 0 ? c.emails.join(' or ') : 'them'}: change the password now (Settings → Change password). Changing it signs out the other devices.`],
    protect: [TWO_STEP],
  },
];

const BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));
// Rules about tries to get in. For these, a sign-in from the same address afterwards may mean that it worked.
const TRIES = new Set(['failed', 'spread', 'direct', 'enum', 'email', 'wrong-codes', 'hosting']);
const FALLBACK = { id: 'other', name: 'Warning', watches: '', technique: null, tactic: '', route: 'web', after: '', level: () => 0, now: () => [], protect: [] };

export function ruleOf(key, item) {
  if (key === 'wrong-codes') return BY_ID.get('wrong-codes');
  const prefix = key.match(/^([a-z]+(?:-in)?)-/)?.[1];
  if (prefix && BY_ID.has(prefix)) return BY_ID.get(prefix);
  if (/deleted a client$/.test(item.title)) return BY_ID.get('delete');
  if (/exported/.test(item.title)) return BY_ID.get('export');
  return FALLBACK;
}

// Security warnings get a report. Privacy requests are not attacks.
export const hasIncident = (key, item) => item.warning === true && !key.startsWith('request-');

export function incidentFile(key) {
  const safe = key.slice(0, 60).replace(/[^a-zA-Z0-9-]/g, '_');
  return `${safe}-${createHash('sha256').update(key).digest('hex').slice(0, 8)}.html`;
}

// What the report needs about an incident, from everything remembered.
export function incident(state, key, now) {
  const item = state.items[key];
  const rule = ruleOf(key, item);
  const ips = [...new Set(item.from ?? ipsIn(item.title))].slice(0, 10);
  const first = item.first ?? item.at;
  const from = time(first) - HOUR;
  const to = time(item.at) + HOUR;
  const near = (at) => time(at) >= from && time(at) <= to;
  const events = Object.values(state.events ?? {}).filter((e) => near(e.at) && (e.from ?? []).some((ip) => ips.includes(ip))).sort((a, b) => time(a.at) - time(b.at));
  const pages = Object.values(state.pages ?? {}).filter((p) => near(p.at) && ips.includes(p.ip)).sort((a, b) => time(a.at) - time(b.at));
  // Worked: someone got in from the same address once it started.
  const gotIn = events.filter((e) => (e.kind === 'in' || e.kind === 'new') && time(e.at) >= time(first));
  const emails = [...new Set([...events.map((e) => e.email), ...(item.title.match(/[^\s,]+@[^\s,]+/g) ?? [])].filter((e) => e && e.includes('@')))].slice(0, 10);
  const requests = item.paths ? item.paths.reduce((sum, p) => sum + p.count, 0) : Number(item.detail?.match(/^([\d,]+) requests?/)?.[1].replace(/,/g, '') ?? 0);
  const attackName = key.startsWith('account-') && `attack-account_name-${key.slice('account-'.length)}` in state.items;
  const tries = Number(item.title.match(/^[\d,]+/)?.[0].replaceAll(',', '') ?? 0);
  const facts = { ips, emails, worked: TRIES.has(rule.id) && gotIn.length > 0, gotIn, requests, attackName, tries };

  let level = rule.level(item, facts);
  const hosted = rule.id !== 'hosting' && ips.some((ip) => isHosting(state.addresses?.[ip]?.network));
  if (hosted) level = Math.min(level + 1, 3);
  const going = time(now) - time(item.at) < HOUR;
  // What the database recorded happened at one moment, so it cannot be still going.
  const recorded = rule.route === 'typed' || rule.route === 'signedIn' || ['sign-in', 'unknown', 'email', 'wrong-codes'].includes(rule.id);
  const status = recorded ? 'Happened' : going ? 'Still going' : 'Stopped';
  return { key, item, rule, ips, first, events, pages, facts, level: LEVELS[level], hosted, going: going && !recorded, status };
}

function ago(ms) {
  if (ms < HOUR) return count(Math.max(1, Math.round(ms / MINUTE)), 'minute');
  if (ms < 2 * DAY) return count(Math.round(ms / HOUR), 'hour');
  return count(Math.round(ms / DAY), 'day');
}

function summary(i, now) {
  const { item, rule, facts } = i;
  const lines = [/[.!?;:]$/.test(item.title) ? item.title : `${item.title}.`, item.detail];
  if (facts.worked) lines.push(`Someone got in from the same address afterwards: ${facts.gotIn.map((e) => e.email || 'a login the log does not name').join(', ')}.`);
  const since = ago(time(now) - time(item.at));
  if (i.status === 'Happened' || time(i.first) === time(item.at)) lines.push(`It happened ${since} ago.`);
  else lines.push(i.going ? `Still going: the last one was ${since} ago.` : `Stopped ${since} ago.`);
  if (i.hosted) lines.push('One level more serious than usual: the address is on a network of rented servers or VPNs.');
  return `<p class="lead">${lines.filter(Boolean).map(escape).join(' ')}</p><p>Rule: ${escape(rule.name)}.</p>`;
}

function timeline(i) {
  const rows = [[i.first, 'Started', i.item.title]];
  for (const e of i.events) rows.push([e.at, EVENTS[e.kind]?.[0] ?? e.kind, [e.email, (e.from ?? []).join(' or '), e.direct && "without the app's sign-in page"].filter(Boolean).join(' · ')]);
  for (const p of i.pages) {
    const names = Object.entries(p.pages).sort((a, b) => b[1] - a[1]);
    const total = names.reduce((sum, [, n]) => sum + n, 0);
    rows.push([p.at, 'Pages', `${p.ip} · ${count(total, 'request')}: ${names.slice(0, 6).map(([page]) => page).join(', ')}${names.length > 6 ? ` and ${count(names.length - 6, 'more page')}` : ''}`]);
  }
  if (i.item.at !== i.first) rows.push([i.item.at, 'Last seen', '']);
  rows.sort((a, b) => time(a[0]) - time(b[0]));
  const shown = rows.slice(0, MOST_LINES);
  return `<div class="table"><table><thead><tr><th>Time here</th><th>UTC</th><th>What</th><th>Details</th></tr></thead><tbody>${shown
    .map(([at, what, details]) => `<tr><td><time datetime="${escape(new Date(at).toISOString())}">${escape(local(at))}</time></td><td>${escape(utc(at))}</td><td>${escape(what)}</td><td>${escape(details)}</td></tr>`)
    .join('')}</tbody></table></div>${rows.length > MOST_LINES ? `<p>And ${count(rows.length - MOST_LINES, 'more line')}.</p>` : ''}`;
}

function whoAndWhere(state, i) {
  if (i.ips.length === 0) return '<p>No internet address is known for this. It was found in the database, where addresses are not kept.</p>';
  const rows = i.ips.map((ip) => {
    const a = state.addresses?.[ip] ?? {};
    const events = Object.values(state.events ?? {}).filter((e) => (e.from ?? []).includes(ip));
    const kinds = Object.entries(Object.groupBy(events, (e) => e.kind)).map(([kind, list]) => `${EVENTS[kind]?.[0] ?? kind} ${list.length}`);
    const signedIn = [...new Set(events.filter((e) => e.kind === 'in').map((e) => e.email).filter(Boolean))];
    const other = Object.entries(state.items).filter(([key, item]) => key !== i.key && item.warning && (item.from ?? ipsIn(item.title)).includes(ip)).length;
    const seen = a.first ? `${local(a.first)} to ${local(a.last)}` : 'Not in the list of addresses';
    return [
      `<code>${escape(ip)}</code>`,
      escape(a.network ?? 'Not known') + (isHosting(a.network) ? ' <span class="pill bad">Server or VPN</span>' : ''),
      escape(a.country ? countryName(a.country) : 'Not known'),
      escape((a.devices ?? []).join(', ') || 'Not known'),
      escape(seen),
      escape([kinds.join(', ') || 'No sign-ins', signedIn.length > 0 && `signed in: ${signedIn.join(', ')}`, other > 0 && `${count(other, 'other warning')}`].filter(Boolean).join(' · ')),
    ];
  });
  return `<div class="table"><table><thead><tr><th>Address</th><th>Network</th><th>Country</th><th>Device</th><th>Seen, last 30 days</th><th>History, last 30 days</th></tr></thead><tbody>${rows
    .map((cells) => `<tr>${cells.map((c) => `<td>${c}</td>`).join('')}</tr>`)
    .join('')}</tbody></table></div><p>An address is a home, an office, a phone network or a rented server, not a person.</p>`;
}

function howItCame(i) {
  const pages = i.item.paths ?? [];
  const asked = pages.length > 0
    ? `<p>Pages asked for:</p><ul>${pages.map((p) => `<li><code>${escape(p.page)}</code> · ${escape(count(p.count, 'time'))}</li>`).join('')}</ul>`
    : '';
  const tools = i.item.tools ? `<p>It said it was: ${escape(i.item.tools.join(', '))}.</p>` : '';
  const actions = i.item.actions ? `<p>The firewall: ${escape(Object.entries(i.item.actions).map(([a, n]) => `${{ challenge: 'challenged', deny: 'blocked', rate_limit: 'slowed down' }[a] ?? a} ${count(n, 'time')}`).join(', '))}.</p>` : '';
  return `<p>${escape(ROUTES[i.rule.route])}</p>${asked}${tools}${actions}<p class="quiet">${escape(NOT_SEEN)}</p>`;
}

function analysis(i) {
  const { rule, facts } = i;
  let worked;
  if (rule.route === 'web') worked = rule.id === 'firewall' ? 'No. The firewall answered before NOVA did.' : rule.id === 'probe' ? 'No. NOVA has none of these pages, so there was nothing to find.' : 'Nothing shows that it got past the sign-in. Coach and client pages need a sign-in.';
  else if (rule.route === 'typed') worked = rule.id === 'attack' ? 'No. NOVA sends typed text to the database as data, never as a command, and shows it as text, never as code.' : 'The account was made. What it can do is limited to its own empty account.';
  else if (rule.route === 'signedIn') worked = 'It was done by someone signed in to your account. Check that it was who it says.';
  else if (facts.worked) worked = `Maybe. Someone signed in from the same address afterwards (${facts.gotIn.map((e) => e.email || 'a login the log does not name').join(', ')}). Treat it as a break-in until you know it was a real person.`;
  else if (rule.id === 'enum') worked = 'No. NOVA gives the same answer whether or not an email has a login.';
  else worked = 'No sign-in from this address followed within an hour. It did not work.';
  const attack = rule.technique ? `<a href="${escape(rule.technique.url)}">${escape(rule.technique.id)} ${escape(rule.technique.name)}</a>` : 'None';
  return `<dl class="facts">
<div><dt>Rule</dt><dd>${escape(rule.name)}</dd></div>
<div><dt>Level</dt><dd>${escape(i.level)}</dd></div>
<div><dt>MITRE ATT&amp;CK</dt><dd>${attack}${rule.tactic ? ` · ${escape(rule.tactic)}` : ''}</dd></div>
<div><dt>What they were after</dt><dd>${escape(rule.after)}</dd></div>
<div><dt>Did it work?</dt><dd>${escape(worked)}</dd></div>
<div><dt>What the rule watches</dt><dd>${escape(rule.watches)}</dd></div>
</dl>`;
}

function steps(list) {
  const shown = list.filter(Boolean);
  return shown.length > 0 ? `<ol>${shown.map((step) => `<li>${escape(step)}</li>`).join('')}</ol>` : '<p>Nothing has to be done.</p>';
}

function evidence(i) {
  const { item } = i;
  const kept = Object.fromEntries(Object.entries(item).filter(([k]) => !['unread', 'said'].includes(k)));
  const lines = [JSON.stringify(kept), ...i.events.map((e) => JSON.stringify(e)), ...i.pages.map((p) => JSON.stringify(p))].slice(0, MOST_LINES + 1);
  return `<pre>${lines.map(escape).join('\n')}</pre>`;
}

function allRules(current) {
  return `<details><summary>All ${RULES.length} rules</summary><div class="table"><table><thead><tr><th>Rule</th><th>Watches</th><th>MITRE ATT&amp;CK</th><th>Starts at</th></tr></thead><tbody>${RULES.map(
    (r) => `<tr${r.id === current.id ? ' class="this"' : ''}><td>${escape(r.name)}</td><td>${escape(r.watches)}</td><td><a href="${escape(r.technique.url)}">${escape(r.technique.id)}</a> ${escape(r.technique.name)}</td><td>${escape(LEVELS[r.level({ title: '', urgent: false }, { ips: [], emails: [], worked: false, gotIn: [], requests: 0, tries: 0 })])}</td></tr>`,
  ).join('')}</tbody></table></div></details>`;
}

const STYLE = `
  :root { color-scheme: dark; }
  body { margin: 0; background: #1c262c; color: #eef4f5; font: 16px/1.5 -apple-system, sans-serif; }
  main { max-width: 64rem; margin: 0 auto; padding: 2.5rem 1.25rem 4rem; }
  h1 { font-size: 1.6rem; margin: .5rem 0 0; overflow-wrap: anywhere; }
  h2 { font-size: 1.15rem; margin: 2.25rem 0 .75rem; }
  p { color: #a9babf; margin: .35rem 0; max-width: 48rem; }
  p.lead { color: #eef4f5; font-size: 1.05rem; }
  .quiet { font-size: .9rem; }
  a { color: #7fe0cb; }
  code, pre { font: .85rem ui-monospace, Menlo, monospace; overflow-wrap: anywhere; }
  pre { white-space: pre-wrap; background: #222f34; border: 1px solid #35474d; border-radius: 14px; padding: 1rem; color: #d5e0e3; }
  .table { overflow-x: auto; border: 1px solid #35474d; border-radius: 14px; background: #222f34; }
  table { border-collapse: collapse; width: 100%; font-size: .9rem; }
  th, td { text-align: left; vertical-align: top; padding: .6rem 1rem; }
  th { color: #a9babf; font-weight: 500; white-space: nowrap; }
  td { border-top: 1px solid #35474d; overflow-wrap: break-word; }
  td code { white-space: nowrap; }
  tr.this td { background: #2b3b41; }
  time { white-space: nowrap; }
  ol, ul { margin: 0; padding: .8rem 1rem .8rem 2.25rem; border: 1px solid #35474d; border-radius: 14px; background: #222f34; }
  li + li { margin-top: .5rem; }
  .pill { display: inline-block; border-radius: 999px; padding: .1rem .65rem; font-size: .8rem; font-weight: 600; white-space: nowrap; }
  .pill.bad, .level.High, .level.Critical { background: #55302f; color: #ffc4b8; }
  .pill.good { background: #1f4a40; color: #a5f0dc; }
  .level { display: inline-block; border-radius: 999px; padding: .15rem .75rem; font-weight: 600; font-size: .85rem; }
  .level.Low { background: #35474d; color: #d5e0e3; }
  .level.Medium { background: #5a4520; color: #ffd9a0; }
  .level.Critical { outline: 2px solid #ffc4b8; }
  dl.facts { display: grid; gap: .75rem; margin: 0; }
  dl.facts div { border: 1px solid #35474d; border-radius: 14px; background: #222f34; padding: .8rem 1rem; }
  dt { color: #a9babf; font-size: .85rem; }
  dd { margin: 0; overflow-wrap: anywhere; }
  details summary { cursor: pointer; color: #7fe0cb; margin-bottom: .75rem; }
  .top { display: flex; flex-wrap: wrap; gap: .5rem 1rem; align-items: center; color: #a9babf; font-size: .9rem; }
`;

const page = (title, body) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)}</title>
<style>${STYLE}</style>
</head>
<body>
<main>
${body}
</main>
</body>
</html>
`;

export function incidentHtml(state, key, now) {
  const i = incident(state, key, now);
  const { item, rule } = i;
  const body = `<p class="top"><a href="index.html">All incident reports</a><a href="../report.html">The watchman</a></p>
<p class="top"><span class="level ${escape(i.level)}">${escape(i.level)}</span><span>${escape(i.status)}</span><span>Written ${escape(both(now))}</span></p>
<h1>${escape(item.title)}</h1>
<h2>Summary</h2>
${summary(i, now)}
<h2>When</h2>
<p>Started ${escape(both(i.first))}. Last seen ${escape(both(item.at))}.</p>
${timeline(i)}
<h2>Who and where</h2>
${whoAndWhere(state, i)}
<h2>How it reached the app</h2>
${howItCame(i)}
<h2>Analysis</h2>
${analysis(i)}
<h2>Do now</h2>
${steps(rule.now(i.facts, item))}
<h2>Protect the app more</h2>
${steps(rule.protect)}
<h2>Evidence</h2>
<p>What the watchman read, as it remembers it. Emails and addresses here are other people's; keep this page private.</p>
${evidence(i)}
<h2>The rules</h2>
${allRules(rule)}
${item.client && /^[0-9a-f-]{36}$/.test(item.client) ? `<p><a href="${LIVE}/coach/clients/${item.client}">Open the client in NOVA</a></p>` : ''}`;
  return page(`NOVA incident: ${item.title}`, body);
}

export function incidentIndexHtml(state, now) {
  const all = Object.entries(state.items).filter(([key, item]) => hasIncident(key, item)).map(([key]) => incident(state, key, now)).sort((a, b) => time(b.item.at) - time(a.item.at));
  const rows = all.map((i) => `<tr><td><span class="level ${escape(i.level)}">${escape(i.level)}</span></td><td><a href="${escape(incidentFile(i.key))}">${escape(i.item.title)}</a></td><td>${escape(i.rule.name)}</td><td><time datetime="${escape(i.item.at)}">${escape(local(i.item.at))}</time></td><td>${escape(i.status)}</td></tr>`);
  const body = `<p class="top"><a href="../report.html">The watchman</a></p>
<h1>Incident reports</h1>
<p>One report for each security warning, newest first. A report is updated while the same attack goes on. Written ${escape(both(now))}.</p>
${rows.length > 0 ? `<div class="table"><table><thead><tr><th>Level</th><th>What happened</th><th>Rule</th><th>Last seen</th><th>Now</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>` : '<p>No incidents.</p>'}
<h2>The rules</h2>
${allRules({ id: null })}`;
  return page('NOVA incident reports', body);
}

// The files to write: one for each incident, and the list. Keys are the names in the incidents folder.
export function incidentFiles(state, now) {
  const files = { 'index.html': incidentIndexHtml(state, now) };
  for (const [key, item] of Object.entries(state.items)) if (hasIncident(key, item)) files[incidentFile(key)] = incidentHtml(state, key, now);
  return files;
}

// The incident to open from the window: the most serious one that the window spoke of, else the list.
export function incidentToOpen(state, now) {
  const waiting = Object.entries(state.items).filter(([key, item]) => hasIncident(key, item) && item.unread);
  if (waiting.length === 0) return 'index.html';
  const ranked = waiting.map(([key]) => incident(state, key, now)).sort((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || Number(b.item.urgent ?? false) - Number(a.item.urgent ?? false) || time(b.item.at) - time(a.item.at));
  return incidentFile(ranked[0].key);
}
