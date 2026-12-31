#!/usr/bin/env node
// The NOVA watchman. It reads the live database, the sign-in log and the visitor addresses, remembers what it saw in
// ~/NOVA-watchman, and never changes the live app.
//   node watch.mjs check   what the schedule runs every 5 minutes: look, write the report, and leave a notice for the
//                          Mac app when something is new. Two of three times it only looks at the sign-ins.
//   node watch.mjs open    the same look, then open the report and count everything on it as seen
//   node watch.mjs show    only open the last report, for a click in the window, and count everything on it as seen
//   node watch.mjs incident  open the incident report of the most serious warning waiting for a look, for the other
//                          button in the window, and count everything as seen. Each security warning has a report in
//                          ~/NOVA-watchman/incidents, written at every look.
// The files hold client names, emails and internet addresses, so only this Mac user can open them.
import { execFile } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { incidentFiles, incidentToOpen } from './incidents.mjs';
import { reportHtml } from './report.mjs';
import { emptyState, markRead, merge, notice } from './rules.mjs';
import { addTraffic, metricRows } from './traffic.mjs';

const run = promisify(execFile);
const HERE = import.meta.dirname;
const DIR = process.env.NOVA_WATCHMAN_DIR ?? path.join(homedir(), 'NOVA-watchman');
const ACCOUNT = process.env.NOVA_WATCHMAN_ACCOUNT ?? '1f81f689-2c55-4d56-9326-a764b7da8b74';
// NOVA_WATCHMAN_LOCAL=1 looks at the local test copy instead of the live app. It has no visitor addresses.
const LOCAL = Boolean(process.env.NOVA_WATCHMAN_LOCAL);
const REMOTE = '--remote=syiwhtpzediejyyznxym';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const FULL_EVERY = 14 * MINUTE;

const file = (name) => path.join(DIR, name);

function save(name, text) {
  writeFileSync(file(`${name}.new`), text, { mode: 0o600 });
  renameSync(file(`${name}.new`), file(name));
}

// One page for each security warning, and the list of them. A report whose warning is forgotten goes too.
function saveIncidents(state, now) {
  mkdirSync(file('incidents'), { recursive: true, mode: 0o700 });
  chmodSync(file('incidents'), 0o700);
  const files = incidentFiles(state, now);
  for (const [name, html] of Object.entries(files)) save(path.join('incidents', name), html);
  for (const name of readdirSync(file('incidents'))) if (name.endsWith('.html') && !(name in files)) rmSync(file(path.join('incidents', name)));
}

function loadState(now) {
  try {
    return { ...emptyState(now), ...JSON.parse(readFileSync(file('state.json'), 'utf8')) };
  } catch (error) {
    if (error.code === 'ENOENT') return emptyState(now);
    throw error;
  }
}

async function look(since) {
  if (!/^[0-9a-f-]{36}$/.test(ACCOUNT) || Number.isNaN(Date.parse(since))) throw new Error('The account or the start time is not valid.');
  // Comment lines go first: the command would read a leading -- as one of its options.
  const sql = readFileSync(path.join(HERE, 'overview.sql'), 'utf8').replace(/^\s*--.*\n/gm, '').replaceAll('{{account}}', ACCOUNT).replaceAll('{{since}}', new Date(since).toISOString());
  return (await supabase(['db', 'query', ...(LOCAL ? [] : [REMOTE]), '--yes', sql]))[0].overview;
}

async function supabase(args) {
  const { stdout } = await run('/usr/local/bin/supabase', [...args, '--agent', 'no', '--output-format', 'json'], { cwd: path.join(HERE, '..'), timeout: 60_000, maxBuffer: 20_000_000 });
  return JSON.parse(stdout);
}

// Requests to the live app, counted by address. The free plan answers for the last day, but not by result or method.
async function vercel({ by = [], filter, since, until, step, most = 500 }) {
  const args = ['metrics', 'vercel.request.count', '-p', 'novacoachingapp', '--scope', 'renzosanchez0897-8592', '--since', since, '--until', until, '--granularity', step, '-n', String(most), '--json'];
  for (const name of ['clientIp', ...by]) args.push('--group-by', name);
  if (filter) args.push('-q', filter);
  const { stdout } = await run('/usr/local/bin/vercel', args, { cwd: HERE, timeout: 60_000, maxBuffer: 50_000_000 });
  return metricRows(JSON.parse(stdout.slice(stdout.indexOf('{'), stdout.lastIndexOf('}') + 1)));
}

// Every page with a sign-in form or an email box, and pages that only break-in programs ask for. NOVA has none of those:
// it has no admin page, no PHP and no files of settings or backups on the web.
const SIGN_IN_PAGES = 'requestPath:("/sign-in" OR "/forgot-password" OR "/reset-password" OR *invite*)';
const WEAK_SPOTS = `requestPath:(${[
  '*/.env*', '*/.git*', '*/.aws*', '*/.ssh*', '*/.vscode*', '*/.DS_Store*', '*/.htaccess*', '*/.svn*',
  '*.php*', '*/wp-*', '*/phpmyadmin*', '*/cgi-bin*', '*/xmlrpc*',
  '*/admin*', '*/administrator*', '*/manager/*', '*/server-status*', '*/actuator*', '*/console*', '*/solr*', '*/telescope*', '*/_profiler*',
  '*/config.json*', '*/config.yml*', '*/backup*', '*.sql', '*.bak', '*.tar.gz', '*/HNAP1*', '*/boaform*', '*/vendor/*',
].join(' OR ')})`;
// Pages, without the pictures, code and fonts that every page brings along.
const PAGES = 'NOT requestPath:(*/_next/* OR */textures/* OR *.webp OR *.png OR *.jpg OR *.svg OR *.ico OR *.js OR *.css OR *.woff2 OR *.webmanifest)';
// The log answers for one hour only, unless --since says otherwise.
const LOG = "from logs where source = 'auth_logs' and timestamp > now() - interval 24 hour";

async function lookAtTraffic(state, now, quick) {
  const end = Date.parse(now);
  // Addresses are asked again for the half hour before the last full check, because some visits are reported late.
  const from = Math.max(end - 23 * HOUR, state.known && state.lastOkAt ? Date.parse(state.lastOkAt) - 30 * MINUTE : 0);
  const iso = (ms) => new Date(ms).toISOString();
  const day = { since: iso(end - 23 * HOUR), until: now, step: '1h' };
  const place = ['clientIpCountry', 'asnName'];
  // Up to half a day at a time, or the answer comes by the hour and not by the minute.
  const parts = [];
  for (let start = from; start < end; start += 11 * HOUR) parts.push({ since: iso(start), until: iso(Math.min(end, start + 11 * HOUR)), step: '1m' });

  // Vercel refuses longer times when it has to answer for every page.
  const pagesFrom = Math.floor((Object.keys(state.pages).length > 0 ? from : end - 23 * HOUR) / (5 * MINUTE)) * 5 * MINUTE;
  const pageParts = [];
  for (let start = pagesFrom; start < end; start += 6 * HOUR) pageParts.push({ since: iso(start), until: iso(Math.min(end, start + 6 * HOUR)), step: '5m' });

  const full = (ask) => (quick ? [] : ask());
  const field = (name, as) => `log_attributes['${name}'] as ${as}`;
  const [auth, servers, visitors, coach, probes, firewall, pages, ...visits] = await Promise.all([
    supabase(['logs', REMOTE, '--since', '24h', '--sql', `select id, timestamp, ${[field('path', 'path'), field('status', 'status'), field('error_code', 'error_code'), field('auth_event.action', 'action'), field('auth_event.actor_username', 'email'), field('remote_addr', 'remote')].join(', ')} ${LOG} and log_attributes['path'] in ('/token', '/signup', '/recover') and log_attributes['grant_type'] <> 'refresh_token' order by timestamp desc limit 1000`]),
    full(() => supabase(['logs', REMOTE, '--since', '24h', '--sql', `select distinct ${field('remote_addr', 'ip')} ${LOG} and log_attributes['path'] = '/user' limit 1000`])),
    vercel({ ...day, by: [...place, 'clientUserAgent', 'botVerified'] }),
    full(() => vercel({ ...day, by: place, filter: 'requestPath:*/coach*' })),
    full(() => vercel({ ...day, by: [...place, 'requestPath'], filter: WEAK_SPOTS })),
    full(() => vercel({ ...day, by: ['wafAction'], filter: 'wafAction:(challenge OR deny OR rate_limit)' })),
    full(() => Promise.all(pageParts.map((part) => vercel({ ...part, by: ['requestPath'], filter: PAGES, most: 200 })))),
    ...parts.map((part) => vercel({ ...part, filter: SIGN_IN_PAGES })),
  ]);
  return { quick, auth, servers: servers.map((row) => row.ip), visitors, coach, probes, firewall, pages: quick ? null : { from: iso(pagesFrom), rows: pages.flat() }, visits: { from: iso(from), rows: visits.flat() } };
}

// Both tools write their error as JSON. Anything else, such as no internet, is in the last line they printed. The whole
// message is not used, because it repeats the query.
function whyItFailed(error) {
  let reason;
  try {
    const answer = JSON.parse(error.stdout.slice(error.stdout.indexOf('{'), error.stdout.lastIndexOf('}') + 1));
    reason = answer.error?.message ?? answer.message;
  } catch {
    reason = String(error.stderr || error.code || error.message || 'Unknown problem').trim().split('\n').at(-1);
  }
  return String(reason).replace(/\s+/g, ' ').slice(0, 200);
}

const command = process.argv[2];
if (!['check', 'open', 'show', 'incident'].includes(command)) {
  console.error('Use: node watch.mjs check | open | show | incident');
  process.exit(2);
}

mkdirSync(DIR, { recursive: true, mode: 0o700 });
chmodSync(DIR, 0o700);
const now = new Date().toISOString();
let state = loadState(now);
if (command === 'show' || command === 'incident') {
  if (command === 'incident') saveIncidents(state, now);
  await run('/usr/bin/open', [command === 'show' ? file('report.html') : file(path.join('incidents', incidentToOpen(state, now)))]);
  save('state.json', JSON.stringify(markRead(state), null, 1));
  process.exit(0);
}
const lastOkAt = state.lastOkAt;
const problems = [];
const quick = command === 'check' && !LOCAL && !state.error && lastOkAt !== null && Date.parse(now) - Date.parse(lastOkAt) < FULL_EVERY;

// Each look counts on its own, so a problem with one does not hide what the other found.
async function step(name, work) {
  try {
    await work();
  } catch (error) {
    problems.push(`${name}: ${whyItFailed(error)}`);
  }
}
const [traffic, overview] = [LOCAL ? null : lookAtTraffic(state, now, quick), quick ? null : look(state.since)];
await step('Internet addresses', async () => {
  const rows = await traffic;
  if (rows) state = addTraffic(state, rows, now);
});
await step('Database', async () => {
  const answer = await overview;
  if (answer) state = merge(state, answer, now);
});
if (problems.length > 0) {
  state = { ...state, lastOkAt, error: problems.join(' ') };
  console.error(`${now} Could not check. ${state.error}`);
}

// Also written by the schedule, so that loading an open report again shows the newest log.
save('report.html', reportHtml(state, now));
saveIncidents(state, now);
if (command === 'check') {
  const said = notice(state, now, existsSync(file('popup.txt')));
  save('state.json', JSON.stringify(said.state, null, 1));
  if (said.popup) save('popup.txt', said.popup);
  if (said.text) save('notice.txt', said.text);
} else {
  await run('/usr/bin/open', [file('report.html')]);
  save('state.json', JSON.stringify(markRead(state), null, 1));
}
