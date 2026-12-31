// Who tried to sign in and from which internet address. Supabase's log knows if a password was right, but it only sees the
// app's own server. Vercel knows the visitor's address. The two are put together by the minute. No files and no network here.
import { isIP } from 'node:net';
import { remember } from './rules.mjs';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const SETTLE = 3 * MINUTE; // Visits are reported within a minute, and rarely a few minutes late.
const SETTLE_UNKNOWN = 10 * MINUTE; // Nobody was seen on the sign-in page: wait longer before believing that.
const PAUSE = 15 * MINUTE; // Failed sign-ins from everywhere closer together than this belong together.
const TRIES_PAUSE = HOUR; // The same for failed sign-ins from one address.
const MANY_FAILED = 3;
const LIKE_AN_ATTACK = 5; // From here on, getting in afterwards is urgent. Below it, it is mostly a forgotten password.
const SAY_AGAIN_AT = [3, 5, 10, 20, 50, 100, 200, 500, 1000]; // It is said again when it grows to one of these.
const MANY_FAILED_SPREAD = 20;
const MANY_ADDRESSES = 5;
const MANY_RESETS = 5; // Forgot password asked this often from one address within an hour of each other.
const MANY_LOGINS = 3; // New logins made from one address within an hour of each other.
const FLOOD = 3000; // Requests in an hour. A busy hour of a coach is well below it.
const FIREWALL_SPIKE = 100; // Times the firewall stopped one address in a day.
const MANY_SCRIPT = 50; // Requests in a day from a plain script such as curl. A few are a test or a link preview.
const KEEP = 30 * DAY;
const PAGES_KEPT = 5000; // Times an address opened pages, five minutes each. Months of normal use, but it ends a flood.

const time = (iso) => new Date(iso).getTime();
const oldestFirst = (a, b) => time(a.at) - time(b.at);
const unique = (list) => [...new Set(list)];
const count = (n, one, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

// Pages that only break-in programs ask for. NOVA has none of them. These are the classic ones; watch.mjs also asks Vercel for a
// longer list, and a weak-spot warning is about that longer list when none of its pages is one of these.
export const CLASSIC_SPOTS = /\/\.env|\/\.git|\/\.aws|\.php|\/wp-|\/phpmyadmin|\/cgi-bin/i;

// Tools named in what a visitor's browser says about itself. Only these names are ever shown, never the visitor's own text.
// Attack tools look for weak spots, internet scanners map the whole internet, and scripts are programs that are not a browser.
const TOOLS = [
  ['attack', /sqlmap|nikto|nuclei|nmap|masscan|zgrab|wpscan|gobuster|dirbuster|feroxbuster|ffuf|wfuzz|acunetix|nessus|openvas|whatweb|burp|owasp|zap\/|katana|hydra|metasploit|httpx/i],
  ['scanner', /censys|shodan|expanse|internet-measurement|netcraft|leakix|binaryedge|onyphe/i],
  ['script', /python-requests|python-urllib|python\/|aiohttp|go-http-client|curl\/|wget|libwww-perl|okhttp|java\/|node-fetch|axios|scrapy/i],
];
const TOOL_NAMES = /sqlmap|nikto|nuclei|nmap|masscan|zgrab|wpscan|gobuster|dirbuster|feroxbuster|ffuf|wfuzz|acunetix|nessus|openvas|whatweb|burp|owasp|zap|katana|hydra|metasploit|httpx|censys|shodan|expanse|internet-measurement|netcraft|leakix|binaryedge|onyphe|python-requests|python-urllib|python|aiohttp|go-http-client|curl|wget|libwww-perl|okhttp|java|node-fetch|axios|scrapy/i;

export function toolOf(agent) {
  const text = String(agent ?? '');
  const found = TOOLS.find(([, pattern]) => pattern.test(text));
  if (!found) return null;
  return { kind: found[0], name: text.match(TOOL_NAMES)[0].toLowerCase() };
}

// Networks of servers and VPNs that anyone can rent. People at home or on a phone are not on these.
const HOSTING = /digitalocean|\bovh|hetzner|linode|akamai connected|vultr|choopa|contabo|amazon|\baws\b|microsoft|azure|google cloud|google-cloud|alibaba|tencent|oracle|m247|leaseweb|scaleway|online s\.a\.s|hostinger|datacamp|cdn77|packethub|clouvider|frantech|buyvm|psychz|colocrossing|hostwinds|ionos|kamatera|upcloud|g-core|gcore|zenlayer|quadranet|tzulo|servers\.com|limestone|nforce|worldstream|serverion|ponynet|\btor\b/i;

export function isHosting(network) {
  return HOSTING.test(String(network ?? ''));
}

// What the visitor's browser says about itself is typed by the visitor, so only these words are ever shown.
export function device(agent) {
  if (/bot|crawl|spider|headless|curl|wget|python|go-http|scrapy|nmap|nikto|sqlmap/i.test(agent ?? '')) return 'Automated tool';
  const known = [[/iPhone|iOS\//, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Macintosh/, 'Mac'], [/Windows/, 'Windows'], [/Linux/, 'Linux']];
  return known.find(([pattern]) => pattern.test(agent ?? ''))?.[1] ?? 'Unknown device';
}

export function countryName(code) {
  try {
    return new Intl.DisplayNames(['en'], { type: 'region' }).of(code);
  } catch {
    return code;
  }
}

export function metricRows(answer) {
  const { minutes = 0, hours = 0, days = 0 } = answer.query.granularity;
  return answer.data.filter((r) => r.vercel_request_count_count > 0 && isIP(r.clientIp ?? '')).map((r) => ({
    at: new Date(r.timestamp).toISOString(),
    minutes: minutes + hours * 60 + days * 1440,
    ip: r.clientIp,
    count: r.vercel_request_count_count,
    country: r.clientIpCountry,
    network: r.asnName,
    agent: r.clientUserAgent,
    path: r.requestPath,
    ...(r.botVerified !== undefined && { bot: r.botVerified }),
    ...(r.wafAction !== undefined && { waf: r.wafAction }),
  }));
}

export function signInRows(rows) {
  const events = [];
  let repeat = null; // Joining with an email that already has a login: the log names the email here, not at the wrong password.
  const repeated = (r) => r.action === 'user_repeated_signup' || r.error_code === 'user_already_exists';
  // The log only has whole seconds, so within one second the repeated join goes first, as it does in the app.
  const inOrder = rows.map((row) => ({ ...row, at: new Date(`${row.timestamp.replace(/Z$/, '')}Z`).toISOString() })).sort((a, b) => oldestFirst(a, b) || repeated(b) - repeated(a));
  for (const r of inOrder) {
    if (repeated(r)) {
      repeat = r;
      continue;
    }
    if (!r.status) continue;
    const joining = repeat && repeat.remote === r.remote && time(r.at) - time(repeat.at) <= 5000;
    let kind = 'refused';
    if (r.path === '/recover') kind = 'reset';
    else if (r.status === '200') kind = r.path === '/signup' ? 'new' : 'in';
    else if (r.status === '429') kind = 'limited';
    else if (r.error_code === 'invalid_credentials') kind = 'wrong';
    events.push({ id: r.id, at: r.at, kind, email: r.email || (joining ? repeat.email : ''), remote: r.remote });
    repeat = null;
  }
  return events;
}

// Ids and invite codes are left out of the log, and so is anything long that a visitor made up.
export function pageName(path) {
  const parts = String(path ?? '/').split('?')[0].split('/').map((part) => (part.length > 20 ? '…' : part));
  return parts.join('/').slice(0, 60) || '/';
}

// The answer replaces what was known from its first minute on, because late visits make the numbers grow.
function addPages(before, { from, rows }) {
  const pages = Object.fromEntries(Object.entries(before ?? {}).filter(([, p]) => time(p.at) < time(from)));
  for (const r of rows) {
    const entry = (pages[`${r.at} ${r.ip}`] ??= { at: r.at, minutes: r.minutes, ip: r.ip, pages: {} });
    const page = pageName(r.path);
    // A program that tries thousands of pages does not get to fill the file.
    if (page in entry.pages || Object.keys(entry.pages).length < 25) entry.pages[page] = (entry.pages[page] ?? 0) + r.count;
  }
  return Object.fromEntries(Object.entries(pages).sort(([, a], [, b]) => time(b.at) - time(a.at)).slice(0, PAGES_KEPT));
}

function settle(event, visits) {
  const at = time(event.at);
  // The visit starts at most a few seconds before the log line, so it is in the same minute or just before it.
  const there = visits.rows.filter((v) => time(v.at) <= at + 5000 && time(v.at) + v.minutes * MINUTE > at - 15_000);
  const from = unique(there.map((v) => v.ip)).filter((ip) => ip !== event.remote);
  // Nobody was on the sign-in page, so the try went straight to Supabase, and the address in its log is the real one.
  const direct = there.length === 0 && at > time(visits.from) + MINUTE && isIP(event.remote ?? '') > 0;
  return { ...event, from: direct ? [event.remote] : from, direct };
}

export function placeOf(state, ip) {
  const known = state.addresses[ip];
  if (!known) return 'place not known';
  return [known.network, known.country && countryName(known.country), known.devices.join(' and ')].filter(Boolean).join(', ');
}

const where = (state, ips) => (ips.length === 0 ? 'Address not known' : ips.map((ip) => (ips.length > 1 ? `${ip}: ${placeOf(state, ip)}` : placeOf(state, ip))).join('; '));

// Runs of events with no long pause between them. Those near the 30-day limit are left out: their start is being forgotten.
function runs(events, group, pause, now) {
  const all = [...Map.groupBy(events.toSorted(oldestFirst), group).values()].flatMap((list) => {
    const parts = [];
    for (const event of list) {
      if (parts.length > 0 && time(event.at) - time(parts.at(-1).at(-1).at) <= pause) parts.at(-1).push(event);
      else parts.push([event]);
    }
    return parts;
  });
  return all.filter((run) => time(now) - time(run[0].at) < KEEP - DAY);
}

// Someone else can be on the sign-in page at the same minute. The address that was there for most of the failed tries is the
// likely one, so the longest run is taken first. Runs too short to report are not looked at.
function failedRuns(failed, now) {
  const found = runs(failed.filter((e) => e.from.length === 0), () => 'unknown', TRIES_PAUSE, now).map((run) => ({ run, from: [] }));
  let left = failed;
  for (;;) {
    const byAddress = Map.groupBy(left.flatMap((event) => event.from.map((ip) => ({ ip, event }))), (pair) => pair.ip);
    let best = { run: [], from: [] };
    for (const [ip, pairs] of byAddress) {
      for (const run of runs(pairs.map((pair) => pair.event), () => ip, TRIES_PAUSE, now)) {
        if (run.length > best.run.length) best = { run, from: [ip] };
        else if (run.length === best.run.length && run.every((event, i) => event === best.run[i])) best.from.push(ip);
      }
    }
    if (best.run.length < MANY_FAILED) return found.filter(({ run }) => run.length >= MANY_FAILED);
    found.push(best);
    left = left.filter((event) => !best.run.includes(event));
  }
}

const emailsOf = (events) => unique(events.map((e) => e.email).filter(Boolean));

function signInWarnings(state, now) {
  const found = [];
  const events = Object.values(state.events);
  const failed = events.filter((e) => !e.direct && (e.kind === 'wrong' || e.kind === 'limited'));

  for (const { run, from } of failedRuns(failed, now)) {
    for (const event of run) state.events[event.id] = { ...event, from };
    const last = run.at(-1);
    const gotIn = events.filter((e) => e.kind === 'in' && from.length > 0 && e.from.some((ip) => from.includes(ip)) && time(e.at) >= time(run[0].at) && time(e.at) - time(last.at) <= TRIES_PAUSE).sort(oldestFirst);
    const tried = emailsOf(run);
    const urgent = gotIn.length > 0 && run.length >= LIKE_AN_ATTACK;
    let ending = 'Nobody got in from there. A client who forgot their password looks like this too.';
    if (gotIn.length > 0) ending = `Then ${emailsOf(gotIn).join(', ') || 'someone'} signed in from there. ${urgent ? 'Ask them if it was really them.' : 'That is probably someone who had forgotten their password.'}`;
    found.push({
      key: `failed-${run[0].id}`,
      from,
      first: run[0].at,
      at: gotIn.length > 0 && time(gotIn.at(-1).at) > time(last.at) ? gotIn.at(-1).at : last.at,
      title: `${count(run.length, 'failed sign-in')} ${from.length > 0 ? `from ${from.join(' or ')}` : 'from an unknown address'}`,
      detail: `${where(state, from)}. ${tried.length > 0 ? `Tried as ${tried.join(', ')}. ` : ''}${ending}`,
      warning: true,
      urgent,
      popup: true,
      stage: `${SAY_AGAIN_AT.findLast((n) => n <= run.length)}${gotIn.length > 0 ? ' and got in' : ''}`,
    });
  }

  for (const run of runs(failed, () => 'all', PAUSE, now)) {
    const addresses = unique(run.flatMap((e) => e.from));
    if (run.length < MANY_FAILED_SPREAD || addresses.length < MANY_ADDRESSES) continue;
    found.push({ key: `spread-${run[0].id}`, from: addresses.slice(0, 10), first: run[0].at, at: run.at(-1).at, title: `${count(run.length, 'failed sign-in')} from ${count(addresses.length, 'address', 'addresses')}`, detail: 'This looks like a program trying passwords from many places.', warning: true, urgent: true });
  }

  for (const run of runs(events.filter((e) => e.direct), (e) => e.remote, DAY, now)) {
    const inside = run.filter((e) => e.kind === 'in' || e.kind === 'new');
    found.push({
      key: `direct-${run[0].id}`,
      from: [run[0].remote],
      first: run[0].at,
      at: run.at(-1).at,
      title: `${count(run.length, 'sign-in try', 'sign-in tries')} from ${run[0].remote} skipped the app's sign-in page`,
      detail: `${where(state, [run[0].remote])}. ${inside.length > 0 ? `${emailsOf(inside).join(', ') || 'Someone'} got in.` : 'Nobody got in.'} People use the page, so this is a program or someone testing the app.`,
      warning: true,
      urgent: true,
    });
  }

  // Many Forgot password emails or new logins from one address: someone checking which emails have a login.
  const asked = events.filter((e) => (e.kind === 'reset' || e.kind === 'new') && e.from.length === 1);
  for (const run of runs(asked, (e) => e.from[0], TRIES_PAUSE, now)) {
    const resets = run.filter((e) => e.kind === 'reset').length;
    const made = run.filter((e) => e.kind === 'new').length;
    if (resets < MANY_RESETS && made < MANY_LOGINS) continue;
    const ip = run[0].from[0];
    const emails = emailsOf(run);
    const did = [resets > 0 && `asked for ${count(resets, 'password reset')}`, made > 0 && `made ${count(made, 'new login')}`].filter(Boolean).join(' and ');
    found.push({
      key: `enum-${run[0].id}`,
      from: [ip],
      first: run[0].at,
      at: run.at(-1).at,
      title: `${ip} ${did}`,
      detail: `${where(state, [ip])}. ${emails.length > 0 ? `For ${emails.slice(0, 10).join(', ')}. ` : ''}A person needs one or two. Many from one address is someone checking which emails have a login.`,
      warning: true,
    });
  }
  return found;
}

const dayOf = (row) => `${row.ip}-${row.at.slice(0, 10)}`;

function visitorWarnings(rows, state) {
  const found = [];
  const day = (row) => `${row.ip}-${row.at.slice(0, 10)}`;
  for (const [key, list] of Map.groupBy(rows.probes, day)) {
    const total = list.reduce((sum, r) => sum + r.count, 0);
    const byPage = new Map();
    for (const r of list) if (r.path) byPage.set(pageName(r.path), (byPage.get(pageName(r.path)) ?? 0) + r.count);
    const paths = [...byPage].sort((a, b) => b[1] - a[1]).slice(0, 20).map(([page, n]) => ({ page, count: n }));
    const sorted = list.toSorted(oldestFirst);
    found.push({ key: `probe-${key}`, from: [list[0].ip], first: sorted[0].at, at: sorted[0].at, once: true, paths, title: `${list[0].ip} looked for weak spots`, detail: `${count(total, 'request')} for pages that programs look for when they want to break in. NOVA does not have those pages.`, warning: true });
  }
  for (const list of Map.groupBy(rows.visitors, (r) => `${r.ip} ${r.at}`).values()) {
    const total = list.reduce((sum, r) => sum + r.count, 0);
    if (total <= FLOOD) continue;
    found.push({ key: `flood-${day(list[0])}`, from: [list[0].ip], first: list[0].at, at: list[0].at, once: true, title: `${list[0].ip} asked for ${total.toLocaleString('en-US')} pages and files in an hour`, detail: 'That is more than a person can. It may be a program copying the app or trying to slow it down.', warning: true });
  }

  const servers = new Set(rows.servers ?? []);
  // Addresses that you, a coach or a client signed in from in the last 30 days. The firewall also tests real people, and a
  // coach may try the app with curl.
  const signedIn = new Set(Object.values(state.events ?? {}).filter((e) => e.kind === 'in').flatMap((e) => e.from));
  // Search engines that Vercel checked are left out: they are who they say they are.
  const people = (r) => r.bot !== 'pass' && !servers.has(r.ip);

  for (const [key, list] of Map.groupBy(rows.visitors.filter(people).filter((r) => toolOf(r.agent)), dayOf)) {
    const tools = list.map((r) => toolOf(r.agent));
    const kind = ['attack', 'scanner', 'script'].find((k) => tools.some((t) => t.kind === k));
    const names = unique(tools.filter((t) => t.kind === kind).map((t) => t.name));
    const total = list.reduce((sum, r) => sum + r.count, 0);
    if (kind === 'script' && (signedIn.has(list[0].ip) || (total < MANY_SCRIPT && !isHosting(list[0].network ?? state.addresses[list[0].ip]?.network)))) continue;
    const sorted = list.toSorted(oldestFirst);
    const what = { attack: 'an attack tool', scanner: 'an internet scanner', script: 'a script' }[kind];
    const why = {
      attack: 'These tools look for ways to break into web apps.',
      scanner: 'These services map every address on the internet and note what answers.',
      script: 'A program that is not a browser. It can be a test, a link preview, or a program trying the app.',
    }[kind];
    found.push({ key: `tool-${key}`, from: [list[0].ip], first: sorted[0].at, at: sorted[0].at, once: true, tool: kind, tools: names, title: `${list[0].ip} used ${what}: ${names.join(', ')}`, detail: `${count(total, 'request')}. ${why}`, warning: true });
  }

  // Sign-in pages opened from a network of rented servers or VPNs.
  const signIns = (rows.visits?.rows ?? []).filter((r) => !servers.has(r.ip) && isHosting(state.addresses[r.ip]?.network) && !state.addresses[r.ip]?.bot);
  for (const [key, list] of Map.groupBy(signIns, dayOf)) {
    const sorted = list.toSorted(oldestFirst);
    const total = list.reduce((sum, r) => sum + r.count, 0);
    const network = state.addresses[list[0].ip].network;
    found.push({ key: `hosting-${key}`, from: [list[0].ip], first: sorted[0].at, at: sorted[0].at, once: true, title: `A sign-in page was opened from a server network: ${network}`, detail: `${list[0].ip}, ${count(total, 'request')}. People sign in from home or a phone. Servers and VPNs are where programs run, or where someone hides their address.`, warning: true });
  }

  // What the Vercel Firewall stopped. Bot Protection challenges a few visitors every day, you too, so challenges count only
  // when there are many. A block or a slow-down comes from a rule, such as an address you blocked coming back.
  for (const [key, list] of Map.groupBy((rows.firewall ?? []).filter((r) => r.waf && r.waf !== 'allow' && !servers.has(r.ip)), dayOf)) {
    const sorted = list.toSorted(oldestFirst);
    const actions = {};
    for (const r of list) actions[r.waf] = (actions[r.waf] ?? 0) + r.count;
    const total = Object.values(actions).reduce((sum, n) => sum + n, 0);
    if (total < FIREWALL_SPIKE && (signedIn.has(list[0].ip) || Object.keys(actions).every((action) => action === 'challenge'))) continue;
    const said = Object.entries(actions).map(([action, n]) => `${{ challenge: 'challenged', deny: 'blocked', rate_limit: 'slowed down' }[action] ?? action} ${count(n, 'time')}`).join(', ');
    found.push({ key: `firewall-${key}`, from: [list[0].ip], first: sorted[0].at, at: sorted[0].at, once: true, actions, spike: total >= FIREWALL_SPIKE, title: `The firewall stopped ${list[0].ip} ${count(total, 'time')}`, detail: `${said}. ${total >= FIREWALL_SPIKE ? 'That is a lot for one day.' : 'A firewall rule stopped it, such as an address that was blocked.'}`, warning: true });
  }
  return found;
}

export function addTraffic(before, rows, now) {
  const fresh = (item) => time(now) - time(item.last ?? item.at) < KEEP;
  const keepFresh = (items) => Object.fromEntries(Object.entries(items).filter(([, item]) => fresh(item)));
  const state = { ...before, addresses: keepFresh(before.addresses), events: keepFresh(before.events), pages: keepFresh(before.pages ?? {}) };
  if (rows.pages) state.pages = addPages(state.pages, rows.pages);

  for (const r of [...rows.visitors, ...rows.coach]) {
    const old = state.addresses[r.ip];
    state.addresses[r.ip] = {
      country: r.country ?? old?.country,
      network: r.network ?? old?.network,
      devices: unique([...(old?.devices ?? []), ...(r.agent === undefined ? [] : [device(r.agent)])]),
      ...((r.bot === 'pass' || old?.bot) && { bot: true }),
      first: old && time(old.first) < time(r.at) ? old.first : r.at,
      last: old && time(old.last) > time(r.at) ? old.last : r.at,
    };
  }

  const age = (e) => time(now) - time(e.at);
  const settled = signInRows(rows.auth).filter((e) => !state.events[e.id] && age(e) >= SETTLE && fresh(e)).map((e) => settle(e, rows.visits)).filter((e) => (e.from.length > 0 && !e.direct) || age(e) >= SETTLE_UNKNOWN);
  for (const event of settled) state.events[event.id] = event;

  // The first check has nothing to compare with, so it only learns what is normal.
  const known = before.known ?? { countries: unique(rows.visitors.map((r) => r.country).filter(Boolean)), networks: unique(rows.coach.map((r) => r.network).filter(Boolean)) };
  const countries = [...known.countries];
  const networks = [...known.networks];
  const found = [...signInWarnings(state, now), ...visitorWarnings(rows, state)];
  for (const event of settled.filter((e) => e.kind === 'in')) {
    const places = event.from.map((ip) => state.addresses[ip]?.country);
    if (places.length === 0 || places.some((country) => !country || countries.includes(country))) continue;
    countries.push(...unique(places));
    found.push({ key: `country-${event.id}`, from: event.from, at: event.at, title: `${event.email || 'Someone'} signed in from a new country: ${unique(places).map(countryName).join(' or ')}`, detail: `${event.from.join(' or ')}. ${where(state, event.from)}. Ask them if they are travelling.`, warning: true, urgent: true });
  }
  for (const r of rows.coach.toSorted(oldestFirst)) {
    if (!r.network || networks.includes(r.network)) continue;
    networks.push(r.network);
    found.push({ key: `network-${r.network}`, from: [r.ip], at: r.at, once: true, title: `Coach pages were asked for from a new network: ${r.network}`, detail: `${r.ip}. ${placeOf(state, r.ip)}. This is normal when you use another Wi-Fi or your phone. It also counts visitors who were sent to the sign-in page.`, warning: true });
  }
  state.known = { countries, networks };
  // A quick look does not ask for everything the list of addresses needs, so that list waits for the next full one.
  if (!rows.quick) state.visitors = visitorList(state, rows, now);
  return remember(state, found);
}

function visitorList(state, rows, now) {
  const events = Object.values(state.events);
  const servers = new Set([...(rows.servers ?? []), ...events.filter((e) => !e.direct && e.from.length > 0).map((e) => e.remote)]);
  const list = [...Map.groupBy(rows.visitors, (r) => r.ip)].map(([ip, own]) => {
    const here = events.filter((e) => e.from.length === 1 && e.from[0] === ip);
    const today = here.filter((e) => time(now) - time(e.at) < DAY);
    const signedIn = emailsOf(today.filter((e) => e.kind === 'in'));
    const earlier = emailsOf(here.filter((e) => e.kind === 'in')).filter((email) => !signedIn.includes(email));
    const failed = today.filter((e) => e.kind === 'wrong' || e.kind === 'limited').length;
    const server = servers.has(ip);
    const did = [
      ...signedIn.map((email) => `${email} signed in`),
      ...earlier.map((email) => `${email} signed in before`),
      failed > 0 && count(failed, 'failed sign-in'),
      rows.coach.some((r) => r.ip === ip) && 'coach pages',
      rows.probes.some((r) => r.ip === ip) && 'looked for weak spots',
      (rows.firewall ?? []).some((r) => r.ip === ip && r.waf && r.waf !== 'allow') && 'stopped by the firewall',
    ].filter(Boolean);
    return { ip, count: own.reduce((sum, r) => sum + r.count, 0), last: own.map((r) => r.at).sort().at(-1), server, did: server ? ["probably the app's own server"] : did };
  });
  return list.sort((a, b) => Number(a.server) - Number(b.server) || time(b.last) - time(a.last) || b.count - a.count);
}
