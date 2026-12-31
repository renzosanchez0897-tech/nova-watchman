// The log on the report page: everything the watchman remembers as one list, each with a date, an event and an address.
// No files and no network here.
import { isIP } from 'node:net';
import { placeOf } from './traffic.mjs';

// What each event is called, and its colour on the page.
export const EVENTS = {
  warning: ['Warning', 'bad'],
  wrong: ['Wrong password', 'bad'],
  limited: ['Too many tries', 'bad'],
  refused: ['Not let in', 'bad'],
  code: ['Join code problem', 'bad'],
  in: ['Signed in', 'good'],
  new: ['New login made', 'good'],
  reset: ['Password reset asked', 'quiet'],
  request: ['Privacy request', 'data'],
  export: ['Export', 'data'],
  delete: ['Client deleted', 'data'],
  visit: ['Visit', 'quiet'],
};

const MINUTE = 60_000;
const PAUSE = 15 * MINUTE; // Pages opened closer together than this are one visit.
const PAGES_SHOWN = 6;

const time = (iso) => new Date(iso).getTime();
const count = (n, one) => `${n.toLocaleString('en-US')} ${one}${n === 1 ? '' : 's'}`;

// Warnings about traffic start their key with one of these words. Their titles hold no text that other people typed, except
// an email, which is never an address on its own.
const TRAFFIC = /^(failed|spread|direct|country|network|probe|flood|tool|hosting|firewall|enum)-/;

function typeOf(key, item) {
  if (key.startsWith('sign-in-')) return 'in';
  if (key.startsWith('request-')) return 'request';
  if (key.startsWith('email-') || key === 'wrong-codes') return 'code';
  if (TRAFFIC.test(key) || /^(unknown|bulk|account|attack)-/.test(key)) return 'warning';
  return item.title.endsWith('deleted a client') ? 'delete' : 'export';
}

function visits(state) {
  const owners = new Map();
  for (const e of Object.values(state.events)) {
    if (e.kind === 'in' && e.from.length === 1 && e.email) owners.set(e.from[0], new Set([...(owners.get(e.from[0]) ?? []), e.email]));
  }
  const servers = new Set(state.visitors.filter((v) => v.server).map((v) => v.ip));
  const found = [];
  for (const [ip, seen] of Map.groupBy(Object.values(state.pages ?? {}), (p) => p.ip)) {
    const parts = [];
    for (const p of seen.toSorted((a, b) => time(a.at) - time(b.at))) {
      const last = parts.at(-1)?.at(-1);
      if (last && time(p.at) - time(last.at) - last.minutes * MINUTE <= PAUSE) parts.at(-1).push(p);
      else parts.push([p]);
    }
    for (const part of parts) {
      const pages = new Map();
      for (const p of part) for (const [page, n] of Object.entries(p.pages)) pages.set(page, (pages.get(page) ?? 0) + n);
      const names = [...pages].sort((a, b) => b[1] - a[1]).map(([page]) => page);
      const total = [...pages.values()].reduce((sum, n) => sum + n, 0);
      const who = servers.has(ip) ? "probably the app's own server" : owners.has(ip) ? `probably ${[...owners.get(ip)].join(' or ')}` : '';
      const more = names.length - PAGES_SHOWN;
      found.push({ type: 'visit', at: part[0].at, from: [ip], who, what: `${count(total, 'request')}: ${names.slice(0, PAGES_SHOWN).join(', ')}${more > 0 ? ` and ${count(more, 'more page')}` : ''}` });
    }
  }
  return found;
}

// Newest first.
export function logRows(state) {
  const items = Object.entries(state.items).map(([key, item]) => ({ key, item, type: typeOf(key, item) }));
  const notes = items.filter((i) => i.key.startsWith('sign-in-'));
  const joined = new Set();
  const rows = visits(state);

  for (const event of Object.values(state.events)) {
    // The app notes a coach's sign-in seconds after the sign-in log does. They are one sign-in, so they share a line.
    const near = event.kind === 'in' ? notes.filter((n) => !joined.has(n.key) && Math.abs(time(n.item.at) - time(event.at)) <= 15_000) : [];
    if (near.length === 1) joined.add(near[0].key);
    // The sign-in log only names the email of a wrong password when someone was joining with a code.
    const why = event.kind === 'wrong' && event.email && 'Tried to join with a code. This email already has a login, and the password was wrong';
    const what = [near.length === 1 && near[0].item.title, why, event.direct && "Without the app's sign-in page"].filter(Boolean).join('. ');
    rows.push({ type: event.kind, at: event.at, from: event.from, who: event.email || 'not in the log', what });
  }
  for (const { key, item, type } of items) {
    if (joined.has(key)) continue;
    const from = item.from ?? (TRAFFIC.test(key) ? item.title.split(/\s+/).filter((word) => isIP(word)) : []);
    rows.push({ type, at: item.at, from, who: '', what: [item.title, item.detail].filter(Boolean).join('. ') });
  }
  return rows.map((row) => ({ ...row, where: row.from.map((ip) => placeOf(state, ip)) })).sort((a, b) => time(b.at) - time(a.at));
}
