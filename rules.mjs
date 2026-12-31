// What counts as a warning in the database, what the watchman remembers, and when it speaks up. No files and no network
// here, so all of it can be tested. The input is the answer of overview.sql. Sign-ins and addresses are in traffic.mjs.

const MANY_WRONG_CODES = 10;
const MANY_CLIENTS = 5;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const REQUEST = {
  access: 'asked for a copy of their data',
  correction: 'asked for a correction',
  export: 'asked for an export of their data',
  deletion: 'asked for their account to be deleted',
  withdrawal: 'asked to stop future use of their data',
};

// Text typed to see if the app can be broken: database commands, script tags, template and path tricks, shell commands.
// overview.sql only returns text that its own pattern finds; these say which kind it is. Both are tested on the same examples.
const ATTACKS = [
  ['a database command', /(drop|truncate|alter)\s+table|union(\s+all)?\s+select|insert\s+into\s+\w+\s*(\(|values)|delete\s+from\s+\w+\s*(;|where)|'\s*or\s*'?\d+'?\s*=\s*'?\d|\sor\s+1\s*=\s*1|;\s*--|pg_sleep|sleep\s*\(\s*\d|waitfor\s+delay|information_schema/i],
  ['a script', /<\s*\/?\s*script|<[^>]*\son\w+\s*=|javascript\s*:|<\s*(iframe|svg|img|object|embed)\b/i],
  ['a template trick', /\{\{[^}]*\}\}|\$\{[^}]*\}|<%/],
  ['a path trick', /\.\.\/|\.\.\\|%2e%2e|\/etc\/passwd/i],
  ['a shell command', /\$\(|\|\s*(sh|bash)\b/i],
];

export function attackKind(text) {
  return ATTACKS.find(([, pattern]) => pattern.test(String(text ?? '')))?.[0] ?? null;
}

const time = (iso) => new Date(iso).getTime();
const newestFirst = (a, b) => time(b.at) - time(a.at);
const who = (row) => (row.mine ? 'You' : (row.person ?? 'Someone who has left'));

// The app notes a coach's sign-in seconds after Supabase logs it, so the closest one is the same sign-in.
function addressOf(signIn, events) {
  const near = events.filter((e) => e.kind === 'in' && Math.abs(time(e.at) - time(signIn.at)) <= 15_000);
  return near.length === 1 ? near[0].from.join(' or ') : '';
}

export function findings(overview, events = []) {
  const found = [];
  const add = (key, at, title, warning, detail = null, client = null, urgent = false) => found.push({ key, at, title, detail, client, warning, urgent });

  for (const s of overview.sign_ins) {
    add(`sign-in-${s.id}`, s.at, `${who(s)} signed in${s.new_device ? ' on a new device' : ''}: ${s.device}`, s.new_device, [s.place, addressOf(s, events), s.still_open ? 'still signed in' : 'signed out since'].filter(Boolean).join(' · '));
  }
  for (const s of overview.unknown_sessions) {
    add(`unknown-${s.id}`, s.at, `${who(s)} signed in, but not through the app's sign-in page`, true, 'The device is not known. Someone may be using the password outside the app.', null, true);
  }
  for (const w of overview.wrong_email) {
    const tries = w.tries === 1 ? 'once' : `${w.tries} times`;
    add(`email-${w.client_id}-${w.email}`, w.at, `${w.client}'s join code was tried with a different email`, true, `${w.email}, ${tries}. They were not let in. If this is your client, change the email saved for them.`, w.client_id);
  }
  if (overview.wrong_codes.last_at && overview.wrong_codes.tries >= MANY_WRONG_CODES) {
    add('wrong-codes', overview.wrong_codes.last_at, `${overview.wrong_codes.tries} wrong join codes in the last 7 days`, true, 'Someone may be guessing codes. Nobody got in with these.');
  }
  for (const a of overview.activity) {
    if (a.action === 'client_delete') add(a.id, a.at, `${who(a)} deleted a client`, true);
    else if (a.by_client) add(a.id, a.at, `${who(a)} exported their own data`, false, null, a.client_id);
    else add(a.id, a.at, `${who(a)} exported ${a.client ? `${a.client}'s` : "a deleted client's"} data`, !a.mine, null, a.client ? a.client_id : null);
  }
  for (const bulk of bulkExports(overview.activity)) {
    add(`bulk-${bulk.person_id}`, bulk.at, `${who(bulk)} exported ${bulk.clients} clients within an hour`, true, null, null, true);
  }
  // Accounts can only be made through an invite, or by you for a subscriber. Any other new one needs a look.
  for (const a of overview.new_accounts ?? []) {
    add(`account-${a.id}`, a.at, `A new coach account was made: ${a.name}`, true, `${a.email ?? 'No owner email'}. If you did not make it for someone, find out how it was made.`);
  }
  for (const t of overview.attack_text ?? []) {
    const kind = attackKind(t.text) ?? 'attack text';
    add(`attack-${t.field.replaceAll(' ', '_')}-${t.id}`, t.at, `Someone typed ${kind} into ${/^[aeiou]/.test(t.field) ? 'an' : 'a'} ${t.field}`, true, `“${t.text}”. NOVA keeps typed text as plain text, so it did nothing. Someone is testing whether the app can be broken this way.`, t.client_id ?? null);
  }
  for (const r of overview.requests) {
    add(`request-${r.id}`, r.at, `${r.client} ${REQUEST[r.kind] ?? 'sent a privacy request'}`, true, r.details, r.client_id);
  }
  return found;
}

// One per person: the latest hour in which they exported many different clients.
function bulkExports(activity) {
  const byPerson = Map.groupBy(activity.filter((a) => a.action === 'client_export' && !a.by_client), (a) => a.person_id);
  return [...byPerson.values()].flatMap((exports) => {
    for (const last of exports.toSorted(newestFirst)) {
      const hour = exports.filter((a) => time(a.at) <= time(last.at) && time(a.at) > time(last.at) - HOUR);
      const clients = new Set(hour.map((a) => a.client_id)).size;
      if (clients >= MANY_CLIENTS) return [{ ...last, clients }];
    }
    return [];
  });
}

export function emptyState(now) {
  return { since: now, items: {}, requests: [], events: {}, pages: {}, addresses: {}, visitors: [], known: null, lastOkAt: null, error: null, lastSaidAt: null, lastFailureSaidAt: null };
}

// Adds what was found to what is remembered. A warning is unread when it is new or has happened again, except those that are
// said once. One with a stage is only new again when it gets to another stage, so a long attack does not ring every time. Something that is no longer in the answer stays, such as a sign-in that has been closed.
export function remember(state, found) {
  const items = { ...state.items };
  for (const { once = false, ...item } of found) {
    const before = items[item.key];
    const staged = item.stage !== undefined && before?.stage !== undefined;
    const again = !before || (staged ? item.stage !== before.stage : !once && time(item.at) > time(before.at));
    items[item.key] = { detail: null, client: null, urgent: false, ...item, unread: item.warning && (again || before.unread), said: again ? false : before.said };
  }
  return { ...state, items };
}

// Kept for a year.
export function merge(state, overview, now) {
  const { items } = remember(state, findings(overview, Object.values(state.events ?? {})));
  for (const [key, item] of Object.entries(items)) {
    if (time(item.at) < time(now) - 365 * DAY && !item.unread) delete items[key];
  }
  return { ...state, items, requests: overview.requests.map((r) => `request-${r.id}`), lastOkAt: now, error: null };
}

export function unread(state) {
  return Object.values(state.items).filter((item) => item.unread).sort(newestFirst);
}

export function markRead(state) {
  return { ...state, items: Object.fromEntries(Object.entries(state.items).map(([key, item]) => [key, { ...item, unread: false }])) };
}

const oneLine = (text) => String(text).replace(/[\p{Cc}\u2028\u2029]+/gu, ' ');

// The text of the window that stays open until it is answered: only for sign-ins that look strange.
function popupText(fresh) {
  const strange = fresh.filter((item) => item.urgent || item.popup).sort((a, b) => Number(b.urgent ?? false) - Number(a.urgent ?? false));
  if (strange.length === 0) return null;
  const shown = strange.slice(0, 3).map((item) => [`${item.urgent ? 'Urgent: ' : ''}${item.title}.`, item.detail].filter(Boolean).map(oneLine).join('\n'));
  return [...shown, ...(strange.length > 3 ? [`And ${strange.length - 3} more.`] : [])].join('\n\n');
}

// The text of the Mac notification, or null to stay quiet, the text of the window if there is one, and the state that
// remembers it was said. A window that nobody has seen yet is written again, with everything that waits for a look.
export function notice(state, now, windowWaits = false) {
  const longAgo = (iso) => iso === null || time(now) - time(iso) >= DAY;
  if (state.error && longAgo(state.lastOkAt ?? state.since) && longAgo(state.lastFailureSaidAt)) {
    return { text: 'I could not check the live app for a day. Open me to see why.', state: { ...state, lastFailureSaidAt: now } };
  }
  const waiting = unread(state);
  const fresh = waiting.filter((item) => !item.said);
  let text = null;
  const first = fresh.find((item) => item.urgent) ?? fresh.find((item) => item.popup);
  if (first) text = `${first.urgent ? 'Urgent: ' : ''}${first.title}${fresh.length > 1 ? `. And ${fresh.length - 1} more.` : ''}`;
  else if (fresh.length === 1) text = fresh[0].title;
  else if (fresh.length > 1) text = `${fresh.length} things need a look`;
  else if (waiting.length > 0 && longAgo(state.lastSaidAt)) text = `Still waiting for a look: ${waiting.length === 1 ? '1 thing' : `${waiting.length} things`}`;
  if (text === null) return { text, state };
  const items = Object.fromEntries(Object.entries(state.items).map(([key, item]) => [key, { ...item, said: true }]));
  return { text: oneLine(text), popup: popupText(windowWaits ? waiting : fresh), state: { ...state, items, lastSaidAt: now } };
}
