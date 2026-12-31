// The report page, from what is remembered. Names, emails and network names are typed by other people, so everything is
// escaped, and the page may only run the one piece of code in log-page.mjs.
import { createHash } from 'node:crypto';
import { logPage } from './log-page.mjs';
import { EVENTS, logRows } from './log.mjs';
import { hasIncident, incidentFile } from './incidents.mjs';
import { unread } from './rules.mjs';
import { countryName } from './traffic.mjs';

const LIVE = 'https://novacoachingapp.vercel.app';
const DAY = 86_400_000;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const MOST_ROWS = 3000;
const CODE = `(${logPage})();`;
const CODE_HASH = createHash('sha256').update(CODE).digest('base64');

const escape = (text) => String(text).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const when = (iso) => new Date(iso).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' });
// A click on an address searches the log for it.
const address = (ip) => `<button type="button" class="ip" data-find="${escape(ip)}">${escape(ip)}</button>`;
const newestFirst = (a, b) => new Date(b.at) - new Date(a.at);

function list(items, tone = '') {
  const row = (item) => {
    const title = escape(item.title);
    const linked = UUID.test(item.client ?? '') ? `<a href="${LIVE}/coach/clients/${item.client}">${title}</a>` : title;
    const urgent = tone && item.urgent ? '<b>Urgent</b> ' : '';
    const report = item.key && hasIncident(item.key, item) ? ` · <a href="incidents/${escape(incidentFile(item.key))}">Incident report</a>` : '';
    return `<li><strong>${urgent}${linked}</strong><span>${item.detail ? `${escape(item.detail)} · ` : ''}${escape(when(item.at))}${report}</span></li>`;
  };
  return `<ul class="${tone}">${items.map(row).join('')}</ul>`;
}

function table(headings, rows) {
  const cells = (row) => row.map((cell) => `<td>${cell}</td>`).join('');
  return `<div class="table"><table><thead><tr>${headings.map((h) => `<th scope="col">${h}</th>`).join('')}</tr></thead><tbody>${rows.map((row) => `<tr>${cells(row)}</tr>`).join('')}</tbody></table></div>`;
}

// One line per event, with what the search and the filters need. The code in log-page.mjs shows a page of them at a time.
function logTable(state) {
  const all = logRows(state);
  const rows = all.slice(0, MOST_ROWS);
  const types = Object.keys(EVENTS).filter((type) => rows.some((row) => row.type === type));
  const line = (row) => {
    const [name, tone] = EVENTS[row.type];
    const date = new Date(row.at);
    const day = [date.getFullYear(), date.getMonth() + 1, date.getDate()].map((n) => String(n).padStart(2, '0')).join('-');
    const cells = [
      `<b class="pill ${tone}">${name}</b>`,
      `<time datetime="${escape(date.toISOString())}">${escape(when(row.at))}</time>`,
      row.from.length > 0 ? row.from.map(address).join(', ') : 'not known',
      escape(row.who),
      escape(row.what),
      escape([...new Set(row.where)].join('; ')),
    ];
    return `<tr data-type="${row.type}" data-day="${day}">${cells.map((cell) => `<td>${cell}</td>`).join('')}</tr>`;
  };
  return `<section id="log">
<div class="head"><h2>Logs</h2><button type="button" id="refresh">Refresh</button><button type="button" id="csv">Download CSV</button></div>
<div class="filters">
<label>Search <input type="search" id="search" placeholder="Address, email or page" autocomplete="off"></label>
<label>Event <select id="event"><option value="">All events</option>${types.map((type) => `<option value="${type}">${EVENTS[type][0]}</option>`).join('')}</select></label>
<label>From <input type="date" id="from"></label>
<label>To <input type="date" id="to"></label>
<button type="button" id="clear" hidden>Clear</button>
</div>
<p id="count" role="status">${rows.length.toLocaleString('en-US')} logs</p>
<div class="table"><table><thead><tr>${['Event', 'Date', 'IP address', 'Who', 'What happened', 'Where'].map((h) => `<th scope="col">${h}</th>`).join('')}</tr></thead>
<tbody>${rows.map(line).join('\n')}<tr id="none"${rows.length > 0 ? ' hidden' : ''}><td colspan="6">No logs here.</td></tr></tbody></table></div>
<div class="pages"><label>Rows per page <select id="size"><option>20</option><option>50</option><option>100</option></select></label><span id="range"></span><button type="button" id="previous">Previous</button><button type="button" id="next">Next</button></div>
${all.length > rows.length ? `<p>Only the newest ${MOST_ROWS.toLocaleString('en-US')} are shown.</p>` : ''}
</section>`;
}

function addressTable(state) {
  if (state.visitors.length === 0) return '<p>No visits seen yet.</p>';
  return table(['Address', 'What it did', 'Network', 'Country', 'Device', 'Requests', 'Last hour seen'], state.visitors.slice(0, 100).map((v) => {
    const { network, country, devices = [] } = state.addresses[v.ip] ?? {};
    return [address(v.ip), escape(v.did.join(', ') || 'visited'), escape(network ?? ''), escape(country ? countryName(country) : ''), escape(devices.join(', ')), v.count.toLocaleString('en-US'), escape(when(v.last))];
  }));
}

export function reportHtml(state, now) {
  const all = Object.values(state.items).sort(newestFirst);
  const requests = all.filter((item) => state.requests.includes(item.key));
  const fresh = unread(state).filter((item) => !requests.includes(item)).sort((a, b) => Number(b.urgent ?? false) - Number(a.urgent ?? false));
  const events = Object.values(state.events);
  const today = events.filter((e) => new Date(now) - new Date(e.at) < DAY);
  const tiles = [
    ['Need a look', fresh.length + requests.length],
    ['Signed in', today.filter((e) => e.kind === 'in').length],
    ['Failed sign-ins', today.filter((e) => e.kind === 'wrong' || e.kind === 'limited').length],
    ['Addresses', state.visitors.filter((v) => !v.server).length],
  ];
  const checked = state.lastOkAt ? `Last full check ${when(state.lastOkAt)}` : 'Not checked yet';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${CODE_HASH}'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NOVA Watchman</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; background: #1c262c; color: #eef4f5; font: 16px/1.5 -apple-system, sans-serif; }
  main { max-width: 88rem; margin: 0 auto; padding: 2.5rem 1.25rem 4rem; }
  h1 { font-size: 1.75rem; margin: 0; }
  h2 { font-size: 1.15rem; margin: 2.25rem 0 .75rem; }
  p, span { color: #a9babf; }
  p { margin: .35rem 0; max-width: 44rem; }
  ul, .table, dl div { border: 1px solid #35474d; border-radius: 14px; background: #222f34; }
  ul { list-style: none; margin: 0; padding: 0; }
  ul.new { border-color: #c98a3c; }
  li { padding: .8rem 1rem; }
  li + li { border-top: 1px solid #35474d; }
  strong, span { display: block; overflow-wrap: anywhere; }
  strong { font-weight: 600; }
  span { font-size: .9rem; }
  b { background: #f2b25c; color: #1c262c; border-radius: 6px; padding: .05rem .4rem; font-size: .8rem; }
  a { color: #7fe0cb; }
  dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .75rem; margin: 1.5rem 0 0; }
  dl div { padding: .8rem 1rem; display: flex; flex-direction: column-reverse; justify-content: flex-end; }
  dt { color: #a9babf; font-size: .9rem; }
  dd { margin: 0; font-size: 1.75rem; font-weight: 600; line-height: 1.2; }
  .table { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; font-size: .9rem; }
  th, td { text-align: left; vertical-align: top; padding: .6rem 1rem; }
  th { color: #a9babf; font-weight: 500; white-space: nowrap; }
  td { border-top: 1px solid #35474d; }
  td { overflow-wrap: anywhere; }
  time, .pill, .ip { white-space: nowrap; }
  .pill { display: inline-block; border-radius: 999px; padding: .1rem .65rem; font-size: .8rem; font-weight: 600; }
  .pill.bad { background: #55302f; color: #ffc4b8; }
  .pill.good { background: #1f4a40; color: #a5f0dc; }
  .pill.data { background: #3b3a63; color: #d6d3ff; }
  .pill.quiet { background: #35474d; color: #d5e0e3; }
  button, input, select { font: inherit; font-size: .9rem; color: inherit; background: #1c262c; border: 1px solid #4a6068; border-radius: 10px; padding: .45rem .8rem; min-height: 2.5rem; box-sizing: border-box; }
  button { cursor: pointer; }
  button:hover { border-color: #7fe0cb; }
  button:disabled { opacity: .45; cursor: default; border-color: #4a6068; }
  :focus-visible { outline: 2px solid #7fe0cb; outline-offset: 2px; }
  .ip { font: .85rem ui-monospace, Menlo, monospace; color: #7fe0cb; background: none; border: 0; padding: 0; min-height: 0; text-align: left; }
  .ip:hover { text-decoration: underline; }
  [hidden] { display: none !important; }
  #log { scroll-margin-top: 1rem; }
  .head, .filters, .pages { display: flex; flex-wrap: wrap; align-items: center; gap: .75rem; }
  .head { margin: 2.25rem 0 .75rem; }
  .head h2 { margin: 0 auto 0 0; font-size: 1.5rem; }
  .filters { align-items: end; }
  .filters label { display: grid; gap: .25rem; color: #a9babf; font-size: .85rem; }
  .filters label:first-child { flex: 1 1 16rem; }
  .filters input, .filters select { color: #eef4f5; width: 100%; }
  .pages { justify-content: flex-end; margin-top: .75rem; color: #a9babf; font-size: .9rem; }
  #count { margin: 1rem 0 .5rem; color: #eef4f5; font-weight: 600; }
  #log td:nth-child(4) { min-width: 14rem; }
  #log td:nth-child(5) { min-width: 18rem; }
  #log td:nth-child(6) { min-width: 12rem; }
  body:not(.ready) :is(.filters, .pages, .head button) { display: none; }
  .problem { border: 1px solid #c98a3c; border-radius: 14px; padding: .8rem 1rem; margin-top: 1.25rem; color: #eef4f5; }
</style>
</head>
<body>
<main>
<h1>NOVA Watchman</h1>
<p>${escape(checked)}. Watching since ${escape(when(state.since))}. <a href="incidents/index.html">Incident reports</a></p>
${state.error ? `<p class="problem">Could not check everything at ${escape(when(now))}. What is missing here is as it was before. ${escape(state.error)}</p>` : ''}
<dl>${tiles.map(([name, value]) => `<div><dt>${name}${name === 'Need a look' ? '' : ', 24 hours'}</dt><dd>${value.toLocaleString('en-US')}</dd></div>`).join('')}</dl>
<h2>New since you last looked</h2>
${fresh.length > 0 ? list(fresh, 'new') : '<p>Nothing new.</p>'}
${requests.length > 0 ? `<h2>Clients waiting for an answer</h2>${list(requests, 'new')}` : ''}
${logTable(state)}
<p>Click an address to see everything from it. Times are this Mac's. The log goes back 30 days at most. While the Mac is on, sign-ins are added every 5 minutes and visits every 15.</p>
<p>For a sign-in, the address is who was on the sign-in page at that minute. When two people were there, both are shown. A sign-in usually appears within ten minutes. NOVA loads some pages ahead, so a page in a visit was not always opened.</p>
<h2>Internet addresses, last 24 hours</h2>
${addressTable(state)}
<p>An address is a home, an office or a phone network, not a person. Phones change theirs often.</p>
<h2>Something here was not you or a client?</h2>
<p>Open this project in Claude Code. Ask to block the address, or to sign out every device and change your password.</p>
</main>
<script>${CODE}</script>
</body>
</html>
`;
}
