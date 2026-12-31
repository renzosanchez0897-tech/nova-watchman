import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { emptyState, unread } from './rules.mjs';
import { addTraffic, device, isHosting, metricRows, pageName, placeOf, signInRows, toolOf } from './traffic.mjs';

// Who tried to sign in, from which internet address, and what counts as a warning. The rows copy the real shape of the
// Supabase and Vercel answers. Addresses are from the ranges kept for examples.

const START = Date.UTC(2026, 11, 23, 12, 0);
const T = (minute, second = 0) => new Date(START + minute * 60_000 + second * 1000).toISOString();
const HOME = '203.0.113.7';
const OTHER = '198.51.100.20';
const SERVER = '192.0.2.99'; // the app's own server, which is the address Supabase sees
const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.7 Mobile/15E148 Safari/604.1';

let id = 0;
const row = (at, path, status, more = {}) => ({ id: `log-${(id += 1)}`, timestamp: at.replace('.000Z', '.000000'), path, status, error_code: '', action: '', email: '', remote: SERVER, ...more });
const wrong = (at, more) => row(at, '/token', '400', { error_code: 'invalid_credentials', ...more });
const good = (at, email, more) => row(at, '/token', '200', { action: 'login', email, ...more });
const repeat = (at, email) => row(at, '/signup', '422', { error_code: 'user_already_exists', action: 'user_repeated_signup', email });
const visit = (minute, ip, count = 1, minutes = 1) => ({ at: T(minute), minutes, ip, count });
const visitor = (ip, more = {}) => ({ at: T(0), minutes: 60, ip, count: 10, country: 'US', network: 'Example Cable', agent: IPHONE, ...more });

const traffic = (part) => ({ auth: [], visits: { from: T(-60), rows: [] }, visitors: [visitor(HOME), visitor(OTHER)], coach: [], probes: [], ...part });
const see = (part, now = T(40), state = emptyState(T(-60))) => addTraffic(state, traffic(part), now);
const warnings = (state) => unread(state).map((item) => item.title);

describe('reading the answers', () => {
  it('turns Vercel rows into addresses, and leaves out empty ones', () => {
    const answer = { query: { granularity: { minutes: 5 } }, data: [
      { timestamp: T(0), clientIp: HOME, clientIpCountry: 'US', asnName: 'Example Cable', clientUserAgent: IPHONE, requestPath: '/coach', vercel_request_count_count: 3 },
      { timestamp: T(5), clientIp: HOME, vercel_request_count_count: 0 },
      { timestamp: T(5), clientIp: OTHER, vercel_request_count_count: null },
      { timestamp: T(5), clientIp: 'not an address', vercel_request_count_count: 4 },
    ] };
    assert.deepEqual(metricRows(answer), [{ at: T(0), minutes: 5, ip: HOME, count: 3, country: 'US', network: 'Example Cable', agent: IPHONE, path: '/coach' }]);
    assert.equal(metricRows({ query: { granularity: { hours: 1 } }, data: [answer.data[0]] })[0].minutes, 60);
  });

  it('reads the log time as UTC, and knows wrong passwords, sign-ins, new logins and refusals', () => {
    const events = signInRows([good(T(4), 'a@example.test'), row(T(3), '/signup', '200', { email: 'new@example.test' }), wrong(T(2)), row(T(1), '/token', '429', { error_code: 'over_request_rate_limit' })]);
    assert.deepEqual(events.map((e) => [e.at, e.kind, e.email]), [[T(1), 'limited', ''], [T(2), 'wrong', ''], [T(3), 'new', 'new@example.test'], [T(4), 'in', 'a@example.test']]);
  });

  it('knows whose password was wrong when it came from joining with a code', () => {
    const events = signInRows([wrong(T(9)), wrong(T(2, 1)), repeat(T(2), 'client@example.test')]);
    assert.deepEqual(events.map((e) => e.email), ['client@example.test', '']);
  });

  it('knows it also when both are logged in the same second, in any order', () => {
    assert.deepEqual(signInRows([wrong(T(2)), repeat(T(2), 'client@example.test')]).map((e) => e.email), ['client@example.test']);
  });

  it('a repeated join that then signs in is one sign-in', () => {
    assert.deepEqual(signInRows([good(T(2, 1), 'a@example.test'), repeat(T(2), 'a@example.test')]).map((e) => e.kind), ['in']);
  });

  it('names devices with its own words only', () => {
    assert.equal(device(IPHONE), 'iPhone');
    assert.equal(device('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/143.0 Safari/537.36'), 'Mac');
    assert.equal(device('Mozilla/5.0 (Linux; Android 16) Chrome/143.0 Mobile'), 'Android');
    assert.equal(device('Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/159.0'), 'Automated tool');
    assert.equal(device('curl/8.7.1'), 'Automated tool');
    assert.equal(device('<script>'), 'Unknown device');
    assert.equal(device(undefined), 'Unknown device');
  });
});

describe('which address a sign-in came from', () => {
  const from = (state) => Object.values(state.events).map((e) => [e.from, e.direct]);

  it('is the visitor on the sign-in page at that minute, not the app server', () => {
    const state = see({ auth: [wrong(T(5, 20))], visits: { from: T(-60), rows: [visit(5, HOME), visit(5, SERVER), visit(20, OTHER)] } });
    assert.deepEqual(from(state), [[[HOME], false]]);
  });

  it('names both when two were there', () => {
    const state = see({ auth: [wrong(T(5, 20))], visits: { from: T(-60), rows: [visit(5, HOME), visit(5, OTHER)] } });
    assert.deepEqual(from(state), [[[HOME, OTHER], false]]);
  });

  it('works with the wider times it gets after the Mac slept', () => {
    const state = see({ auth: [wrong(T(9, 20))], visits: { from: T(-60), rows: [visit(5, HOME, 1, 5)] } });
    assert.deepEqual(from(state), [[[HOME], false]]);
  });

  it('waits ten minutes, because the visit may be reported late', () => {
    assert.deepEqual(from(see({ auth: [wrong(T(35))] }, T(40))), []);
    assert.deepEqual(from(see({ auth: [wrong(T(35))] }, T(46))), [[[SERVER], true]]);
  });

  it('does not call it direct when the visits of that time are not known', () => {
    assert.deepEqual(from(see({ auth: [wrong(T(-90))] })), [[[], false]]);
  });

  it('stays as it was first settled', () => {
    const log = wrong(T(5, 20));
    const first = see({ auth: [log], visits: { from: T(-60), rows: [visit(5, HOME)] } });
    assert.deepEqual(from(see({ auth: [log], visits: { from: T(30), rows: [] } }, T(55), first)), [[[HOME], false]]);
  });
});

describe('warnings', () => {
  const tries = (count, gap = 1, more) => Array.from({ length: count }, (_, i) => wrong(T(i * gap, 10), more));
  const at = (count, ip, gap = 1) => Array.from({ length: count }, (_, i) => visit(i * gap, ip));

  it('nothing for two wrong passwords', () => {
    assert.deepEqual(warnings(see({ auth: tries(2), visits: { from: T(-60), rows: at(2, HOME) } })), []);
  });

  it('three from one address, a few minutes after the third, in a window', () => {
    const part = { auth: tries(3), visits: { from: T(-60), rows: at(3, HOME) } };
    assert.deepEqual(warnings(see(part, T(5))), []);
    const [item] = unread(see(part, T(6)));
    assert.equal(item.title, `3 failed sign-ins from ${HOME}`);
    assert.deepEqual([item.popup, item.urgent], [true, false]);
  });

  it('three from three addresses are three people', () => {
    assert.deepEqual(warnings(see({ auth: tries(3), visits: { from: T(-60), rows: [visit(0, HOME), visit(1, OTHER), visit(2, '203.0.113.50')] } })), []);
  });

  it('three slow ones, when each is within an hour of the one before', () => {
    assert.deepEqual(warnings(see({ auth: tries(3, 50), visits: { from: T(-60), rows: at(3, HOME, 50) } }, T(120))), [`3 failed sign-ins from ${HOME}`]);
  });

  it('a forgotten password that is then remembered is not urgent', () => {
    const auth = [...tries(3), good(T(4, 10), 'client@example.test')];
    const [item] = unread(see({ auth, visits: { from: T(-60), rows: at(5, HOME) } }));
    assert.match(item.detail, /Then client@example\.test signed in from there\. That is probably someone who had forgotten/);
    assert.equal(item.urgent, false);
  });

  it('five from one address, with the address, network, country and device', () => {
    const auth = [repeat(T(0, 9), 'client@example.test'), ...tries(5)];
    const [item] = unread(see({ auth, visits: { from: T(-60), rows: at(5, HOME) } }));
    assert.equal(item.title, `5 failed sign-ins from ${HOME}`);
    assert.match(item.detail, /Example Cable, United States, iPhone/);
    assert.match(item.detail, /client@example\.test/);
    assert.match(item.detail, /Nobody got in/);
    assert.equal(item.urgent, false);
  });

  it('five from one address, also when someone else was on the page for some of them', () => {
    const state = see({ auth: tries(5), visits: { from: T(-60), rows: [...at(5, HOME), visit(1, OTHER), visit(3, OTHER)] } });
    assert.deepEqual(warnings(state), [`5 failed sign-ins from ${HOME}`]);
    assert.deepEqual(state.visitors.map((v) => [v.ip, v.did]), [[HOME, ['5 failed sign-ins']], [OTHER, []]]);
  });

  it('names both when both were there every time', () => {
    assert.deepEqual(warnings(see({ auth: tries(5), visits: { from: T(-60), rows: [...at(5, HOME), ...at(5, OTHER)] } })), [`5 failed sign-ins from ${HOME} or ${OTHER}`]);
  });

  it('is urgent when somebody then got in from there', () => {
    const auth = [...tries(5), good(T(6, 10), 'client@example.test')];
    const [item] = unread(see({ auth, visits: { from: T(-60), rows: at(7, HOME) } }));
    assert.match(item.detail, /Then client@example\.test signed in from there/);
    assert.equal(item.urgent, true);
  });

  it('five spread over a day are not an attack', () => {
    assert.deepEqual(warnings(see({ auth: tries(5, 70), visits: { from: T(-60), rows: at(5, HOME, 70) } }, T(300))), []);
  });

  it('many from many addresses', () => {
    const rows = Array.from({ length: 20 }, (_, i) => visit(i, `203.0.113.${i + 10}`));
    assert.deepEqual(warnings(see({ auth: tries(20), visits: { from: T(-60), rows } })), ['20 failed sign-ins from 20 addresses']);
  });

  it('a try that did not come through the app page, with its own address', () => {
    const [item] = unread(see({ auth: [good(T(5), 'client@example.test', { remote: OTHER })] }));
    assert.equal(item.title, `1 sign-in try from ${OTHER} skipped the app's sign-in page`);
    assert.match(item.detail, /client@example\.test got in/);
    assert.equal(item.urgent, true);
  });

  it('warns once, and again at 10, not at every try', () => {
    const auth = tries(5);
    const visits = { from: T(-60), rows: at(8, HOME) };
    let state = see({ auth, visits });
    for (const item of Object.values(state.items)) item.unread = false;
    state = see({ auth, visits }, T(55), state);
    assert.deepEqual(warnings(state), []);
    const sixth = wrong(T(6, 10));
    state = see({ auth: [...auth, sixth], visits }, T(56), state);
    assert.deepEqual(warnings(state), []);
    const more = Array.from({ length: 4 }, (_, i) => wrong(T(7, 10 + i)));
    state = see({ auth: [...auth, sixth, ...more], visits }, T(57), state);
    assert.deepEqual(warnings(state), [`10 failed sign-ins from ${HOME}`]);
  });

  it('warns again when someone then gets in', () => {
    const auth = tries(5);
    const visits = { from: T(-60), rows: at(8, HOME) };
    let state = see({ auth, visits });
    for (const item of Object.values(state.items)) item.unread = false;
    state = see({ auth: [...auth, good(T(7, 10), 'client@example.test')], visits }, T(41), state);
    assert.deepEqual(unread(state).map((item) => item.urgent), [true]);
  });

  it('a quick look finds them too, and leaves the list of addresses as it was', () => {
    const before = see({});
    const state = see({ quick: true, pages: null, auth: tries(3), visits: { from: T(-60), rows: at(3, HOME) }, visitors: [visitor(HOME)] }, T(45), before);
    assert.deepEqual(warnings(state), [`3 failed sign-ins from ${HOME}`]);
    assert.deepEqual(state.visitors, before.visitors);
  });

  it('a sign-in from a new country; the first check only learns', () => {
    const visits = { from: T(-60), rows: [visit(5, HOME), visit(8, OTHER)] };
    let state = see({ visits, auth: [good(T(5), 'a@example.test')] });
    assert.deepEqual(warnings(state), []);
    state = see({ visits, auth: [good(T(8), 'a@example.test')], visitors: [visitor(OTHER, { country: 'RO' })] }, T(50), state);
    assert.deepEqual(warnings(state), ['a@example.test signed in from a new country: Romania']);
    assert.deepEqual(warnings(see({ visits, auth: [good(T(8, 30), 'a@example.test')], visitors: [visitor(OTHER, { country: 'RO' })] }, T(60), { ...state, items: {} })), []);
  });

  it('coach pages asked for from a new network; the first check only learns', () => {
    let state = see({ coach: [visitor(HOME)] });
    assert.deepEqual(warnings(state), []);
    state = see({ coach: [visitor(HOME), visitor(OTHER, { network: 'Far Away Hosting', country: 'NL' })] }, T(50), state);
    assert.deepEqual(warnings(state), ['Coach pages were asked for from a new network: Far Away Hosting']);
    for (const item of Object.values(state.items)) item.unread = false;
    assert.deepEqual(warnings(see({ coach: [visitor(OTHER, { at: T(60), network: 'Far Away Hosting', country: 'NL' })] }, T(70), state)), []);
  });

  it('someone looking for weak spots, once a day for each address', () => {
    let state = see({ probes: [visitor(OTHER, { count: 30 })] });
    assert.deepEqual(warnings(state), [`${OTHER} looked for weak spots`]);
    for (const item of Object.values(state.items)) item.unread = false;
    state = see({ probes: [visitor(OTHER, { count: 30 }), visitor(OTHER, { at: T(60), count: 5 })] }, T(70), state);
    assert.deepEqual(warnings(state), []);
  });

  it('one address asking far more than a person can', () => {
    assert.deepEqual(warnings(see({ visitors: [visitor(HOME, { count: 2900 })] })), []);
    assert.deepEqual(warnings(see({ visitors: [visitor(OTHER, { count: 2000 }), visitor(OTHER, { count: 1500, agent: 'curl/8' })] })).toSorted(), [`${OTHER} asked for 3,500 pages and files in an hour`, `${OTHER} used a script: curl`]);
  });

  it('keeps the first time and the last time of an attack', () => {
    const state = see({ auth: tries(5), visits: { from: T(-60), rows: at(5, OTHER) } });
    const [item] = unread(state);
    assert.equal(item.first, T(0, 10));
    assert.equal(item.at, T(4, 10));
  });

  it('says which weak spots were asked for, most first', () => {
    const state = see({ probes: [visitor(OTHER, { count: 3, path: '/wp-login.php' }), visitor(OTHER, { count: 9, path: '/.env' }), visitor(OTHER, { at: T(5), count: 2, path: '/.env' })] });
    assert.deepEqual(unread(state)[0].paths, [{ page: '/.env', count: 11 }, { page: '/wp-login.php', count: 3 }]);
  });
});

describe('reconnaissance', () => {
  const SQLMAP = 'sqlmap/1.8#stable (https://sqlmap.org)';
  const CENSYS = 'Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)';
  const GOOGLE = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

  it('names tools by their kind, with its own words only', () => {
    assert.deepEqual(toolOf(SQLMAP), { kind: 'attack', name: 'sqlmap' });
    assert.deepEqual(toolOf('Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))'), { kind: 'attack', name: 'nuclei' });
    assert.deepEqual(toolOf(CENSYS), { kind: 'scanner', name: 'censys' });
    assert.deepEqual(toolOf('python-requests/2.32.3'), { kind: 'script', name: 'python-requests' });
    assert.deepEqual(toolOf('Go-http-client/1.1'), { kind: 'script', name: 'go-http-client' });
    for (const agent of [IPHONE, GOOGLE, 'LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)', 'WhatsApp/2.23.20.0', '', undefined]) assert.equal(toolOf(agent), null);
  });

  it('an attack tool or a scanner, once a day for each address', () => {
    let state = see({ visitors: [visitor(HOME), visitor(OTHER, { agent: SQLMAP, count: 2 })] });
    assert.deepEqual(warnings(state), [`${OTHER} used an attack tool: sqlmap`]);
    for (const item of Object.values(state.items)) item.unread = false;
    state = see({ visitors: [visitor(OTHER, { agent: SQLMAP, count: 40 }), visitor('198.51.100.30', { agent: CENSYS })] }, T(70), state);
    assert.deepEqual(warnings(state), ['198.51.100.30 used an internet scanner: censys']);
  });

  it('a script only when it asks for a lot, or comes from a server network', () => {
    assert.deepEqual(warnings(see({ visitors: [visitor(HOME, { agent: 'curl/8.7.1', count: 3 })] })), []);
    assert.deepEqual(warnings(see({ visitors: [visitor(OTHER, { agent: 'python-requests/2.32', count: 60 })] })), [`${OTHER} used a script: python-requests`]);
    assert.deepEqual(warnings(see({ visitors: [visitor(OTHER, { agent: 'Go-http-client/1.1', count: 2, network: 'DigitalOcean, LLC' })] })), [`${OTHER} used a script: go-http-client`]);
  });

  it('leaves out search engines that Vercel checked, and the app server', () => {
    assert.deepEqual(warnings(see({ visitors: [visitor(OTHER, { agent: 'python-requests/2', count: 900, bot: 'pass' }), visitor(SERVER, { agent: 'node-fetch/1.0', count: 900 })], servers: [SERVER] })), []);
  });

  it('knows networks of rented servers and VPNs', () => {
    for (const name of ['DigitalOcean, LLC', 'OVH SAS', 'Hetzner Online GmbH', 'Amazon.com, Inc.', 'M247 Europe SRL', 'Contabo GmbH', 'Vultr Holdings LLC']) assert.equal(isHosting(name), true, name);
    for (const name of ['Comcast Cable Communications, LLC', 'T-Mobile USA, Inc.', 'Claro NXT Telecomunicacoes Ltda', 'Example Cable', '', undefined]) assert.equal(isHosting(name), false, name);
  });

  it('a sign-in page opened from a server network, once a day for each address', () => {
    const visits = { from: T(-60), rows: [visit(5, OTHER, 4), visit(9, OTHER, 1)] };
    const state = see({ visits, visitors: [visitor(HOME), visitor(OTHER, { network: 'Hetzner Online GmbH', country: 'DE' })] });
    assert.deepEqual(warnings(state), ['A sign-in page was opened from a server network: Hetzner Online GmbH']);
    assert.equal(unread(state)[0].first, T(5));
    assert.deepEqual(warnings(see({ visits })), []);
  });

  it('many password resets or new logins from one address', () => {
    const reset = (minute, email) => row(T(minute), '/recover', '200', { email });
    const visits = { from: T(-60), rows: [0, 3, 6, 9, 12].map((m) => visit(m, OTHER)) };
    assert.deepEqual(warnings(see({ visits, auth: [reset(0, 'a@example.test'), reset(3, 'b@example.test'), reset(6, 'c@example.test'), reset(9, 'd@example.test')] }, T(40))), []);
    const state = see({ visits, auth: [0, 3, 6, 9, 12].map((m, i) => reset(m, `user${i}@example.test`)) }, T(40));
    assert.deepEqual(warnings(state), [`${OTHER} asked for 5 password resets`]);
    assert.match(unread(state)[0].detail, /user0@example\.test/);
    const made = see({ visits, auth: [0, 3, 6].map((m, i) => row(T(m), '/signup', '200', { email: `new${i}@example.test` })) }, T(40));
    assert.deepEqual(warnings(made), [`${OTHER} made 3 new logins`]);
  });

  it('not for an address someone signed in from, unless it is a lot', () => {
    const visits = { from: T(-60), rows: [visit(5, HOME)] };
    const state = see({ visits, auth: [good(T(5), 'a@example.test')] });
    const later = see({ visits, visitors: [visitor(HOME, { agent: 'curl/8.7.1', count: 70 })], firewall: [visitor(HOME, { waf: 'deny', count: 4 })] }, T(50), state);
    assert.deepEqual(warnings(later), []);
    assert.deepEqual(warnings(see({ visits, firewall: [visitor(HOME, { waf: 'deny', count: 150 })] }, T(60), later)), [`The firewall stopped ${HOME} 150 times`]);
  });

  it('what the firewall stopped, once a day for each address, and a lot of it', () => {
    // Bot Protection challenges a few visitors every day.
    assert.deepEqual(warnings(see({ firewall: [visitor(OTHER, { waf: 'challenge', count: 99 }), visitor(HOME, { waf: 'allow' })] })), []);
    const state = see({ firewall: [visitor(OTHER, { waf: 'deny', count: 2 }), visitor(OTHER, { waf: 'allow', count: 50 }), visitor(HOME, { waf: 'allow' })] });
    assert.deepEqual(warnings(state), [`The firewall stopped ${OTHER} 2 times`]);
    assert.equal(unread(state)[0].spike, false);
    const many = unread(see({ firewall: [visitor(OTHER, { waf: 'challenge', count: 80 }), visitor(OTHER, { waf: 'deny', count: 40 })] }))[0];
    assert.equal(many.title, `The firewall stopped ${OTHER} 120 times`);
    assert.deepEqual(many.actions, { challenge: 80, deny: 40 });
    assert.equal(many.spike, true);
  });
});

describe('the list of addresses', () => {
  it('adds up the day, and says what each one did', () => {
    const state = see({ auth: [good(T(5), 'a@example.test'), wrong(T(8))], visits: { from: T(-60), rows: [visit(5, HOME), visit(8, HOME)] }, coach: [visitor(HOME)],
      visitors: [visitor(HOME), visitor(HOME, { at: T(60), count: 5, agent: 'curl/8' }), visitor(OTHER)] });
    const [home, other] = state.visitors;
    assert.deepEqual([home.ip, home.count, home.last], [HOME, 15, T(60)]);
    assert.deepEqual(state.addresses[HOME].devices, ['iPhone', 'Automated tool']);
    assert.deepEqual(home.did, ['a@example.test signed in', '1 failed sign-in', 'coach pages']);
    assert.deepEqual(other.did, []);
  });

  it('marks the app server, and puts it last', () => {
    const state = see({ auth: [wrong(T(5))], visits: { from: T(-60), rows: [visit(5, HOME)] }, visitors: [visitor(SERVER, { count: 99 }), visitor(HOME)] });
    assert.deepEqual(state.visitors.map((v) => v.ip), [HOME, SERVER]);
    assert.deepEqual(state.visitors[1].did, ["probably the app's own server"]);
  });

  it('forgets sign-ins and addresses after 30 days', () => {
    const month = new Date(START + 31 * 86_400_000).toISOString();
    const state = addTraffic(see({ auth: [wrong(T(5))] }), traffic({ visitors: [] }), month);
    assert.deepEqual([state.events, state.addresses, state.visitors], [{}, {}, []]);
  });

  it('writes a place in plain words', () => {
    const state = see({});
    assert.equal(placeOf(state, HOME), 'Example Cable, United States, iPhone');
    assert.equal(placeOf(state, '203.0.113.250'), 'place not known');
  });
});

describe('the pages an address opened', () => {
  const page = (minute, ip, path, count = 1) => ({ at: T(minute), minutes: 5, ip, path, count });
  const pages = (from, rows) => ({ pages: { from: T(from), rows } });

  it('leaves out ids, invite codes and everything a visitor made long', () => {
    assert.equal(pageName('/coach/clients/4dbd576c-f07f-4b84-8ba1-23058520b18d/nutrition'), '/coach/clients/…/nutrition');
    assert.equal(pageName('/invite/abcdefghijklmnopqrstuvwxyz123456?x=1'), '/invite/…');
    assert.equal(pageName('/'), '/');
    assert.equal(pageName(undefined), '/');
    assert.ok(pageName('/a'.repeat(500)).length <= 60);
  });

  it('counts pages by address and time, and a later answer replaces the same time', () => {
    const first = see(pages(0, [page(0, HOME, '/sign-in'), page(5, HOME, '/coach', 2), page(5, OTHER, '/')]));
    const second = see(pages(5, [page(5, HOME, '/coach', 4), page(10, HOME, '/coach')]), T(50), first);
    assert.deepEqual(Object.values(second.pages).filter((p) => p.ip === HOME).map((p) => [p.at, p.pages]).sort(), [[T(0), { '/sign-in': 1 }], [T(5), { '/coach': 4 }], [T(10), { '/coach': 1 }]]);
    assert.equal(Object.values(second.pages).filter((p) => p.ip === OTHER).length, 0);
  });

  it('forgets pages after 30 days, and a flood cannot fill the file', () => {
    const month = 31 * 24 * 60;
    assert.deepEqual(see({}, T(month), see(pages(0, [page(0, HOME, '/')]))).pages, {});
    const many = see(pages(0, Array.from({ length: 400 }, (_, i) => page(0, HOME, `/try-${i}`))));
    assert.equal(Object.keys(Object.values(many.pages)[0].pages).length, 25);
    const crowd = see(pages(0, Array.from({ length: 6000 }, (_, i) => page(0, `2001:db8::${i.toString(16)}`, '/'))));
    assert.equal(Object.keys(crowd.pages).length, 5000);
  });

  it('works with what was remembered before pages were', () => {
    const { pages: none, ...old } = emptyState(T(-60));
    assert.equal(Object.keys(see(pages(0, [page(0, HOME, '/')]), T(40), old).pages).length, 1);
    assert.deepEqual(none, {});
  });
});
