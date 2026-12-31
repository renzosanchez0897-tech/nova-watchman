import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { incident, incidentFile, incidentFiles, incidentHtml, incidentToOpen, RULES, ruleOf } from './incidents.mjs';
import { emptyState } from './rules.mjs';

// The report for each security warning. Addresses are from the ranges kept for examples, emails from example.test.

const T = (minute, hour = 12) => new Date(Date.UTC(2026, 11, 23, hour, minute)).toISOString();
const NOW = T(30, 13);
const OTHER = '198.51.100.20';

const warning = (key, more = {}) => ({ key, at: T(4), first: T(0), title: `5 failed sign-ins from ${OTHER}`, detail: 'Example Cable, United States, iPhone.', from: [OTHER], warning: true, urgent: false, unread: true, said: true, client: null, ...more });
const event = (id, at, kind, more = {}) => ({ id, at, kind, email: '', remote: '192.0.2.99', from: [OTHER], direct: false, ...more });
const stateWith = (items, more = {}) => ({
  ...emptyState(T(0, 10)),
  items: Object.fromEntries(items.map((item) => [item.key, item])),
  addresses: { [OTHER]: { country: 'US', network: 'Example Cable', devices: ['iPhone'], first: T(0), last: T(4) } },
  ...more,
});

describe('which rule a warning is', () => {
  it('knows every kind of warning the watchman makes', () => {
    const keys = ['failed-log-1', 'spread-log-1', 'direct-log-1', 'enum-log-1', 'unknown-s1', 'country-log-1', 'network-Far Away', `probe-${OTHER}-2026-12-23`, `flood-${OTHER}-2026-12-23`, `tool-${OTHER}-2026-12-23`, `hosting-${OTHER}-2026-12-23`, `firewall-${OTHER}-2026-12-23`, 'email-c1-a@example.test', 'wrong-codes', 'bulk-u1', 'account-a1', 'attack-message-m1', 'sign-in-s1'];
    for (const key of keys) assert.notEqual(ruleOf(key, { title: 'x' }).id, 'other', key);
    assert.equal(ruleOf('4dbd576c-f07f-4b84-8ba1-23058520b18d', { title: 'Coach A exported Sam\'s data' }).id, 'export');
    assert.equal(ruleOf('deadbeef-f07f-4b84-8ba1-23058520b18d', { title: 'Coach A deleted a client' }).id, 'delete');
  });

  it('each rule names its MITRE ATT&CK technique, what it watches and what to do', () => {
    for (const rule of RULES) {
      assert.match(rule.technique.id, /^T\d{4}(\.\d{3})?$/, rule.id);
      assert.equal(rule.technique.url, `https://attack.mitre.org/techniques/${rule.technique.id.replace('.', '/')}/`);
      assert.ok(rule.watches && rule.after && rule.tactic, rule.id);
      assert.ok(rule.protect.length > 0, rule.id);
    }
  });
});

describe('how serious', () => {
  it('starts from the rule, and is critical when someone got in', () => {
    assert.equal(incident(stateWith([warning('failed-log-1')]), 'failed-log-1', NOW).level, 'Medium');
    assert.equal(incident(stateWith([warning('failed-log-1', { title: `12 failed sign-ins from ${OTHER}` })]), 'failed-log-1', NOW).level, 'High');
    assert.equal(incident(stateWith([warning('failed-log-1', { urgent: true })]), 'failed-log-1', NOW).level, 'Critical');
  });

  it('is one level more from a network of rented servers', () => {
    const state = stateWith([warning('failed-log-1')]);
    state.addresses[OTHER].network = 'DigitalOcean, LLC';
    const found = incident(state, 'failed-log-1', NOW);
    assert.equal(found.level, 'High');
    assert.equal(found.hosted, true);
  });

  it('says whether it is still going', () => {
    assert.equal(incident(stateWith([warning('failed-log-1', { at: T(10, 13) })]), 'failed-log-1', NOW).going, true);
    assert.equal(incident(stateWith([warning('failed-log-1')]), 'failed-log-1', NOW).going, false);
    assert.equal(incident(stateWith([warning('failed-log-1')]), 'failed-log-1', NOW).status, 'Stopped');
  });

  it('something the database recorded happened, and is never still going', () => {
    const account = warning('account-a1', { title: 'A new coach account was made: Fit Studio', from: undefined, at: T(20, 13) });
    const found = incident(stateWith([account]), account.key, NOW);
    assert.equal(found.going, false);
    assert.equal(found.status, 'Happened');
  });
});

describe('the report', () => {
  it('says it did not work when nobody got in from there afterwards', () => {
    const state = stateWith([warning('failed-log-1')], { events: { a: event('a', T(0), 'wrong'), b: event('b', T(4), 'wrong') } });
    const html = incidentHtml(state, 'failed-log-1', NOW);
    assert.match(html, /No sign-in from this address followed within an hour\. It did not work\./);
    assert.match(html, /T1110\.001 Brute Force: Password Guessing/);
    assert.match(html, /port 443/);
    assert.match(html, /syiwhtpzediejyyznxym\.supabase\.co/);
    assert.match(html, /novacoachingapp → Firewall → IP Blocking, add 198\.51\.100\.20/);
    assert.match(html, /Stopped 1 hour ago\./);
  });

  it('does not tell you to block a client who forgot the password', () => {
    const few = warning('failed-log-1', { title: `3 failed sign-ins from ${OTHER}` });
    const state = stateWith([few], { events: { a: event('a', T(4), 'wrong', { email: 'client@example.test' }) } });
    const html = incidentHtml(state, 'failed-log-1', NOW);
    assert.match(html, /<li>If client@example\.test is your client and forgot the password, nothing has to be done/);
    assert.match(html, /<li>If you do not know who it was: block the address/);
  });

  it('says once when it happened, for something that happened once', () => {
    const account = warning('account-a1', { title: 'A new coach account was made: DROP TABLE user;', detail: 'x@example.test.', from: undefined, first: undefined, at: T(0, 12) });
    const html = incidentHtml(stateWith([account]), account.key, NOW);
    assert.match(html, /made: DROP TABLE user; x@example\.test\. It happened 2 hours ago\./);
  });

  it('says it may have worked when someone signed in from the same address afterwards', () => {
    const state = stateWith([warning('failed-log-1')], { events: { a: event('a', T(0), 'wrong'), b: event('b', T(6), 'in', { email: 'coach@example.test' }) } });
    const html = incidentHtml(state, 'failed-log-1', NOW);
    assert.match(html, /Maybe\. Someone signed in from the same address afterwards \(coach@example\.test\)/);
    assert.match(html, /coach@example\.test is yours or a client&#39;s/);
  });

  it('has the times here and in UTC, the timeline, and the address with its history', () => {
    const state = stateWith([warning('failed-log-1')], { events: { a: event('a', T(0), 'wrong'), b: event('b', T(2), 'wrong') } });
    const html = incidentHtml(state, 'failed-log-1', NOW);
    assert.match(html, /2026-12-23 12:00 UTC/);
    assert.match(html, /2026-12-23 12:04 UTC/);
    assert.match(html, /Wrong password 2/);
    assert.match(html, /Example Cable/);
  });

  it('lists the weak spots that were asked for', () => {
    const probe = warning(`probe-${OTHER}-2026-12-23`, { title: `${OTHER} looked for weak spots`, detail: '30 requests for pages that programs look for when they want to break in. NOVA does not have those pages.', paths: [{ page: '/.env', count: 20 }, { page: '/wp-login.php', count: 10 }] });
    const html = incidentHtml(stateWith([probe]), probe.key, NOW);
    assert.match(html, /<code>\/\.env<\/code> · 20 times/);
    assert.match(html, /NOVA has none of these pages, so there was nothing to find/);
    assert.match(html, /T1595\.003/);
  });

  it('escapes everything other people typed, and runs no code', () => {
    const typed = warning('attack-message-m1', { title: 'Someone typed a script into a message', detail: '“<script>alert(1)</script>”. NOVA keeps typed text as plain text.', from: undefined, client: '4dbd576c-f07f-4b84-8ba1-23058520b18d' });
    const html = incidentHtml(stateWith([typed]), typed.key, NOW);
    assert.doesNotMatch(html, /<script/i);
    assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
    assert.match(html, /content="default-src 'none'; style-src 'unsafe-inline'"/);
    assert.match(html, /never as a command/);
    assert.match(html, /\/coach\/clients\/4dbd576c-f07f-4b84-8ba1-23058520b18d/);
  });

  it('lists all the rules', () => {
    const html = incidentHtml(stateWith([warning('failed-log-1')]), 'failed-log-1', NOW);
    assert.match(html, new RegExp(`All ${RULES.length} rules`));
    for (const rule of RULES) assert.ok(html.includes(rule.technique.id), rule.id);
  });
});

describe('the files', () => {
  it('names files safely, and never two the same', () => {
    const name = incidentFile('probe-2001:db8::1/../x-2026');
    assert.match(name, /^[A-Za-z0-9_-]+\.html$/);
    assert.notEqual(incidentFile('probe-a.b'), incidentFile('probe-a:b'));
  });

  it('writes one for each security warning, and a list', () => {
    const items = [warning('failed-log-1'), warning('request-r1', { title: 'Ana asked to delete her data' }), warning('sign-in-s2', { title: 'You signed in: Chrome on Mac', warning: false })];
    const files = incidentFiles(stateWith(items), NOW);
    assert.deepEqual(Object.keys(files).sort(), [incidentFile('failed-log-1'), 'index.html'].sort());
    assert.match(files['index.html'], new RegExp(incidentFile('failed-log-1')));
  });

  it('opens the most serious one that is waiting, or the list', () => {
    const state = stateWith([warning('failed-log-1'), warning('direct-log-2', { title: `${OTHER} tried without the sign-in page`, urgent: true, at: T(2) }), warning('failed-log-3', { unread: false, urgent: true })]);
    assert.equal(incidentToOpen(state, NOW), incidentFile('direct-log-2'));
    assert.equal(incidentToOpen(stateWith([warning('failed-log-1', { unread: false })]), NOW), 'index.html');
  });

  it('works for a warning with no address', () => {
    const account = warning('account-a1', { title: 'A new coach account was made: Fit Studio', detail: 'owner@example.test.', from: undefined });
    const html = incidentHtml(stateWith([account]), account.key, NOW);
    assert.match(html, /No internet address is known for this/);
    assert.match(html, /T1136 Create Account/);
    assert.equal(incident(stateWith([account]), account.key, NOW).level, 'Medium');
  });

  it('a coach account named with attack text is more serious', () => {
    const account = warning('account-a1', { title: 'A new coach account was made: DROP TABLE user;', from: undefined });
    const typed = warning('attack-account_name-a1', { title: 'Someone typed a database command into an account name', from: undefined });
    assert.equal(incident(stateWith([account, typed]), account.key, NOW).level, 'High');
  });
});
