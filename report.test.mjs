import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { incidentFile } from './incidents.mjs';
import { reportHtml } from './report.mjs';
import { emptyState, merge } from './rules.mjs';
import { addTraffic } from './traffic.mjs';

// The report page. Everything on it that other people typed must stay text.

const T = (minute, hour = 12) => new Date(Date.UTC(2026, 11, 23, hour, minute)).toISOString();
const CLIENT = '4dbd576c-f07f-4b84-8ba1-23058520b18d';
const quiet = { checked_at: T(59), sign_ins: [], unknown_sessions: [], wrong_email: [], wrong_codes: { tries: 0, last_at: null }, activity: [], requests: [] };
const signIn = { id: 's1', at: T(10), person: 'Renzo', mine: true, device: 'Chrome on Mac', place: 'Miami, United States', new_device: true, still_open: true };
const exported = { id: 'e1', at: T(10), action: 'client_export', person: 'Renzo', person_id: 'u1', mine: true, by_client: false, client_id: CLIENT, client: 'Sam' };
const request = { id: 'r1', at: T(1), kind: 'deletion', details: null, client_id: CLIENT, client: 'Ana' };
const after = (state, part, now = T(0, 13)) => merge(state, { ...quiet, ...part }, now);

const HOME = '203.0.113.7';
const seen = { at: T(0), minutes: 60, ip: HOME, count: 12, country: 'US', network: 'Example Cable', agent: 'Mozilla/5.0 (iPhone)' };
const log = { id: 'l1', timestamp: T(5).replace('Z', ''), path: '/token', status: '400', error_code: 'invalid_credentials', action: '', email: 'client@example.test', remote: '192.0.2.9' };
const traffic = { auth: [log], visits: { from: T(0, 11), rows: [{ at: T(5), minutes: 1, ip: HOME, count: 1 }] }, visitors: [seen], coach: [], probes: [] };

describe('the report', () => {
  const nasty = '<img src=x onerror=alert(1)>"\'&';

  it('shows names and emails as text, never as page code', () => {
    const state = after(emptyState(T(0)), {
      wrong_email: [{ client_id: CLIENT, client: nasty, email: `${nasty}@example.test`, tries: 1, at: T(5) }],
      requests: [{ ...request, client: nasty, details: nasty }],
    });
    const html = reportHtml(state, T(0, 13));
    assert.ok(!html.includes('<img'));
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;&quot;&#39;&amp;'));
    assert.match(html, /default-src 'none'/);
  });

  it('only links to a real client id', () => {
    const state = after(emptyState(T(0)), { requests: [{ ...request, client_id: 'x" onclick="y' }] });
    assert.ok(!reportHtml(state, T(0, 13)).includes('onclick'));
  });

  it('says plainly when the last check failed', () => {
    const state = { ...after(emptyState(T(0)), {}, T(0, 13)), error: 'offline' };
    assert.match(reportHtml(state, T(30, 13)), /Could not check everything/);
    assert.ok(!reportHtml({ ...state, error: null }, T(30, 13)).includes('Could not check'));
  });

  it('shows what is new, what waits for an answer, and the rest', () => {
    const state = after(emptyState(T(0)), { sign_ins: [signIn], requests: [request], activity: [exported] });
    const html = reportHtml(state, T(0, 13));
    const order = ['New since you last looked', 'Clients waiting for an answer', 'Logs', 'Internet addresses'].map((title) => html.indexOf(`<h2>${title}`));
    assert.ok(order.every((place, i) => place > 0 && (i === 0 || place > order[i - 1])), String(order));
  });

  it('links each security warning to its incident report, and not a privacy request', () => {
    const state = after(emptyState(T(0)), { sign_ins: [signIn], requests: [request] });
    const html = reportHtml(state, T(0, 13));
    assert.match(html, new RegExp(`href="incidents/${incidentFile('sign-in-s1')}">Incident report<`));
    assert.doesNotMatch(html, new RegExp(incidentFile('request-r1')));
    assert.match(html, /href="incidents\/index\.html">Incident reports</);
  });

  it('lists each sign-in and each address, with network, country and device', () => {
    const html = reportHtml(addTraffic(emptyState(T(0, 11)), traffic, T(30)), T(30));
    const text = html.replace(/<style>[^]*<\/style>/, '').replace(/<[^>]+>/g, '|').replace(/(\|\s*)+/g, '|');
    assert.match(text, /\|Wrong password\|Dec 23, 2026, [^|]+\|203\.0\.113\.7\|client@example\.test\|Tried to join with a code\. [^|]+\|Example Cable, United States, iPhone\|/);
    assert.match(text, /\|203\.0\.113\.7\|1 failed sign-in\|Example Cable\|United States\|iPhone\|12\|/);
  });

  it('keeps what a visitor or a network calls itself as text', () => {
    const bad = { ...seen, network: nasty, country: nasty, agent: nasty };
    const html = reportHtml(addTraffic(emptyState(T(0, 11)), { ...traffic, auth: [{ ...log, email: nasty }], visitors: [bad] }, T(30)), T(30));
    assert.ok(!html.includes('<img'));
    assert.ok(html.includes('&lt;img'));
  });

  it('works before the first look at the addresses', () => {
    assert.match(reportHtml(after(emptyState(T(0)), {}), T(0, 13)), /<tr id="none"><td colspan="6">No logs here/);
  });

  it('runs only its own code, whatever names and emails say', () => {
    const html = reportHtml(after(emptyState(T(0)), { requests: [{ ...request, client: '</script><script>alert(1)</script>' }] }), T(0, 13));
    const scripts = [...html.matchAll(/<script>([^]*?)<\/script>/g)].map((m) => m[1]);
    assert.equal(scripts.length, 1);
    assert.ok(html.includes(`script-src 'sha256-${createHash('sha256').update(scripts[0]).digest('base64')}'"`));
    assert.ok(!/\son\w+=/.test(html.replace(scripts[0], '')));
  });
});
