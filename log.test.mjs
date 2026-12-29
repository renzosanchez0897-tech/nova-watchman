import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { EVENTS, logRows } from './log.mjs';
import { emptyState } from './rules.mjs';

// The one list of everything. Addresses are from the ranges kept for examples.

const T = (minute, second = 0) => new Date(Date.UTC(2026, 11, 23, 12, minute, second)).toISOString();
const HOME = '203.0.113.7';
const OTHER = '198.51.100.20';
const event = (id, at, kind, more = {}) => ({ [id]: { id, at, kind, email: 'renzo@example.test', from: [HOME], direct: false, ...more } });
const item = (key, at, title, more = {}) => ({ [key]: { key, at, title, detail: null, ...more } });
const page = (at, ip, pages) => ({ [`${at} ${ip}`]: { at, minutes: 5, ip, pages } });
const state = (part) => ({ ...emptyState(T(0)), addresses: { [HOME]: { country: 'US', network: 'Example Cable', devices: ['Mac'], first: T(0), last: T(0) } }, ...part });

describe('the log', () => {
  it('puts sign-ins, warnings, client actions and visits in one list, newest first', () => {
    const rows = logRows(state({
      events: { ...event('a', T(1), 'wrong'), ...event('b', T(30), 'in') },
      items: { ...item('failed-a', T(2), `5 failed sign-ins from ${HOME}`, { from: [HOME] }), ...item('38aa1be5', T(40), 'You deleted a client'), ...item('8dfd1828', T(41), "You exported Ana's data"), ...item('request-1', T(42), 'Ana asked for their account to be deleted') },
      pages: page(T(20), OTHER, { '/': 1 }),
    }));
    assert.deepEqual(rows.map((r) => r.type), ['request', 'export', 'delete', 'in', 'visit', 'warning', 'wrong']);
    assert.ok(rows.every((r) => r.type in EVENTS && r.at && Array.isArray(r.from) && r.where.length === r.from.length));
    assert.match(rows.at(-1).what, /already has a login/);
    assert.deepEqual([rows.at(-1).from, rows.at(-1).who, rows.at(-1).where], [[HOME], 'renzo@example.test', ['Example Cable, United States, Mac']]);
  });

  it('shows a coach sign-in once, with its address and its device', () => {
    const rows = logRows(state({ events: event('a', T(5), 'in'), items: item('sign-in-1', T(5, 3), 'You signed in: Chrome on Mac') }));
    assert.deepEqual(rows.map((r) => [r.type, r.from, r.what]), [['in', [HOME], 'You signed in: Chrome on Mac']]);
  });

  it('keeps a coach sign-in that is not in the sign-in log', () => {
    const rows = logRows(state({ items: item('sign-in-1', T(5), 'You signed in: Chrome on Mac') }));
    assert.deepEqual(rows.map((r) => [r.type, r.from]), [['in', []]]);
  });

  it('joins pages opened close together into one visit, and says who it probably was', () => {
    const rows = logRows(state({
      events: event('a', T(0), 'in'),
      pages: { ...page(T(10), HOME, { '/coach': 3, '/sign-in': 1 }), ...page(T(20), HOME, { '/coach': 2 }), ...page(T(50), HOME, { '/': 1 }), ...page(T(20), OTHER, { '/.env': 1 }) },
    })).filter((r) => r.type === 'visit');
    assert.deepEqual(rows.map((r) => [r.at, r.from[0], r.who, r.what]), [
      [T(50), HOME, 'probably renzo@example.test', '1 request: /'],
      [T(20), OTHER, '', '1 request: /.env'],
      [T(10), HOME, 'probably renzo@example.test', '6 requests: /coach, /sign-in'],
    ]);
  });

  it('shows six pages of a long visit and counts the rest', () => {
    const [row] = logRows(state({ pages: page(T(1), HOME, Object.fromEntries(Array.from({ length: 9 }, (_, i) => [`/p${i}`, 9 - i]))) }));
    assert.equal(row.what, '45 requests: /p0, /p1, /p2, /p3, /p4, /p5 and 3 more pages');
  });

  it('finds the address in older warnings, but never in text that people typed', () => {
    const rows = logRows(state({ items: { ...item(`probe-${OTHER}-2026-12-23`, T(1), `${OTHER} looked for weak spots`), ...item('email-1-x', T(2), `${OTHER} 's join code was tried with a different email`) } }));
    assert.deepEqual(rows.map((r) => [r.type, r.from]), [['code', []], ['warning', [OTHER]]]);
  });
});
