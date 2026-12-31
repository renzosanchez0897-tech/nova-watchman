import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { attackKind, emptyState, findings, merge, notice, remember, unread } from './rules.mjs';

// What the watchman calls a warning, what it remembers, and when it speaks up. Run: node --test watchman/

const T = (minute, hour = 12) => new Date(Date.UTC(2026, 11, 23, hour, minute)).toISOString();
const CLIENT = '4dbd576c-f07f-4b84-8ba1-23058520b18d';
const quiet = { checked_at: T(59), sign_ins: [], unknown_sessions: [], wrong_email: [], wrong_codes: { tries: 0, last_at: null }, activity: [], requests: [] };
const signIn = { id: 's1', at: T(10), person: 'Renzo', mine: true, device: 'Chrome on Mac', place: 'Miami, United States', new_device: true, still_open: true };
const exported = { id: 'e1', at: T(10), action: 'client_export', person: 'Renzo', person_id: 'u1', mine: true, by_client: false, client_id: CLIENT, client: 'Sam' };
const request = { id: 'r1', at: T(1), kind: 'deletion', details: null, client_id: CLIENT, client: 'Ana' };

const warnings = (part) => findings({ ...quiet, ...part }).filter((f) => f.warning).map((f) => f.title);
const ordinary = (part) => findings({ ...quiet, ...part }).filter((f) => !f.warning).map((f) => f.title);
const after = (state, part, now = T(0, 13)) => merge(state, { ...quiet, ...part }, now);

describe('warnings', () => {
  it('nothing on a quiet day', () => assert.deepEqual(findings(quiet), []));

  it('a coach account that someone made', () => {
    const [found] = findings({ ...quiet, new_accounts: [{ id: 'a1', at: T(5), name: 'Fit Studio', email: 'owner@example.test' }] });
    assert.equal(found.title, 'A new coach account was made: Fit Studio');
    assert.match(found.detail, /^owner@example\.test\. If you did not make it/);
    assert.equal(found.warning, true);
  });

  it('attack text typed into the app, with its kind and the client it came from', () => {
    const [found] = findings({ ...quiet, attack_text: [{ field: 'message', id: 'm1', at: T(5), text: "x' OR 1=1 --", client_id: CLIENT }] });
    assert.equal(found.title, 'Someone typed a database command into a message');
    assert.equal(found.client, CLIENT);
    assert.equal(found.key, 'attack-message-m1');
    assert.deepEqual(warnings({ attack_text: [{ field: 'account name', id: 'a1', at: T(5), text: '<script>alert(1)</script>', client_id: null }] }), ['Someone typed a script into an account name']);
  });
});

// The same examples as the NOVA test of overview.sql, which finds the text: app/tests/rls/coach-sign-ins.test.ts.
describe('which kind of attack text', () => {
  it('names each kind', () => {
    const kinds = {
      'DROP TABLE user;': 'a database command',
      "x' OR 1=1 --": 'a database command',
      "admin' or '1'='1": 'a database command',
      '1 UNION SELECT password FROM users': 'a database command',
      'a; DELETE FROM clients WHERE 1=1': 'a database command',
      "Robert'); DROP TABLE students;--": 'a database command',
      '<script>alert(1)</script>': 'a script',
      '<img src=x onerror=alert(1)>': 'a script',
      '{{7*7}}': 'a template trick',
      '${7*7}': 'a template trick',
      '../../etc/passwd': 'a path trick',
      '$(whoami)': 'a shell command',
    };
    for (const [text, kind] of Object.entries(kinds)) assert.equal(attackKind(text), kind, text);
  });

  it('leaves normal text alone', () => {
    for (const text of ["O'Brien", 'select the meal from the list', 'I will delete from my plan the rice', 'Ana Lopez', 'insert into the app my weight', '<3 see you on Monday', 'cost is 10 or 20', '1 or 2 sets', 'Great job!! :)', null]) {
      assert.equal(attackKind(text), null, text);
    }
  });

  it('a new device, but not a known one', () => {
    assert.deepEqual(warnings({ sign_ins: [signIn] }), ['You signed in on a new device: Chrome on Mac']);
    assert.deepEqual(warnings({ sign_ins: [{ ...signIn, mine: false, person: 'Coach A' }] }), ['Coach A signed in on a new device: Chrome on Mac']);
    assert.deepEqual(ordinary({ sign_ins: [{ ...signIn, new_device: false }] }), ['You signed in: Chrome on Mac']);
  });

  it('shows the internet address of a sign-in once it is known', () => {
    const event = { id: 'log1', at: T(10), kind: 'in', email: 'me@example.test', from: ['203.0.113.7'], direct: false };
    assert.equal(findings({ ...quiet, sign_ins: [signIn] }, [event])[0].detail, 'Miami, United States · 203.0.113.7 · still signed in');
    assert.equal(findings({ ...quiet, sign_ins: [signIn] }, [{ ...event, at: T(12) }, { ...event, kind: 'wrong' }])[0].detail, 'Miami, United States · still signed in');
  });

  it('a sign-in that did not come through the app', () => {
    assert.deepEqual(warnings({ unknown_sessions: [{ id: 'x', at: T(5), person: 'Coach A', mine: false }] }), ["Coach A signed in, but not through the app's sign-in page"]);
  });

  it("a client's code tried with another email", () => {
    const [found] = findings({ ...quiet, wrong_email: [{ client_id: CLIENT, client: 'Ana', email: 'other@example.test', tries: 2, at: T(5) }] });
    assert.equal(found.title, "Ana's join code was tried with a different email");
    assert.match(found.detail, /^other@example\.test, 2 times\. They were not let in\./);
    assert.equal(found.client, CLIENT);
  });

  it('wrong codes only when there are many', () => {
    assert.deepEqual(warnings({ wrong_codes: { tries: 9, last_at: T(5) } }), []);
    assert.deepEqual(warnings({ wrong_codes: { tries: 10, last_at: T(5) } }), ['10 wrong join codes in the last 7 days']);
  });

  it('an export by another coach; not by you, and not by the client', () => {
    assert.deepEqual(warnings({ activity: [{ ...exported, mine: false, person: 'Coach A', person_id: 'u2' }] }), ["Coach A exported Sam's data"]);
    assert.deepEqual(ordinary({ activity: [exported] }), ["You exported Sam's data"]);
    assert.deepEqual(ordinary({ activity: [{ ...exported, mine: false, person: 'Sam', by_client: true }] }), ['Sam exported their own data']);
  });

  it('many clients exported within an hour, even by you', () => {
    const many = (count, gap) => Array.from({ length: count }, (_, i) => ({ ...exported, id: `e${i}`, client_id: `c${i}`, at: new Date(Date.UTC(2026, 11, 23, 12, i * gap)).toISOString() }));
    assert.deepEqual(warnings({ activity: many(5, 2) }), ['You exported 5 clients within an hour']);
    assert.deepEqual(warnings({ activity: many(4, 2) }), []);
    assert.deepEqual(warnings({ activity: many(5, 30) }), []);
    assert.deepEqual(warnings({ activity: many(5, 2).map((a) => ({ ...a, client_id: CLIENT })) }), []);
  });

  it('any deleted client, and any request from a client', () => {
    assert.deepEqual(warnings({ activity: [{ ...exported, action: 'client_delete', client: null }] }), ['You deleted a client']);
    assert.deepEqual(warnings({ requests: [request] }), ['Ana asked for their account to be deleted']);
  });
});

describe('what it remembers', () => {
  it('a sign-in that is closed later stays in the list', () => {
    let state = after(emptyState(T(0)), { unknown_sessions: [{ id: 'x', at: T(5), person: 'Renzo', mine: true }] });
    state = after(state, {});
    assert.equal(unread(state).length, 1);
  });

  it('something found late is still new, even when it happened before you last looked', () => {
    let state = after(emptyState(T(0)), {});
    state = { ...state, openedAt: T(30, 13) };
    state = after(state, { sign_ins: [signIn] }, T(45, 13));
    assert.equal(unread(state).length, 1);
  });

  it('is new once, and new again only when it happens again', () => {
    const wrong = { client_id: CLIENT, client: 'Ana', email: 'other@example.test', tries: 1, at: T(5) };
    let state = after(emptyState(T(0)), { wrong_email: [wrong] });
    for (const item of Object.values(state.items)) item.unread = false;
    state = after(state, { wrong_email: [wrong] });
    assert.equal(unread(state).length, 0);
    state = after(state, { wrong_email: [{ ...wrong, tries: 2, at: T(20) }] });
    assert.equal(unread(state).length, 1);
    assert.match(unread(state)[0].detail, /2 times/);
  });

  it('ordinary activity is never unread', () => {
    assert.equal(unread(after(emptyState(T(0)), { activity: [exported] })).length, 0);
  });
});

describe('when it speaks up', () => {
  it('once for each new thing, then a reminder after a day if you have not looked', () => {
    let state = after(emptyState(T(0)), { sign_ins: [signIn] });
    let said = notice(state, T(0, 13));
    assert.equal(said.text, 'You signed in on a new device: Chrome on Mac');
    state = after(said.state, { sign_ins: [signIn] }, T(15, 13));
    said = notice(state, T(15, 13));
    assert.equal(said.text, null);
    assert.equal(notice(said.state, new Date(Date.parse(T(0, 13)) + 25 * 3_600_000).toISOString()).text, 'Still waiting for a look: 1 thing');
  });

  it('counts them when there are several', () => {
    const state = after(emptyState(T(0)), { sign_ins: [signIn], requests: [request] });
    assert.equal(notice(state, T(0, 13)).text, '2 things need a look');
  });

  it('names the urgent one first', () => {
    const state = after(emptyState(T(0)), { sign_ins: [signIn], requests: [request], unknown_sessions: [{ id: 'x', at: T(5), person: 'Coach A', mine: false }] });
    assert.equal(notice(state, T(0, 13)).text, "Urgent: Coach A signed in, but not through the app's sign-in page. And 2 more.");
  });

  it('a first check that fails waits a day too before it says so', () => {
    const state = { ...emptyState(T(0)), error: 'offline' };
    assert.equal(notice(state, T(1)).text, null);
    assert.match(notice(state, new Date(Date.parse(T(0)) + 25 * 3_600_000).toISOString()).text, /could not check/);
  });

  it('says so when it has not been able to check for a day, and not every time', () => {
    const state = { ...after(emptyState(T(0)), {}, T(0, 13)), lastOkAt: T(0, 13), error: 'offline' };
    const at = (hours) => new Date(Date.parse(T(0, 13)) + hours * 3_600_000).toISOString();
    assert.equal(notice(state, at(2)).text, null);
    const said = notice(state, at(25));
    assert.match(said.text, /could not check the live app for a day/);
    assert.equal(notice(said.state, at(26)).text, null);
    assert.match(notice(said.state, at(50)).text, /could not check/);
  });
});

describe('the window that stays open', () => {
  const strange = (n, more = {}) => ({ key: `failed-${n}`, at: T(n), title: `3 failed sign-ins from 203.0.113.${n}`, detail: 'Example Cable.\nTried as\u2028a@example.test.', warning: true, popup: true, stage: '3', ...more });
  const plain = { key: 'plain', at: T(1), title: 'You deleted a client', warning: true };
  const start = emptyState(T(0));

  it('opens for strange sign-ins, with the address first in the notification', () => {
    const said = notice(remember(start, [plain, strange(7)]), T(10));
    assert.equal(said.text, '3 failed sign-ins from 203.0.113.7. And 1 more.');
    assert.equal(said.popup, '3 failed sign-ins from 203.0.113.7.\nExample Cable. Tried as a@example.test.');
    assert.equal(notice(said.state, T(11)).popup, undefined);
  });

  it('does not open for ordinary warnings, or for the reminder a day later', () => {
    assert.equal(notice(remember(start, [plain]), T(10)).popup, null);
    const said = notice(remember(start, [strange(7)]), T(10));
    const reminder = notice(said.state, new Date(Date.parse(T(10)) + 25 * 3_600_000).toISOString());
    assert.match(reminder.text, /Still waiting/);
    assert.equal(reminder.popup, null);
  });

  it('puts urgent ones first, and shows three at most', () => {
    const { popup } = notice(remember(start, [strange(1), strange(2), strange(3), strange(4), strange(5, { urgent: true })]), T(10));
    assert.match(popup, /^Urgent: 3 failed sign-ins from 203\.0\.113\.5\./);
    assert.equal(popup.split('\n\n').length, 4);
    assert.match(popup, /And 2 more\.$/);
  });

  it('keeps a warning that nobody has seen when the next one comes', () => {
    const said = notice(remember(start, [strange(1)]), T(10));
    const next = remember(said.state, [strange(2)]);
    assert.doesNotMatch(notice(next, T(15)).popup, /203\.0\.113\.1\./);
    assert.match(notice(next, T(15), true).popup, /203\.0\.113\.2\.[^]*203\.0\.113\.1\./);
  });

  it('does not repeat what was already said before there were stages', () => {
    const { stage, ...old } = strange(1);
    const said = notice(remember(start, [old]), T(10));
    assert.equal(notice(remember(said.state, [strange(1)]), T(15)).text, null);
    assert.equal(stage, '3');
  });
});
