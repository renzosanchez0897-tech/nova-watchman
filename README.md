# NOVA Watchman

A private tool on the owner's Mac. It looks at the live coaching app while the Mac is on: at the sign-ins every 5 minutes, and at everything every 15. It shows a Mac notification when something needs a look, and a window that stays open until you answer it when a sign-in looks strange. It only reads: it cannot change the live app.

It watches NOVA, the coaching platform: its Supabase sign-in log, its database and Vercel's visitor counts.

> The screenshots are from reports made with made-up data: invented names, `example.test` emails and internet addresses from the ranges kept for examples. The real reports and what the tool remembers stay in `~/NOVA-watchman` and are never in this repository.

![The report: what needs a look](screenshots/report.jpg)

![The Logs table](screenshots/logs.jpg)

## Setup

What it needs on the Mac:

- **Node.js** at `/usr/local/bin/node`, and the **Supabase CLI** and **Vercel CLI** at `/usr/local/bin`, each signed in.
- **This folder inside the NOVA checkout**, as `watchman/`. It asks the live database through the Supabase project that the folder above it is linked to.

Then:

```bash
bash watchman/install.sh          # installs "NOVA Watchman" in ~/Applications and the launchd job com.nova.watchman
bash watchman/install.sh remove   # removes both; ~/NOVA-watchman stays
cd watchman && node --test        # the tests
```

The launchd job runs `watch.mjs check` every 5 minutes and when you sign in to the Mac. Errors go to `~/NOVA-watchman/errors.txt`.

## What the report shows

- **Four numbers** at the top: what needs a look, sign-ins, failed sign-ins and internet addresses in the last 24 hours.
- **New since you last looked**: each warning, with the address, network, country and device when it knows them.
- **Clients waiting for an answer**: privacy requests, such as asking for an account to be deleted.
- **Logs**: everything of the last 30 days, with search, an event and date filter, and a CSV download.
- **Internet addresses, last 24 hours**, and what to do when something was not you or a client.
- **Incident reports**: each security warning links to its own report.

## Incident reports

Each security warning gets its own report page in `~/NOVA-watchman/incidents`, with a list of all of them in `index.html`. While the same attack goes on, the same report is brought up to date instead of a new one being made. Privacy requests are not attacks, so they have none. A report has:

1. **Summary**: what happened, the level (Low, Medium, High or Critical) and whether it is still going. A warning from a network of rented servers or VPNs is one level more serious.
2. **When**: when it started and stopped, in this Mac's time and in UTC, and a timeline of the sign-ins and pages around it.
3. **Who and where**: each internet address, with its network, country, device and its last 30 days.
4. **How it reached the app**: always HTTPS on port 443, to the app on Vercel or to the Supabase sign-in service, and the pages asked for. The watchman cannot see tries on the database ports (5432 and 6543), which need the database password.
5. **Analysis**: the rule, its [MITRE ATT&CK](https://attack.mitre.org/) technique, what they were after, and whether it worked.
6. **Do now**: the steps that stop it, such as blocking the address in the Vercel Firewall. They are for you to take, or for Claude with your yes. The watchman itself still only reads.
7. **Protect the app more**: what makes the app harder to attack next time.
8. **Evidence**: the lines of the log it used.
9. **The rules**: all of them, with the one that fired marked.

The window has an **Open the report** button for the most serious warning that waits for a look. The pages run no code, and everything other people typed is shown as text.

![The list of incident reports, with the level of each](screenshots/incidents.jpg)

![An incident report: summary, level and timeline](screenshots/incident.jpg)

![How it reached the app, the MITRE ATT&CK analysis, what to do now and how to protect the app more](screenshots/incident-analysis.jpg)

![The weak spots an address looked for, and its network](screenshots/weak-spots.jpg)

![Attack text typed into a message, shown as text](screenshots/attack-text.jpg)

These come from a made-up afternoon run through the real rules: an address on a server network looks for weak spots with an attack tool, guesses passwords 12 times and gets blocked by the firewall, and someone makes a coach account with a database command in its name. The same rules were also tested on the live app with a few harmless requests: a `/.env` and a `/wp-login.php`, and a visit that said it was sqlmap. The next check, 8 seconds later, warned about both, and each got its report.

## What it warns about

| Rule | What it watches | MITRE ATT&CK |
| --- | --- | --- |
| Password guessing | **3 or more failed sign-ins from one address**, each within an hour of the one before, with the address, network, country and device (window). It says so again at 5, 10, 20, 50 and 100, and when someone then got in from there, which is urgent from 5 on | T1110.001 |
| Password spraying | many failed sign-ins from many addresses | T1110.003 |
| Sign-in without the NOVA page | a sign-in try that skipped the app's sign-in page | T1110 |
| Checking which emails have a login | 5 or more Forgot password emails, or 3 or more new logins, from one address within an hour | T1589.002 |
| Sign-in outside the app | a coach sign-in that did not come through the app's sign-in page | T1078 |
| New country, new network | a sign-in from a new country, and coach pages asked for from a new network | T1078 |
| Looking for weak spots | pages that only break-in programs ask for: settings files, WordPress and PHP pages, admin pages, backups. NOVA has none of them | T1595.003 |
| Flood of requests | an address that asks for far more than a person can | T1499.002 |
| Attack tools and scanners | a visitor that says it is an attack tool (sqlmap, nikto, nuclei and others) or an internet scanner, and scripts such as curl when they ask for a lot or come from a server network. Search engines that Vercel checked are left out | T1595.002 |
| Sign-in page from a server network | a sign-in page opened from rented servers or a VPN | T1090 |
| Stopped by the firewall | an address the Vercel Firewall blocked or slowed down, or challenged 100 times in a day. A few challenges are normal | T1595 |
| Join code problems | a client's join code tried with a different email, and many wrong codes | T1110 |
| Exports | exports by another coach, or many clients exported within an hour | T1213 |
| Client deleted | deleted clients | T1485 |
| Coach account made | a new coach account other than yours. Accounts are only made through an invite now, or by you | T1136 |
| Attack text typed in | database commands, script tags, template, path or shell tricks typed into a name, an email or a message | T1190 |
| New device | a coach sign-in on a new device | T1078 |

It also shows clients' privacy requests, such as asking for their account to be deleted. Addresses that you, a coach or a client signed in from are left out of the script and firewall warnings, because Bot Protection and a quick test with curl look the same from there.

Everything urgent also opens the window. A warning usually comes within ten minutes: a sign-in is only looked at three minutes after it happened, because the visitor's address may be reported a little later.

The report has a **Logs** table with everything of the last 30 days: sign-ins, wrong passwords, warnings, exports, deleted clients, and visits. Each line has the event, the date, the internet address, who it was, what happened and where. You can search it, choose an event or dates, click an address to see everything from it, and download it as a CSV file. Below it is a list of every address of the last day.

## What it cannot see

- **Whose password was wrong**, unless they were joining with a code. The log does not say.
- **The exact address of a sign-in.** Supabase only sees the app's own server, so the address is who was on the sign-in page at that minute. When two people were there, both are shown.
- **Whether a page was really opened.** NOVA loads some pages ahead, and those are in the visits too. Ids and invite codes are left out of the page names.
- **More than a day back.** Both free plans forget after a day. If the Mac is off for longer, those sign-ins and addresses are missing. Everything from the database is caught up.

## How it works

- `overview.sql` is the one question it asks the live database. Its test is `app/tests/rls/coach-sign-ins.test.ts` in the NOVA repository.
- `rules.mjs` decides what is a warning in the database, and what is new. `traffic.mjs` puts the sign-in log and the visitor addresses together. `log.mjs` makes the one list for the Logs table. `report.mjs` is the page, and `log-page.mjs` the only code that may run on it. `incidents.mjs` has every rule and writes the incident reports. `watch.mjs` asks the questions.
- The sign-in log is Supabase's (`supabase logs`), the addresses are Vercel's (`vercel metrics`). Nothing is sent to any other service.
- What it remembers is in `~/NOVA-watchman`. It holds client names, emails and internet addresses: do not move it to the Desktop or Documents, which sync to iCloud.
- `app.applescript` is the Mac app: the notification, the window and the click on it. Run the install again after changing it.
- Each check also writes the page again, so **Refresh** on an open page shows the newest log. Opening NOVA Watchman checks right away.
- Sign-ins, visits and addresses are forgotten after 30 days, and warnings you have seen after a year.
- It uses this Mac's Supabase and Vercel sign-ins. If one ends, it says so after a day without a check.

## License

No license. All rights reserved.
