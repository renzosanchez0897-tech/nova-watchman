# NOVA Watchman

A private tool on the owner's Mac. It looks at the live coaching app while the Mac is on: at the sign-ins every 5 minutes, and at everything every 15. It shows a Mac notification when something needs a look, and a window that stays open until you answer it when a sign-in looks strange. It only reads: it cannot change the live app.

It watches [NOVA](https://github.com/renzosanchez0897-tech/nova-coaching-app), the coaching platform: its Supabase sign-in log, its database and Vercel's visitor counts.

> The screenshots are from a report made with made-up data: invented names, `example.test` emails and internet addresses from the ranges kept for examples. The real report and what the tool remembers stay in `~/NOVA-watchman` and are never in this repository.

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

## What it warns about

- **3 or more failed sign-ins from one address**, each within an hour of the one before, with the address, network, country and device (window). It says so again at 5, 10, 20, 50 and 100, and when someone then got in from there, which is urgent from 5 on
- many failed sign-ins from many addresses
- a sign-in try that skipped the app's sign-in page
- a sign-in from a new country, and coach pages asked for from a new network
- an address that looks for weak spots, or asks for far more than a person can
- a coach sign-in on a new device, or one that did not come through the app's sign-in page
- a client's join code tried with a different email, and many wrong codes
- exports by another coach, or many clients exported within an hour
- deleted clients
- clients' privacy requests, such as asking for their account to be deleted

Everything urgent also opens the window. A warning usually comes within ten minutes: a sign-in is only looked at three minutes after it happened, because the visitor's address may be reported a little later.

The report has a **Logs** table with everything of the last 30 days: sign-ins, wrong passwords, warnings, exports, deleted clients, and visits. Each line has the event, the date, the internet address, who it was, what happened and where. You can search it, choose an event or dates, click an address to see everything from it, and download it as a CSV file. Below it is a list of every address of the last day.

## What it cannot see

- **Whose password was wrong**, unless they were joining with a code. The log does not say.
- **The exact address of a sign-in.** Supabase only sees the app's own server, so the address is who was on the sign-in page at that minute. When two people were there, both are shown.
- **Whether a page was really opened.** NOVA loads some pages ahead, and those are in the visits too. Ids and invite codes are left out of the page names.
- **More than a day back.** Both free plans forget after a day. If the Mac is off for longer, those sign-ins and addresses are missing. Everything from the database is caught up.

## How it works

- `overview.sql` is the one question it asks the live database. Its test is `app/tests/rls/coach-sign-ins.test.ts` in the NOVA repository.
- `rules.mjs` decides what is a warning in the database, and what is new. `traffic.mjs` puts the sign-in log and the visitor addresses together. `log.mjs` makes the one list for the Logs table. `report.mjs` is the page, and `log-page.mjs` the only code that may run on it. `watch.mjs` asks the questions.
- The sign-in log is Supabase's (`supabase logs`), the addresses are Vercel's (`vercel metrics`). Nothing is sent to any other service.
- What it remembers is in `~/NOVA-watchman`. It holds client names, emails and internet addresses: do not move it to the Desktop or Documents, which sync to iCloud.
- `app.applescript` is the Mac app: the notification, the window and the click on it. Run the install again after changing it.
- Each check also writes the page again, so **Refresh** on an open page shows the newest log. Opening NOVA Watchman checks right away.
- Sign-ins, visits and addresses are forgotten after 30 days, and warnings you have seen after a year.
- It uses this Mac's Supabase and Vercel sign-ins. If one ends, it says so after a day without a check.

## License

No license. All rights reserved.
