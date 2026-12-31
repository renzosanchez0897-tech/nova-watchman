-- Everything the watchman looks at, as one JSON object. It only reads.
-- watch.mjs fills in {{account}} and {{since}} after checking that they are an id and a time.
select jsonb_build_object(
    'checked_at', now(),
    'sign_ins', coalesce((
      select jsonb_agg(to_jsonb(x) order by x.at desc) from (
        select s.id, s.created_at as at, coalesce(p.display_name, 'Coach') as person, m.role = 'owner' as mine,
          s.device, s.place, s.new_device,
          exists (select 1 from auth.sessions a where a.id = s.session_id) as still_open
        from public.coach_sign_ins s
        join public.memberships m on m.user_id = s.user_id and m.account_id = '{{account}}' and m.status = 'active'
        left join public.profiles p on p.user_id = s.user_id
        where s.created_at > '{{since}}'
        order by s.created_at desc
        limit 50
      ) x), '[]'::jsonb),

    -- Open sign-ins the app never noted, so they did not come through its sign-in form. Two minutes are left for the note.
    -- A session older than the membership belongs to someone who was still joining.
    'unknown_sessions', coalesce((
      select jsonb_agg(to_jsonb(x) order by x.at desc) from (
        select a.id, a.created_at as at, coalesce(p.display_name, 'Coach') as person, m.role = 'owner' as mine
        from auth.sessions a
        join public.memberships m on m.user_id = a.user_id and m.account_id = '{{account}}' and m.status = 'active'
        left join public.profiles p on p.user_id = a.user_id
        where a.created_at > '{{since}}'
          and a.created_at > m.created_at
          and a.created_at < now() - interval '2 minutes'
          and not exists (select 1 from public.coach_sign_ins s where s.session_id = a.id)
        order by a.created_at desc
        limit 50
      ) x), '[]'::jsonb),

    'wrong_email', coalesce((
      select jsonb_agg(to_jsonb(x) order by x.at desc) from (
        select c.id as client_id, c.name as client, u.email, count(*)::int as tries, max(j.attempted_at) as at
        from public.join_attempts j
        join public.clients c on c.id = j.client_id
        join auth.users u on u.id = j.user_id
        where c.account_id = '{{account}}' and not j.succeeded and j.attempted_at > '{{since}}'
        group by c.id, c.name, u.id, u.email
        order by max(j.attempted_at) desc
        limit 50
      ) x), '[]'::jsonb),

    -- A wrong code belongs to no client, so nobody can say whose account it was meant for. Only the number is shown.
    'wrong_codes', (
      select jsonb_build_object('tries', count(*)::int, 'last_at', max(j.attempted_at))
      from public.join_attempts j
      where j.client_id is null and not j.succeeded and j.attempted_at > greatest('{{since}}'::timestamptz, now() - interval '7 days')),

    'activity', coalesce((
      select jsonb_agg(to_jsonb(x) order by x.at desc) from (
        select e.id, e.created_at as at, e.action, p.display_name as person, e.actor_user_id as person_id,
          exists (select 1 from public.memberships m where m.user_id = e.actor_user_id and m.account_id = '{{account}}' and m.role = 'owner') as mine,
          exists (select 1 from public.clients k where k.user_id = e.actor_user_id and k.account_id = '{{account}}') as by_client,
          e.subject_id as client_id, c.name as client
        from public.audit_events e
        left join public.profiles p on p.user_id = e.actor_user_id
        left join public.clients c on c.id = e.subject_id and c.account_id = '{{account}}'
        where e.account_id = '{{account}}' and e.action in ('client_export', 'client_delete') and e.created_at > '{{since}}'
        order by e.created_at desc
        limit 100
      ) x), '[]'::jsonb),

    -- Coach accounts made since the watch began, other than yours. New accounts are only made through an invite now, or by you.
    'new_accounts', coalesce((
      select jsonb_agg(to_jsonb(x) order by x.at desc) from (
        select a.id, a.created_at as at, left(a.name, 120) as name, u.email
        from public.accounts a
        left join public.memberships m on m.account_id = a.id and m.role = 'owner'
        left join auth.users u on u.id = m.user_id
        where a.id <> '{{account}}' and a.created_at > '{{since}}'
        order by a.created_at desc
        limit 50
      ) x), '[]'::jsonb),

    -- Text typed to see if the app can be broken: database commands, script tags, template, path and shell tricks. rules.mjs
    -- says which kind it is, and its tests use the same examples. Names and sign-up emails of every account, and your clients'
    -- names, emails and messages.
    'attack_text', coalesce((
      select jsonb_agg(to_jsonb(x) order by x.at desc) from (
        select t.field, t.id, t.at, left(t.text, 160) as text, t.client_id
        from (
          select 'account name' as field, a.id::text as id, a.created_at as at, a.name as text, null::uuid as client_id from public.accounts a
          union all
          select 'profile name', p.user_id::text, p.created_at, p.display_name, null from public.profiles p
          union all
          select 'sign-up email', u.id::text, u.created_at, u.email, null from auth.users u
          union all
          select 'client name', c.id::text, c.created_at, c.name, c.id from public.clients c where c.account_id = '{{account}}'
          union all
          select 'client email', c.id::text, c.created_at, c.contact_email, c.id from public.clients c where c.account_id = '{{account}}'
          union all
          select 'message', m.id::text, m.created_at, m.body, v.client_id
          from public.messages m join public.conversations v on v.id = m.conversation_id
          where m.account_id = '{{account}}' and m.body is not null
        ) t
        where t.at > '{{since}}' and t.text ~* '(drop|truncate|alter)\s+table|union(\s+all)?\s+select|insert\s+into\s+\w+\s*(\(|values)|delete\s+from\s+\w+\s*(;|where)|''\s*or\s*''?\d+''?\s*=\s*''?\d|\sor\s+1\s*=\s*1|;\s*--|pg_sleep|sleep\s*\(\s*\d|waitfor\s+delay|information_schema|<\s*/?\s*script|<[^>]*\son\w+\s*=|javascript\s*:|<\s*(iframe|svg|img|object|embed)\M|\{\{[^}]*\}\}|\$\{[^}]*\}|<%|\.\./|\.\.\\|%2e%2e|/etc/passwd|\$\(|\|\s*(sh|bash)\M'
        order by t.at desc
        limit 50
      ) x), '[]'::jsonb),

    'requests', coalesce((
      select jsonb_agg(to_jsonb(x) order by x.at) from (
        select r.id, r.created_at as at, r.kind, r.details, c.id as client_id, c.name as client
        from public.privacy_requests r
        join public.clients c on c.id = r.client_id
        where r.account_id = '{{account}}' and r.status = 'open'
        order by r.created_at
        limit 100
      ) x), '[]'::jsonb)
  ) as overview
