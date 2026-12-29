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
