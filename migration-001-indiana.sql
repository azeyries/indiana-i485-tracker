-- Migration 001: Indianapolis-only checks. Safe to run once on an existing database.
alter table public.cases add column if not exists fo text not null default 'IND_LIVE' check (fo in ('IND_NOTICE','IND_LIVE'));

create or replace view public.cases_public as
  select id, cat, chg, pfx, pd, filed, receipt, bio, ead, ap, notice, interview, approved, card, ead_f, ap_f, rfe, waived, updated_at, fo
  from public.cases where not hidden;
grant select on public.cases_public to anon, authenticated;

create or replace function public._case_row(p jsonb) returns public.cases language plpgsql as $$
declare r public.cases; z int;
begin
  if coalesce(p->>'zip3','') !~ '^[0-9]{3}$' then raise exception 'This tracker is for Indiana residents (ZIP codes starting 460-479).'; end if;
  z := (p->>'zip3')::int;
  if z < 460 or z > 479 then raise exception 'This tracker is for Indiana residents (ZIP codes starting 460-479).'; end if;
  if coalesce(p->>'fo','') not in ('IND_NOTICE','IND_LIVE') then raise exception 'This tracker only covers the Indianapolis Field Office.'; end if;
  r.fo := p->>'fo';
  r.cat := p->>'cat'; r.chg := p->>'chg'; r.pfx := nullif(p->>'pfx','');
  r.pd := (p->>'pd')::date; r.filed := (p->>'filed')::date; r.receipt := (p->>'receipt')::date;
  r.bio := (p->>'bio')::date; r.ead := (p->>'ead')::date; r.ap := (p->>'ap')::date;
  r.notice := (p->>'notice')::date; r.interview := (p->>'interview')::date;
  r.approved := (p->>'approved')::date; r.card := (p->>'card')::date;
  r.ead_f := coalesce((p->>'ead_f')::boolean, true); r.ap_f := coalesce((p->>'ap_f')::boolean, true);
  r.rfe := coalesce((p->>'rfe')::boolean, false); r.waived := coalesce((p->>'waived')::boolean, false);
  if greatest(r.pd, r.filed, r.bio, r.ead, r.ap, r.notice, r.interview, r.approved, r.card) > current_date + 1 then
    raise exception 'Dates cannot be in the future.';
  end if;
  return r;
end $$;
revoke all on function public._case_row(jsonb) from public, anon, authenticated;

create or replace function public.submit_case(p jsonb) returns table(case_id uuid, edit_token text)
language plpgsql security definer set search_path = public, extensions as $$
declare t text := encode(gen_random_bytes(24), 'hex'); r public.cases;
begin
  if (select count(*) from public.cases c where c.created_at > now() - interval '1 minute') >= 20 then
    raise exception 'Too many submissions right now. Please try again in a minute.';
  end if;
  if (select count(*) from public.cases) >= 20000 then raise exception 'The tracker is full.'; end if;
  r := public._case_row(p);
  insert into public.cases (token_hash, fo, cat, chg, pfx, pd, filed, receipt, bio, ead, ap, notice, interview, approved, card, ead_f, ap_f, rfe, waived)
  values (encode(digest(t, 'sha256'), 'hex'), r.fo, r.cat, r.chg, r.pfx, r.pd, r.filed, r.receipt, r.bio, r.ead, r.ap, r.notice, r.interview, r.approved, r.card, r.ead_f, r.ap_f, r.rfe, r.waived)
  returning cases.id into case_id;
  edit_token := t; return next;
end $$;

create or replace function public.update_case(p_id uuid, p_token text, p jsonb) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare r public.cases := public._case_row(p);
begin
  update public.cases c set fo=r.fo, cat=r.cat, chg=r.chg, pfx=r.pfx, pd=r.pd, filed=r.filed, receipt=r.receipt, bio=r.bio, ead=r.ead, ap=r.ap,
    notice=r.notice, interview=r.interview, approved=r.approved, card=r.card, ead_f=r.ead_f, ap_f=r.ap_f, rfe=r.rfe, waived=r.waived, updated_at=now()
  where c.id = p_id and c.token_hash = encode(digest(p_token, 'sha256'), 'hex');
  if not found then raise exception 'Edit link not recognised.'; end if;
end $$;

-- get_my_case returns setof cases_public, whose columns changed: recreate it
drop function if exists public.get_my_case(uuid, text);
create function public.get_my_case(p_id uuid, p_token text) returns setof public.cases_public
language sql security definer set search_path = public, extensions as $$
  select v.* from public.cases_public v join public.cases c on c.id = v.id
  where c.id = p_id and c.token_hash = encode(digest(p_token, 'sha256'), 'hex');
$$;
grant execute on function public.get_my_case(uuid, text) to anon, authenticated;
