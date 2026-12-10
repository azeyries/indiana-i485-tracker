-- Migration 003: ZIP optional. Accepts blank, 3 or 5 digits, ZIP+4; rejects only a non-Indiana ZIP. Safe to re-run.
create or replace function public._case_row(p jsonb) returns public.cases language plpgsql as $$
declare r public.cases; z text := regexp_replace(coalesce(p->>'zip3',''), '[^0-9]', '', 'g');
begin
  -- ZIP is optional (not stored). Only reject a ZIP that is clearly outside Indiana.
  if length(z) >= 3 and left(z,3)::int not between 460 and 479 then raise exception 'This tracker is for Indiana (ZIP codes starting 460-479). Leave ZIP blank if you prefer.'; end if;
  if coalesce(p->>'fo','') not in ('IND_NOTICE','IND_LIVE') then raise exception 'This tracker only covers the Indianapolis Field Office.'; end if;
  r.fo := p->>'fo';
  r.cat := p->>'cat'; r.chg := p->>'chg'; r.pfx := nullif(p->>'pfx','');
  r.pd := (p->>'pd')::date; r.filed := (p->>'filed')::date; r.receipt := (p->>'receipt')::date;
  r.bio := (p->>'bio')::date; r.ead := (p->>'ead')::date; r.ap := (p->>'ap')::date;
  r.notice := (p->>'notice')::date; r.interview := (p->>'interview')::date;
  r.approved := (p->>'approved')::date; r.card := (p->>'card')::date;
  r.rfe_date := (p->>'rfe_date')::date; r.rfe_resp := (p->>'rfe_resp')::date; r.active := (p->>'active')::date;
  r.ead_f := coalesce((p->>'ead_f')::boolean, true); r.ap_f := coalesce((p->>'ap_f')::boolean, true);
  r.rfe := coalesce((p->>'rfe')::boolean, false) or r.rfe_date is not null or r.rfe_resp is not null;
  r.waived := coalesce((p->>'waived')::boolean, false);
  if greatest(r.pd, r.filed, r.receipt, r.bio, r.ead, r.ap, r.notice, r.approved, r.card, r.rfe_date, r.rfe_resp, r.active) > current_date + 1 then
    raise exception 'Dates cannot be in the future (except a scheduled interview).';
  end if;
  if r.interview > current_date + 400 then raise exception 'Interview date is too far in the future.'; end if;
  return r;
end $$;
revoke all on function public._case_row(jsonb) from public, anon, authenticated;
