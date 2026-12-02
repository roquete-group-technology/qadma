-- Replace the ten-minute devotional reserve job with three at-most-once turns.
-- The app continues reading published devotionals normally. No WhatsApp or push sends.
do $guard$
begin
  if current_setting('cron.timezone') not in ('GMT','UTC','Etc/UTC')
     or not exists (
       select 1 from cron.job where jobname = 'qadma-devotional-replenish'
        and schedule = '*/10 * * * *'
        and command = 'select private.devotional_check_reserve(); select private.dispatch_devotional_worker();'
     ) then raise exception 'Unexpected devotional scheduling configuration'; end if;
end
$guard$;

create table private.devotional_scheduled_turns (
  local_date date not null,
  turn text not null check (turn in ('manha','tarde','noite')),
  started_at timestamptz not null default clock_timestamp(),
  request_id bigint,
  primary key (local_date, turn)
);
alter table private.devotional_scheduled_turns enable row level security;
revoke all on table private.devotional_scheduled_turns from public, anon, authenticated, service_role;

create function private.devotional_scheduled_turn(p_now timestamptz)
returns text language sql stable set search_path = '' as $fn$
  select case date_trunc('minute', p_now at time zone 'America/Sao_Paulo')::time
    when time '06:00' then 'manha'
    when time '12:00' then 'tarde'
    when time '18:00' then 'noite'
    else null end;
$fn$;
revoke all on function private.devotional_scheduled_turn(timestamptz) from public, anon, authenticated, service_role;

create function private.devotional_claim_scheduled_turn(p_now timestamptz)
returns text language sql volatile set search_path = '' as $fn$
  insert into private.devotional_scheduled_turns(local_date,turn)
  select (p_now at time zone 'America/Sao_Paulo')::date, mapped.turn
  from (select private.devotional_scheduled_turn(p_now) as turn) mapped
  where mapped.turn is not null
  on conflict (local_date,turn) do nothing
  returning turn;
$fn$;
revoke all on function private.devotional_claim_scheduled_turn(timestamptz) from public, anon, authenticated, service_role;

create function private.run_devotional_scheduled_turn()
returns bigint language plpgsql set search_path = '' as $fn$
declare
  v_now timestamptz := clock_timestamp();
  v_turn text;
  v_request_id bigint;
begin
  v_turn := private.devotional_claim_scheduled_turn(v_now);
  if v_turn is null then return null; end if;
  perform private.devotional_check_reserve();
  v_request_id := private.dispatch_devotional_worker();
  update private.devotional_scheduled_turns
     set request_id = v_request_id
   where local_date = (v_now at time zone 'America/Sao_Paulo')::date and turn = v_turn;
  return v_request_id;
end
$fn$;
revoke all on function private.run_devotional_scheduled_turn() from public, anon, authenticated, service_role;

-- With only three generation attempts a day, primary entries outrank alternatives.
CREATE OR REPLACE FUNCTION public.devotional_claim()
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare j public.devotional_generation_jobs; today date := (now() at time zone 'America/Sao_Paulo')::date;
begin
 insert into public.devotional_generation_jobs(date,period,slot)
 select d::date,p,s from generate_series(today,today+14,interval '1 day') d cross join unnest(array['manha','tarde','noite']) p cross join generate_series(0,1) s
 where not exists(select 1 from public.devotional_entries e where e.date=d::date and e.period=p and e.slot=s)
 on conflict do nothing;
 select * into j from public.devotional_generation_jobs q
 where q.date>=today and q.date<=today+14 and q.finished_at is null and q.next_attempt<=now()
 and (q.leased_until is null or q.leased_until<now())
 and not exists(select 1 from public.devotional_entries e where e.date=q.date and e.period=q.period and e.slot=q.slot)
 order by q.slot,q.date,case q.period when 'manha' then 0 when 'tarde' then 1 else 2 end
 for update skip locked limit 1;
 if not found then return null; end if;
 update public.devotional_generation_jobs set lease=gen_random_uuid(),leased_until=now()+interval '10 minutes', attempts=attempts+1
 where date=j.date and period=j.period and slot=j.slot returning * into j;
 return to_jsonb(j);
end$function$;

-- Regression check: three accepted times, duplicate ignored, other time ignored,
-- and next day's same turn accepted. Roll back fixture rows; never call the worker.
do $test$
begin
  begin
    if private.devotional_claim_scheduled_turn('2099-07-01 09:00:00+00') is distinct from 'manha' then
      raise exception 'Devotional schedule verification failed: case 1';
    end if;
    if private.devotional_claim_scheduled_turn('2099-07-01 09:00:20+00') is not null then
      raise exception 'Devotional schedule verification failed: case 2';
    end if;
    if private.devotional_claim_scheduled_turn('2099-07-01 09:10:00+00') is not null then
      raise exception 'Devotional schedule verification failed: case 3';
    end if;
    if private.devotional_claim_scheduled_turn('2099-07-01 15:00:00+00') is distinct from 'tarde' then
      raise exception 'Devotional schedule verification failed: case 4';
    end if;
    if private.devotional_claim_scheduled_turn('2099-07-01 21:00:00+00') is distinct from 'noite' then
      raise exception 'Devotional schedule verification failed: case 5';
    end if;
    if private.devotional_claim_scheduled_turn('2099-07-02 09:00:00+00') is distinct from 'manha' then
      raise exception 'Devotional schedule verification failed: case 6';
    end if;
    raise exception using errcode = 'ZX001', message = 'Roll back disposable test rows';
  exception when sqlstate 'ZX001' then null;
  end;
end
$test$;

-- pg_cron is UTC; 09/15/21 UTC correspond to 06/12/18 in Caxias do Sul.
select cron.alter_job(
  (select jobid from cron.job where jobname = 'qadma-devotional-replenish'),
  schedule => '0 9,15,21 * * *',
  command => 'select private.run_devotional_scheduled_turn();',
  active => true
);
