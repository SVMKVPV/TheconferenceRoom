-- Rollback for 20261130_screen_share_signaling.sql.
-- Removes only the screen-share objects. Chat, rooms, members, messages and files are untouched.
begin;
drop function if exists public.conference_room_rtc(text, text, jsonb);
drop function if exists public.cr_rtc_cleanup(int);
drop function if exists public.cr_rtc_valid_signal(jsonb);
drop function if exists public.cr_rtc_take(text, text, int);
drop table if exists public.cr_rtc_quota;
drop table if exists public.cr_rtc_signals;
drop table if exists public.cr_rtc_peers;
commit;
