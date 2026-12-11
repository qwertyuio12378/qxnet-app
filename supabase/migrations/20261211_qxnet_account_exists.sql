-- 登录第一步：判断邮箱是否真实注册（auth.users），不能用人脸表 user_faces 代替。
-- 新注册账号未录入人脸时，qxnet_face_exists 会返回 false，导致“后台有账号但登录提示不存在”。
create or replace function public.qxnet_account_exists(p_email text)
returns boolean
language sql
security definer
set search_path = ''
as $function$
  select exists (
    select 1 from auth.users u
    where lower(u.email) = lower(btrim(p_email))
      and u.deleted_at is null
  );
$function$;

revoke all on function public.qxnet_account_exists(text) from public;
grant execute on function public.qxnet_account_exists(text) to anon, authenticated;
