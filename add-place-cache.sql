-- 찾은 장소 DB 캐시 테이블.
-- Edge Function(extract-places)이 검색 결과를 쌓아 두고, 같은
-- 검색이 다시 오면 지도 API를 부르지 않기 위한 용도다.
-- 접근은 서비스 롤 키(Edge Function)만 하며, RLS를 켜고
-- 정책을 만들지 않아 일반 사용자 키로는 읽고 쓸 수 없다.
create table if not exists public.place_cache (
  cache_key text primary key,
  candidates jsonb not null,
  created_at timestamptz not null default now()
);

alter table public.place_cache enable row level security;
