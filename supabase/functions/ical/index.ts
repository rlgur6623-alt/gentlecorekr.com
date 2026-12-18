// 구글 캘린더 비공개 iCal 주소를 대신 불러오는 중계 함수.
// 브라우저는 구글 주소를 직접 읽을 수 없고(CORS), 주소 자체도 화면 쪽에 내려보내지 않기 위해 둔다.
import { createClient } from 'jsr:@supabase/supabase-js@2'

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors })
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!)
  const token = (req.headers.get('Authorization') ?? '').replace('Bearer ', '')
  const { data: { user } } = await admin.auth.getUser(token)
  const { data: me } = user
    ? await admin.from('profiles').select('approved').eq('id', user.id).single()
    : { data: null }
  if (!me?.approved) return new Response('forbidden', { status: 403, headers: cors })

  const { data: rows } = await admin.from('profiles').select('id, ical_url').eq('approved', true).not('ical_url', 'is', null)
  const out = await Promise.all((rows ?? []).map(async (r) => {
    try {
      if (!r.ical_url.startsWith('https://calendar.google.com/calendar/ical/')) throw 0
      const res = await fetch(r.ical_url)
      return { id: r.id, ics: res.ok ? await res.text() : '' }
    } catch {
      return { id: r.id, ics: '' }
    }
  }))
  return Response.json(out, { headers: cors })
})
