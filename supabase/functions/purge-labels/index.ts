// Deletes label photos older than 30 days. Takes no input and can only remove expired files,
// so an extra call by anyone changes nothing. Called daily by pg_cron.
import { createClient } from 'jsr:@supabase/supabase-js@2';
const DAYS = 30;
Deno.serve(async () => {
  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const old = Date.now() - DAYS * 864e5;
  let deleted = 0;
  for (let round = 0; round < 50; round++) {
    const { data, error } = await sb.storage.from('labels').list('', { limit: 100, sortBy: { column: 'created_at', order: 'asc' } });
    if (error) return Response.json({ ok: false }, { status: 500 });
    const gone = (data ?? []).filter((f) => f.created_at && new Date(f.created_at).getTime() < old).map((f) => f.name);
    if (!gone.length) break;
    const r = await sb.storage.from('labels').remove(gone);
    if (r.error) return Response.json({ ok: false }, { status: 500 });
    deleted += gone.length;
  }
  return Response.json({ ok: true, deleted });
});
