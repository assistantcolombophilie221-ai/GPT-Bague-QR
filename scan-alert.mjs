import { createSign } from 'node:crypto';
const COOLDOWN = 15 * 60 * 1000;
const env = k => Netlify.env.get(k) || '';
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
let cache = { token: '', exp: 0 };

// Jeton d'accès Google à partir du compte de service (aucune dépendance npm)
async function token() {
  if (cache.exp > Date.now() + 60000) return cache.token;
  const iat = Math.floor(Date.now() / 1000);
  const head = b64({ alg: 'RS256', typ: 'JWT' }) + '.' + b64({
    iss: env('FIREBASE_CLIENT_EMAIL'), aud: 'https://oauth2.googleapis.com/token', iat, exp: iat + 3600,
    scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email' });
  const sig = createSign('RSA-SHA256').update(head).sign(env('FIREBASE_PRIVATE_KEY').replace(/\\n/g, '\n'), 'base64url');
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST',
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: head + '.' + sig }) });
  if (!r.ok) throw new Error('Authentification Google refusée');
  const j = await r.json();
  cache = { token: j.access_token, exp: Date.now() + j.expires_in * 1000 };
  return cache.token;
}
async function db(path, method = 'GET', body, headers = {}) {
  const r = await fetch(`${env('FIREBASE_DATABASE_URL')}/${path}.json`, { method,
    headers: { authorization: 'Bearer ' + await token(), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  if (!r.ok && r.status !== 412) throw new Error(`Base de données : ${r.status}`);
  return { status: r.status, etag: r.headers.get('etag'), data: await r.json() };
}

export default async (req, context) => {
  const done = (status = 200) => new Response(JSON.stringify({ ok: status === 200 }), { status, headers: { 'content-type': 'application/json' } });
  if (req.method !== 'POST') return done(405);
  const origin = req.headers.get('origin');
  if (origin && new URL(origin).host !== new URL(req.url).host) return done(403);
  try {
    const id = String((await req.json()).ringId || '');
    if (!/^[A-Za-z0-9_-]{1,30}$/.test(id)) return done(400);
    const owner = (await db(`fiches/${id}/ownerUid`)).data;
    if (!owner) return done(404);

    const now = Date.now();
    const last = (await db(`rings/${id}/lastScan/timestamp`)).data || 0;
    if (now - last < 30000) return done(); // limite les rafales

    const g = context.geo || {};
    const zone = [g.city, g.subdivision?.name, g.country?.name].filter(Boolean).join(', ').slice(0, 120) || 'Localisation inconnue';
    const scan = { ringId: id, timestamp: now, isoDate: new Date(now).toISOString(), approxLocation: zone,
      userAgent: (req.headers.get('user-agent') || '').slice(0, 300) };
    await db(`scans/${id}`, 'POST', scan);
    await db(`rings/${id}/lastScan`, 'PUT', scan);

    const email = (await db(`rings/${id}/ownerEmail`)).data;
    if (!email || (await db(`rings/${id}/ownerUid`)).data !== owner) return done();

    // Réservation atomique du créneau de 15 minutes
    const slot = await db(`rings/${id}/lastAlertAt`, 'GET', undefined, { 'X-Firebase-ETag': 'true' });
    if (now - (slot.data || 0) < COOLDOWN) return done();
    if ((await db(`rings/${id}/lastAlertAt`, 'PUT', now, { 'if-match': slot.etag })).status === 412) return done();

    const mail = await fetch('https://api.emailjs.com/api/v1.0/email/send', { method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ service_id: env('EMAILJS_SERVICE_ID'), template_id: env('EMAILJS_TEMPLATE_ID'),
        user_id: env('EMAILJS_PUBLIC_KEY'), accessToken: env('EMAILJS_PRIVATE_KEY'),
        template_params: { to_email: email, ring_id: id, approx_location: zone,
          scan_time: new Date(now).toLocaleString('fr-FR', { timeZone: 'Africa/Dakar' }) } }) });
    if (!mail.ok) {
      console.error('EmailJS', mail.status, await mail.text());
      await db(`rings/${id}/lastAlertAt`, 'PUT', slot.data);
    }
    return done();
  } catch (e) {
    console.error(e.message);
    return done(500);
  }
};
