// Waitlist endpoint for https://nordshot.app (Cloudflare Worker + D1).
// POST {"email": "...", "website": ""} -> 200 {"ok": true}. `website` is a honeypot.
// The answer is the same for a new and an already listed email, so the list cannot be probed.

const ORIGINS = new Set(['https://nordshot.app', 'https://www.nordshot.app']);
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_BODY = 2048;
const PER_IP_PER_HOUR = 5;

function cors(origin) {
  return ORIGINS.has(origin)
    ? {
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Max-Age': '86400',
        Vary: 'Origin',
      }
    : { Vary: 'Origin' };
}

function reply(status, body, origin) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...cors(origin) },
  });
}

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get('Origin') ?? '';
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(origin) });
    if (request.method !== 'POST') return reply(405, { error: 'method_not_allowed' }, origin);
    if (!ORIGINS.has(origin)) return reply(403, { error: 'forbidden' }, origin);

    const raw = await request.text();
    if (raw.length > MAX_BODY) return reply(413, { error: 'too_large' }, origin);
    let data;
    try {
      data = JSON.parse(raw);
    } catch {
      return reply(400, { error: 'invalid' }, origin);
    }
    if (typeof data !== 'object' || data === null) return reply(400, { error: 'invalid' }, origin);
    if (typeof data.website === 'string' && data.website !== '') return reply(200, { ok: true }, origin);

    const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : '';
    if (email.length > 254 || !EMAIL.test(email)) return reply(400, { error: 'invalid' }, origin);

    const ip = request.headers.get('CF-Connecting-IP') ?? '';
    const ipHash = await sha256(`${env.IP_SALT ?? ''}:${ip}`);
    const recent = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM attempts WHERE ip_hash = ? AND at > datetime('now', '-1 hour')",
    )
      .bind(ipHash)
      .first();
    if ((recent?.n ?? 0) >= PER_IP_PER_HOUR) return reply(429, { error: 'rate_limited' }, origin);

    const country = request.cf?.country ?? null;
    await env.DB.batch([
      env.DB.prepare('INSERT INTO attempts (ip_hash) VALUES (?)').bind(ipHash),
      env.DB.prepare('INSERT OR IGNORE INTO waitlist (email, country) VALUES (?, ?)').bind(email, country),
      env.DB.prepare("DELETE FROM attempts WHERE at < datetime('now', '-1 day')"),
    ]);
    return reply(200, { ok: true }, origin);
  },
};
