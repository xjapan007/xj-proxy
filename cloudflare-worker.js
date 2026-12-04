/**
 * XJ Player — proxy Cloudflare Worker (gratuit).
 *
 * Pourquoi ? La PWA est servie en HTTPS : le navigateur bloque les playlists/flux en http://
 * et beaucoup de serveurs IPTV n'envoient pas d'en-têtes CORS. Ce Worker relaie les requêtes
 * en HTTPS, ajoute les en-têtes CORS et réécrit les playlists HLS (.m3u8) pour que
 * chaque segment passe aussi par le proxy.
 *
 * Il transmet aussi les en-têtes demandés par l'app (paramètre `h`, JSON en base64url) :
 * indispensable pour Stalker (Cookie mac=…, Authorization, User-Agent MAG).
 *
 * Installation en un clic : bouton « Installer le proxy » dans ⚙ Réglages de l'app,
 * ou https://deploy.workers.cloudflare.com/?url=https://github.com/xjapan007/XJ_Player/tree/main/proxy
 *
 * Sécurité : seuls les sites listés dans ALLOWED_ORIGINS (wrangler.jsonc) peuvent l'utiliser
 * depuis un navigateur. Option : ajoutez une variable secrète KEY et mettez ?key=… dans l'URL du proxy.
 */
export default {
  async fetch(request, env) {
    const reqUrl = new URL(request.url);

    if (request.method === 'OPTIONS') return withCors(new Response(null, { status: 204 }));

    const target = reqUrl.searchParams.get('url');
    if (!target) return withCors(new Response('XJ proxy OK', { headers: { 'content-type': 'text/plain' } }));

    if (env.KEY && reqUrl.searchParams.get('key') !== env.KEY) {
      return withCors(new Response('Clé invalide', { status: 403 }));
    }
    if (!originAllowed(request, env)) {
      return withCors(new Response('Site non autorisé (ALLOWED_ORIGINS)', { status: 403 }));
    }

    let targetUrl;
    try { targetUrl = new URL(target); } catch { return withCors(new Response('URL invalide', { status: 400 })); }
    if (!/^https?:$/.test(targetUrl.protocol)) return withCors(new Response('Protocole refusé', { status: 400 }));

    const headers = new Headers();
    for (const h of ['range', 'accept']) {
      const v = request.headers.get(h);
      if (v) headers.set(h, v);
    }
    // Beaucoup de serveurs IPTV refusent les User-Agent de navigateur
    headers.set('user-agent', env.USER_AGENT || 'VLC/3.0.20 LibVLC/3.0.20');
    // En-têtes fournis par l'app (Stalker : Cookie, Authorization, Referer…)
    const h = reqUrl.searchParams.get('h');
    if (h) {
      try {
        const extra = JSON.parse(decodeB64(h));
        for (const [k, v] of Object.entries(extra)) if (typeof v === 'string') headers.set(k, v);
      } catch { /* ignoré */ }
    }

    let upstream;
    try {
      upstream = await fetch(targetUrl.toString(), { method: request.method === 'HEAD' ? 'HEAD' : 'GET', headers, redirect: 'follow' });
    } catch (e) {
      return withCors(new Response('Serveur injoignable : ' + e.message, { status: 502 }));
    }

    const finalUrl = upstream.url || targetUrl.toString();
    const ct = upstream.headers.get('content-type') || '';
    const looksHls = /mpegurl/i.test(ct) || /\.m3u8$/i.test(new URL(finalUrl).pathname);

    if (looksHls && upstream.ok) {
      const text = await upstream.text();
      // On ne réécrit que les vraies playlists HLS (pas les listes de chaînes IPTV)
      if (text.includes('#EXT-X-')) {
        const proxify = (u) => {
          const p = new URL(reqUrl.origin + reqUrl.pathname);
          p.searchParams.set('url', new URL(u, finalUrl).toString());
          for (const k of ['key', 'h']) {
            const v = reqUrl.searchParams.get(k);
            if (v) p.searchParams.set(k, v);
          }
          return p.toString();
        };
        const out = text.split(/\r?\n/).map((line) => {
          const t = line.trim();
          if (!t) return line;
          if (t.startsWith('#')) return line.replace(/URI="([^"]+)"/g, (_, u) => `URI="${proxify(u)}"`);
          return proxify(t);
        }).join('\n');
        return withCors(new Response(out, { status: 200, headers: { 'content-type': 'application/vnd.apple.mpegurl', 'cache-control': 'no-store' } }));
      }
      return withCors(new Response(text, { status: upstream.status, headers: { 'content-type': ct || 'text/plain' } }));
    }

    const resHeaders = new Headers();
    for (const h of ['content-type', 'content-length', 'content-range', 'accept-ranges', 'cache-control', 'last-modified', 'etag']) {
      const v = upstream.headers.get(h);
      if (v) resHeaders.set(h, v);
    }
    return withCors(new Response(upstream.body, { status: upstream.status, headers: resHeaders }));
  },
};

function decodeB64(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return new TextDecoder().decode(Uint8Array.from(atob(s), (c) => c.charCodeAt(0)));
}

/** Refuse les autres sites web ; localhost toujours accepté (tests). */
function originAllowed(request, env) {
  const list = String(env.ALLOWED_ORIGINS || '*').split(',').map((x) => x.trim()).filter(Boolean);
  if (list.includes('*')) return true;
  const src = request.headers.get('origin') || request.headers.get('referer');
  if (!src || src === 'null') return true; // lecteurs vidéo natifs (iOS) : pas d'en-tête
  let o;
  try { o = new URL(src); } catch { return false; }
  if (o.hostname === 'localhost' || o.hostname === '127.0.0.1') return true;
  return list.some((a) => { try { return new URL(a).origin === o.origin; } catch { return false; } });
}

function withCors(res) {
  const h = new Headers(res.headers);
  h.set('access-control-allow-origin', '*');
  h.set('access-control-allow-methods', 'GET, HEAD, OPTIONS');
  h.set('access-control-allow-headers', 'range, accept, content-type');
  h.set('access-control-expose-headers', 'content-length, content-range, accept-ranges');
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}
