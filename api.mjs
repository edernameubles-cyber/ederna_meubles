import seed from './seed.json' with { type: 'json' };
import { getStore } from '@netlify/blobs';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

export const config = { path: ['/api/data', '/api/img'] };
const hash = v => createHash('sha256').update(String(v)).digest();
const HOURS = 8;
const secret = () => (process.env.ADMIN_KEY || '').trim();
const same = (x, y) => timingSafeEqual(hash(x), hash(y));
const sign = exp => exp + '.' + createHmac('sha256', secret()).update(String(exp)).digest('hex');
const cookie = (value, age) => `__Host-s=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;
const session = req => {
  const token = /(?:^|;\s*)__Host-s=([^;]+)/.exec(req.headers.get('cookie') || '')?.[1] || '';
  const exp = Number(token.split('.')[0]);
  return exp > Date.now() && same(token, sign(exp));
};
// حماية CSRF: الطلب يجب أن يأتي من الموقع نفسه
const sameOrigin = (req, u) => {
  try { return new URL(req.headers.get('origin')).host === u.host; } catch { return false; }
};
const text = (v, n) => String(v ?? '').trim().slice(0, n);
const price = v => Math.min(1e9, Math.max(0, Math.round(Number(v)) || 0));
const images = v => (Array.isArray(v) ? v : []).filter(x => /^(img\/[\w-]+\.jpg|[0-9a-f-]{36})$/.test(x)).slice(0, 6);
// التحقق من البيانات في الخادم
const product = v => {
  const imgs = images(v.imgs?.length ? v.imgs : [v.img]);
  return { ar: text(v.ar, 120), fr: text(v.fr, 120), en: text(v.en, 120), dim: text(v.dim, 120), colors: text(v.colors, 200),
    desc: text(v.desc, 2000), stock: v.stock === '0' ? '0' : '1', cat: Math.min(4, price(v.cat)), price: price(v.price), old: price(v.old),
    img: imgs[0] || '', imgs };
};
const FIELDS = /^(wa|tt|addr|promo|brand|ht|hf|mapq|maplink|hours|phone|email|fees|ig|i[0-2]_(ar|fr|en))$/;
const settings = v => {
  const out = {};
  for (const [k, x] of Object.entries(v)) {
    if (FIELDS.test(k)) out[k] = text(x, 2000);
    else if (/^c[1-3]$/.test(k) && /^#[0-9a-f]{6}$/i.test(x)) out[k] = x;
  }
  if (out.maplink && !/^https:\/\//.test(out.maplink)) out.maplink = '';
  out.heroes = images(v.heroes?.length ? v.heroes : [v.hero]);
  out.hero = out.heroes[0] || '';
  return out;
};
const reply = (body, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store' } });

export default async req => {
  const store = getStore({ name: 'shop', consistency: 'strong' });
  const u = new URL(req.url), route = u.pathname.split('/').pop();
  const read = async () => (await store.get('data', { type: 'json' })) || { products: structuredClone(seed), settings: {} };

  if (req.method === 'GET' && route === 'data') return reply(await read());
  if (req.method === 'GET' && route === 'img') {
    const file = await store.get('img/' + u.searchParams.get('id'), { type: 'arrayBuffer' });
    if (!file) return new Response('', { status: 404 });
    return new Response(file, { headers: {
      'content-type': 'image/jpeg', 'x-content-type-options': 'nosniff',
      'cache-control': 'public, max-age=31536000, immutable' } });
  }
  if (req.method !== 'POST') return reply({ error: 'method' }, 405);
  if (!sameOrigin(req, u)) return reply({ error: 'origin' }, 403);
  if (!secret()) return reply({ error: 'key_missing' }, 503);
  if (secret().length < 12) return reply({ error: 'key_short' }, 503);
  const note = async action => {
    const log = (await store.get('log', { type: 'json' })) || [];
    await store.setJSON('log', [{ t: Date.now(), action }, ...log].slice(0, 200));
  };
  const withCookie = c => { const r = reply({ ok: true }); r.headers.append('set-cookie', c); return r; };

  if (route === 'login') {
    if (!same((req.headers.get('x-key') || '').trim(), secret())) {
      await new Promise(done => setTimeout(done, 800));
      await note('محاولة دخول فاشلة');
      return reply({ error: 'forbidden' }, 401);
    }
    await note('دخول ناجح');
    return withCookie(cookie(sign(Date.now() + HOURS * 3600e3), HOURS * 3600));
  }
  if (route === 'logout') return withCookie(cookie('', 0));
  if (!session(req)) return reply({ error: 'forbidden' }, 401);
  if (route === 'log') return reply({ log: (await store.get('log', { type: 'json' })) || [] });
  if (route === 'img') {
    const file = await req.arrayBuffer(), b = new Uint8Array(file);
    const image = (b[0] === 0xff && b[1] === 0xd8) || (b[0] === 0x89 && b[1] === 0x50) || (b[0] === 0x52 && b[1] === 0x49);
    if (!image || file.byteLength > 4e6) return reply({ error: 'image' }, 400);
    const id = crypto.randomUUID();
    await store.set('img/' + id, file);
    return reply({ id });
  }
  if (route === 'doc') {
    const body = await req.text();
    if (body.length > 100000) return reply({ error: 'size' }, 413);
    let path, value;
    try { ({ path, data: value } = JSON.parse(body)); } catch { return reply({ error: 'json' }, 400); }
    if (value && typeof value !== 'object') return reply({ error: 'data' }, 400);
    const data = await read();
    if (path === 'settings/shop') data.settings = settings(value || {});
    else if (/^products\/p\d+$/.test(path)) {
      const id = path.split('/')[1];
      if (value) data.products[id] = product(value); else delete data.products[id];
    } else return reply({ error: 'path' }, 400);
    await store.setJSON('data', data);
    await note((value ? 'حفظ ' : 'حذف ') + path + (value?.ar ? ' ' + text(value.ar, 60) : ''));
    return reply({ ok: true });
  }
  return reply({ error: 'not found' }, 404);
};
