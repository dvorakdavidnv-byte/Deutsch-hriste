/* Deutsch Hřiště – serverová část (Cloudflare Workers).
   • Stránku (public/index.html) servíruje Cloudflare jako statický soubor – pro novou verzi stačí
     na GitHubu nahradit public/index.html.
   • /api/dh-data  – sdílené úpravy učitelů a hlášení chyb (Workers KV, vazba DH_DATA)
   • /api/live/…   – živé hry na mobilech (Durable Object LiveGame, vazba LIVE)
   Heslo: výchozí je zabudované (jako SHA-256). Jiné heslo: Settings → Variables and Secrets →
   Secret DH_PASSWORD. Nic se o žácích neukládá – živá hra jen přeposílá zprávy mezi tabulí a mobily. */
import { DurableObject } from 'cloudflare:workers';

const API = '/api/dh-data';
const DEFAULT_HASH = '110a9665b6a9ea9b17193f7c2aacbdf013d4ba70aa9f8e27e4484138d8a99816';
const KINDS = new Set(['whide', 'wadd', 'gedit']);
const LOG_MAX = 300, REPORTS_MAX = 200;
const MAX_BODY = 512 * 1024;
const BACKUP_TTL = 60 * 60 * 24 * 120;   // zálohy se drží 120 dní

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers:{'content-type':'application/json; charset=utf-8', 'cache-control':'no-store'}});

async function sha256hex(s){
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function sameText(a, b){            // porovnání bez časového úniku
  if (a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function passwordOk(pw, env){
  if (typeof pw !== 'string' || !pw || pw.length > 200) return false;
  const want = env.DH_PASSWORD ? await sha256hex(env.DH_PASSWORD) : DEFAULT_HASH;
  return sameText(await sha256hex(pw), want);
}
const empty = v => v == null || (Array.isArray(v) && !v.length) || (typeof v === 'object' && !Object.keys(v).length);
const findKV = env => env.DH_DATA || Object.values(env).find(v => v && typeof v.get === 'function' && typeof v.put === 'function' && typeof v.list === 'function');

async function readState(kv){
  const s = await kv.get('dh:state', 'json');
  return s && typeof s === 'object' ? s : {updated:null, whide:{}, wadd:{}, gedit:{}};
}
async function dailyBackup(kv, state){
  const key = 'dh:backup:' + new Date().toISOString().slice(0, 10);
  if (!(await kv.get(key))) await kv.put(key, JSON.stringify(state), {expirationTtl:BACKUP_TTL});
}
async function appendLog(kv, entry){
  const log = (await kv.get('dh:log', 'json')) || [];
  log.push(entry);
  await kv.put('dh:log', JSON.stringify(log.slice(-LOG_MAX)));
}
const cleanWho = w => typeof w === 'string' ? w.trim().slice(0, 40) : '';
const cleanStr = (s, n) => typeof s === 'string' ? s.slice(0, n) : '';

async function handleApi(request, env){
  const kv = findKV(env);
  if (!kv) return json({error:'Chybí úložiště: ve Workeru chybí KV databáze (vazba DH_DATA).'}, 503);

  if (request.method === 'GET' || request.method === 'HEAD'){
    const s = await readState(kv);
    return json({updated:s.updated || null, whide:s.whide || {}, wadd:s.wadd || {}, gedit:s.gedit || {}});
  }
  if (request.method !== 'POST') return json({error:'Nepodporovaná metoda.'}, 405);

  const len = Number(request.headers.get('content-length') || 0);
  if (len > MAX_BODY) return json({error:'Příliš velký požadavek.'}, 413);
  let body;
  try { const text = await request.text(); if (text.length > MAX_BODY) return json({error:'Příliš velký požadavek.'}, 413); body = JSON.parse(text); }
  catch(e){ return json({error:'Neplatná data.'}, 400); }
  if (!body || typeof body !== 'object') return json({error:'Neplatná data.'}, 400);

  if (!(await passwordOk(body.password, env))){
    await new Promise(r => setTimeout(r, 400));   // zpomalí zkoušení hesel
    return json({error:'Špatné heslo.'}, 401);
  }

  if (body.action === 'verify') return json({ok:true});
  if (body.action === 'log') return json({log:(await kv.get('dh:log', 'json')) || []});

  /* hlášení chyb */
  if (body.action === 'report'){
    const r = body.report || {};
    const rep = {id:cleanStr(r.id, 40) || Date.now().toString(36), at:new Date().toISOString(), who:cleanWho(body.who) || cleanWho(r.who),
      kind:cleanStr(r.kind, 60), item:cleanStr(r.item, 300), note:cleanStr(r.note, 300), where:cleanStr(r.where, 120),
      topics:Array.isArray(r.topics) ? r.topics.filter(x => typeof x === 'string').slice(0, 12).map(x => x.slice(0, 60)) : []};
    const list = (await kv.get('dh:reports', 'json')) || [];
    list.push(rep);
    await kv.put('dh:reports', JSON.stringify(list.slice(-REPORTS_MAX)));
    return json({ok:true});
  }
  if (body.action === 'reports') return json({reports:(await kv.get('dh:reports', 'json')) || []});
  if (body.action === 'resolve'){
    const list = (await kv.get('dh:reports', 'json')) || [];
    await kv.put('dh:reports', JSON.stringify(list.filter(r => r.id !== body.id)));
    return json({ok:true});
  }

  if (body.action === 'restore'){
    const d = body.data;
    if (!d || typeof d.whide !== 'object' || typeof d.wadd !== 'object' || typeof d.gedit !== 'object' || Array.isArray(d.whide) || Array.isArray(d.wadd) || Array.isArray(d.gedit))
      return json({error:'Neplatná záloha.'}, 400);
    const prev = await readState(kv);
    await kv.put('dh:backup:restore:' + new Date().toISOString(), JSON.stringify(prev), {expirationTtl:BACKUP_TTL});
    const next = {updated:new Date().toISOString(), whide:d.whide, wadd:d.wadd, gedit:d.gedit};
    await kv.put('dh:state', JSON.stringify(next));
    await appendLog(kv, {at:next.updated, who:cleanWho(body.who), kind:'restore', id:'*', prev:null, value:null});
    return json({ok:true, updated:next.updated});
  }

  /* jedna úprava tématu: {kind, id, value} */
  const {kind, id, value} = body;
  if (!KINDS.has(kind) || typeof id !== 'string' || !id || id.length > 120) return json({error:'Neplatná úprava.'}, 400);
  if (value != null && typeof value !== 'object') return json({error:'Neplatná hodnota.'}, 400);
  const state = await readState(kv);
  await dailyBackup(kv, state);
  state[kind] = state[kind] || {};
  const prev = state[kind][id] ?? null;
  if (empty(value)) delete state[kind][id]; else state[kind][id] = value;
  state.updated = new Date().toISOString();
  await kv.put('dh:state', JSON.stringify(state));
  await appendLog(kv, {at:state.updated, who:cleanWho(body.who), kind, id, prev, value:empty(value) ? null : value});
  return json({ok:true, updated:state.updated});
}

/* ---------- živá hra: přihlášení přes WebSocket ---------- */
function wsError(code){
  const pair = new WebSocketPair();
  pair[1].accept();
  pair[1].send(JSON.stringify({type:'error', code}));
  pair[1].close(1000, code);
  return new Response(null, {status:101, webSocket:pair[0]});
}
async function handleLive(request, env, url){
  if (url.pathname === '/api/live/check') return json({live:!!env.LIVE});
  if (url.pathname !== '/api/live/ws') return json({error:'Nenalezeno.'}, 404);
  if (!env.LIVE) return json({error:'Živé hry nejsou na serveru zapnuté.'}, 503);
  if ((request.headers.get('upgrade') || '').toLowerCase() !== 'websocket') return json({error:'Čekám WebSocket.'}, 426);
  const pin = url.searchParams.get('pin') || '';
  if (!/^\d{6}$/.test(pin)) return wsError('nogame');
  if (url.searchParams.get('role') === 'host' && !(await passwordOk(url.searchParams.get('pw') || '', env))){
    await new Promise(r => setTimeout(r, 400));
    return wsError('password');
  }
  const stub = env.LIVE.get(env.LIVE.idFromName(pin));
  return stub.fetch(request);
}

const MAX_PLAYERS = 80, HOST_GRACE = 30 * 60 * 1000;

/* Jedna místnost = jedna hra (podle PINu). Tabule učitele (host) rozhoduje o všem,
   místnost jen přeposílá zprávy. Používá „hibernaci“ WebSocketů, takže čekání nic nestojí. */
export class LiveGame extends DurableObject {
  constructor(ctx, env){
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('{"ping":1}', '{"pong":1}'));
  }
  sockets(tag){ return this.ctx.getWebSockets(tag); }
  sendTo(list, obj){ const s = JSON.stringify(obj); list.forEach(ws => { try { ws.send(s); } catch (e) {} }); }
  toHost(obj){ this.sendTo(this.sockets('host'), obj); }
  players(){ return this.ctx.getWebSockets().filter(ws => { const a = ws.deserializeAttachment(); return a && a.role === 'player'; }); }

  async fetch(request){
    const url = new URL(request.url), q = url.searchParams;
    const game = await this.ctx.storage.get('game');
    const pair = new WebSocketPair(), [client, server] = [pair[0], pair[1]];

    if (q.get('role') === 'host'){
      const hosts = this.sockets('host');
      if (q.get('new') === '1'){
        const busy = game && (hosts.length || Date.now() - (game.seen || 0) < HOST_GRACE);
        if (busy){ server.accept(); server.send(JSON.stringify({type:'error', code:'taken'})); server.close(1000, 'taken'); return new Response(null, {status:101, webSocket:client}); }
        await this.ctx.storage.deleteAll();
        await this.ctx.storage.put('game', {open:true, seen:Date.now(), pids:[]});
        this.players().forEach(ws => { try { ws.close(1000, 'reset'); } catch (e) {} });
      } else {
        if (!game){ server.accept(); server.send(JSON.stringify({type:'error', code:'nogame'})); server.close(1000, 'nogame'); return new Response(null, {status:101, webSocket:client}); }
        hosts.forEach(ws => { try { ws.close(1000, 'replaced'); } catch (e) {} });
        await this.ctx.storage.put('game', {...game, seen:Date.now()});
      }
      this.ctx.acceptWebSocket(server, ['host']);
      server.serializeAttachment({role:'host'});
      const seen = new Set(), list = [];
      this.players().forEach(ws => { const a = ws.deserializeAttachment(); if (!seen.has(a.pid)){ seen.add(a.pid); list.push({pid:a.pid, name:a.name}); } });
      server.send(JSON.stringify({type:'hello', players:list}));
      if (q.get('new') !== '1') this.sendTo(this.players(), {type:'wait'});
      await this.ctx.storage.deleteAlarm();
      return new Response(null, {status:101, webSocket:client});
    }

    /* žák */
    const pid = (q.get('pid') || '').replace(/[^a-z0-9]/gi, '').slice(0, 20);
    const name = (q.get('name') || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 16);
    const refuse = code => { server.accept(); server.send(JSON.stringify({type:'error', code})); server.close(1000, code); return new Response(null, {status:101, webSocket:client}); };
    if (!game) return refuse('nogame');
    if (!pid || !name) return refuse('name');
    const known = (game.pids || []).includes(pid);
    if (!known && !game.open) return refuse('locked');
    if (!known && (game.pids || []).length >= MAX_PLAYERS) return refuse('full');
    if (!known){ game.pids = [...(game.pids || []), pid]; await this.ctx.storage.put('game', game); }
    const old = this.ctx.getWebSockets('p:' + pid);
    old.forEach(ws => { try { ws.serializeAttachment({...ws.deserializeAttachment(), replaced:true}); ws.close(1000, 'replaced'); } catch (e) {} });
    this.ctx.acceptWebSocket(server, ['p:' + pid]);
    server.serializeAttachment({role:'player', pid, name});
    if (this.sockets('host').length) this.toHost({type:'join', pid, name, again:known});
    else server.send(JSON.stringify({type:'hostgone'}));
    return new Response(null, {status:101, webSocket:client});
  }

  async webSocketMessage(ws, msg){
    if (typeof msg !== 'string' || msg.length > 16000) return;
    let m; try { m = JSON.parse(msg); } catch (e) { return; }
    if (!m || typeof m !== 'object' || m.ping) return;
    const a = ws.deserializeAttachment() || {};
    if (a.role === 'host'){
      if (m.to !== undefined && m.m !== undefined){
        if (m.to === '*') this.sendTo(this.players(), m.m);
        else this.sendTo(this.ctx.getWebSockets('p:' + String(m.to)), m.m);
        if (m.m && m.m.type === 'end'){ const g = await this.ctx.storage.get('game'); if (g){ g.open = false; await this.ctx.storage.put('game', g); } }
        return;
      }
      if ('open' in m){ const g = await this.ctx.storage.get('game'); if (g){ g.open = !!m.open; await this.ctx.storage.put('game', g); } return; }
      if (m.kick){
        const pid = String(m.kick);
        this.ctx.getWebSockets('p:' + pid).forEach(p => { try { p.serializeAttachment({...p.deserializeAttachment(), kicked:true}); p.send(JSON.stringify({type:'kicked'})); p.close(1000, 'kicked'); } catch (e) {} });
        const g = await this.ctx.storage.get('game'); if (g){ g.pids = (g.pids || []).filter(x => x !== pid); await this.ctx.storage.put('game', g); }
        return;
      }
      return;
    }
    if (a.role === 'player') this.toHost({type:'msg', pid:a.pid, m});
  }

  async webSocketClose(ws){ await this.gone(ws); }
  async webSocketError(ws){ await this.gone(ws); }
  async gone(ws){
    const a = ws.deserializeAttachment() || {};
    if (a.role === 'host'){
      if (this.sockets('host').filter(x => x !== ws).length) return;
      this.sendTo(this.players(), {type:'hostgone'});
      const g = await this.ctx.storage.get('game');
      if (g){ g.seen = Date.now(); await this.ctx.storage.put('game', g); }
      await this.ctx.storage.setAlarm(Date.now() + HOST_GRACE);
    } else if (a.role === 'player' && !a.replaced && !a.kicked){
      if (this.ctx.getWebSockets('p:' + a.pid).filter(x => x !== ws).length) return;
      this.toHost({type:'leave', pid:a.pid});
    }
  }
  async alarm(){
    if (this.sockets('host').length) return;
    this.sendTo(this.players(), {type:'end', aborted:true});
    this.ctx.getWebSockets().forEach(ws => { try { ws.close(1000, 'end'); } catch (e) {} });
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(request, env){
    const url = new URL(request.url);
    try {
      if (url.pathname === API || url.pathname === API + '/') return await handleApi(request, env);
      if (url.pathname.startsWith('/api/live/')) return await handleLive(request, env, url);
    } catch (e) { return json({error:'Chyba serveru: ' + (e && e.message || e)}, 500); }
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response('Nenalezeno', {status:404, headers:{'content-type':'text/plain; charset=utf-8'}});
  }
};
