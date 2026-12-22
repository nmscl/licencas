/* Conta as sessões abertas de cada licença. Guarda só o número da chave, um número do equipamento, o tipo, o início e o último sinal. */
import { DurableObject } from 'cloudflare:workers';

const PUBLICA = '8c61feb4660303739c8836aabf1ecd14dd8be989382a3f66098edec73a6d4862';
const TTL_NORMAL = 900000; // um lugar fica reservado 15 minutos depois do último sinal, o mesmo que dura o passe
const ABC = '0123456789ABCDEFGHJKMNPQRSTVWXYZ', DIA = 86400000, EPOCA = Date.UTC(2020, 0, 1);
const utf8 = s => new TextEncoder().encode(s), hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g) || [], x => parseInt(x, 16));
const b64 = o => btoa(unescape(encodeURIComponent(JSON.stringify(o)))), unb64 = s => JSON.parse(decodeURIComponent(escape(atob(s))));
const junta = (a, b) => { const r = new Uint8Array(a.length + b.length); r.set(a); r.set(b, a.length); return r; };

let pub = null;
async function verifica(env, texto, assinatura) {
  const h = env.PUBLICA || PUBLICA;
  if (!pub || pub.h !== h) pub = { h, k: await crypto.subtle.importKey('raw', unhex(h), { name: 'Ed25519' }, false, ['verify']) };
  return crypto.subtle.verify({ name: 'Ed25519' }, pub.k, assinatura, texto);
}

/* chave "NL": devolve { id, lic, limite, fim } ou null. As sessões contam-se por licença (lic), que não muda ao renovar. */
async function leChave(env, t) {
  const m = /^NL-?([0-9A-HJKMNP-TV-Z]{3})-?([0-9A-HJKMNP-TV-Z-]{127,170})$/.exec(String(t || ''));
  if (!m) return null;
  const s = m[2].replace(/-/g, ''); if (s.length !== 127) return null;
  const b = new Uint8Array(79); let bits = 0, v = 0, n = 0;
  for (const c of s) { v = (v << 5) | ABC.indexOf(c); bits += 5; if (bits >= 8) { bits -= 8; b[n++] = (v >> bits) & 255; } v &= (1 << bits) - 1; }
  if (b[0] !== 2 || !await verifica(env, junta(utf8('NL-LICENCA|' + m[1] + '|'), b.subarray(0, 15)), b.subarray(15))) return null;
  const e = b[9] * 256 + b[10];
  return { id: m[1] + '-' + hex(b.subarray(11, 15)), lic: m[1] + '-' + hex(b.subarray(2, 7)), limite: b[1], fim: e === 65535 ? Infinity : EPOCA + (e + 2) * DIA };
}

async function leLista(env, texto) {
  const j = JSON.parse(texto);
  if (j.tipo !== 'nl-estado' || !/^[0-9a-f]{128}$/.test(j.assinatura) || !await verifica(env, utf8('NL-ESTADO|' + j.dados), unhex(j.assinatura))) return null;
  return unb64(j.dados);
}

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type', 'access-control-allow-methods': 'POST, OPTIONS', 'access-control-max-age': '86400', 'cache-control': 'no-store' };
const responde = (o, status = 200) => Response.json(o, { status, headers: CORS });

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const cam = new URL(req.url).pathname;
    if (req.method !== 'POST') return responde({ servico: 'nl-sessoes', v: 1 }, cam === '/' ? 200 : 404);
    if (+(req.headers.get('content-length') || 0) > 300000) return responde({ erro: 'pedido' }, 413);
    let p; try { p = JSON.parse(await req.text()); } catch (e) { return responde({ erro: 'pedido' }, 400); }
    const obj = env.SESSOES.get(env.SESSOES.idFromName('todas'));
    if (cam === '/sessao') {
      if (!['abrir', 'sinal', 'fechar'].includes(p.acao) || !/^[0-9a-f]{32}$/.test(p.equip) || !/^[0-9a-f]{16,64}$/.test(p.nonce)) return responde({ erro: 'pedido' }, 400);
      const c = await leChave(env, p.chave);
      if (!c || !c.limite) return responde({ erro: 'chave' }, 403);
      if (c.fim < Date.now()) return responde({ erro: 'terminada' }, 403);
      const r = await obj.sessao(c, { acao: p.acao, equip: p.equip, nonce: p.nonce, tipo: String(p.tipo || '').replace(/[^\p{L}\p{N} /.-]/gu, '').slice(0, 40) });
      return responde(r, r.erro ? 409 : 200);
    }
    if (cam === '/gestor') {
      /* só o gerador, que assina cada pedido */
      if (typeof p.dados !== 'string' || !/^[0-9a-f]{128}$/.test(p.assinatura) || !await verifica(env, utf8('NL-GESTOR|' + p.dados), unhex(p.assinatura))) return responde({ erro: 'assinatura' }, 403);
      const o = unb64(p.dados), agora = Date.now();
      if (Math.abs(o.t - agora) > 300000) return responde({ erro: 'relogio', agora }, 409);
      let lista = null; if (o.acao === 'lista') { lista = await leLista(env, o.texto); if (!lista) return responde({ erro: 'lista' }, 400); }
      const r = await obj.gestor({ t: o.t, n: String(o.n || ''), acao: o.acao, id: o.id, equip: o.equip, texto: o.texto }, lista);
      return responde(r, r.erro ? 409 : 200);
    }
    return responde({ erro: 'pedido' }, 404);
  }
};

export class Sessoes extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env); this.sql = ctx.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS sessoes (id TEXT, equip TEXT, tipo TEXT, inicio INTEGER, sinal INTEGER, fora INTEGER, nonce TEXT, PRIMARY KEY (id, equip)) WITHOUT ROWID');
    this.sql.exec('CREATE TABLE IF NOT EXISTS conf (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID');
    this.ttl = +env.TTL || TTL_NORMAL; this.vistos = new Map(); this.eliminadas = null;
    ctx.blockConcurrencyWhile(async () => {
      let j = this.conf('par');
      if (!j) { const par = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']); j = JSON.stringify({ s: await crypto.subtle.exportKey('jwk', par.privateKey), p: hex(new Uint8Array(await crypto.subtle.exportKey('raw', par.publicKey))) }); this.poe('par', j); }
      j = JSON.parse(j); this.publica = j.p; this.privada = await crypto.subtle.importKey('jwk', j.s, { name: 'Ed25519' }, false, ['sign']);
    });
  }
  conf(k) { const r = this.sql.exec('SELECT v FROM conf WHERE k = ?', k).toArray(); return r.length ? r[0].v : null; }
  poe(k, v) { this.sql.exec('INSERT INTO conf (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v', k, v); }
  foi(id) { if (!this.eliminadas) { const l = this.conf('lista'); this.eliminadas = new Set(l ? unb64(JSON.parse(l).dados).eliminadas : []); } return this.eliminadas.has(id); }

  async sessao(c, p) {
    const agora = Date.now(), vivas = this.sql.exec('SELECT equip, inicio, sinal, fora, nonce FROM sessoes WHERE id = ?', c.lic).toArray().filter(s => s.sinal > agora - this.ttl), eu = vivas.find(s => s.equip === p.equip);
    const tira = () => { this.sql.exec('DELETE FROM sessoes WHERE id = ? AND equip = ?', c.lic, p.equip); };
    if (p.acao === 'fechar') { if (eu && eu.nonce === p.nonce) tira(); return { fechada: true }; } // um fecho atrasado não apaga uma sessão reaberta
    if (this.foi(c.id)) { if (eu) tira(); return { erro: 'eliminada', lista: this.conf('lista') }; }
    /* fora: 1 = fechada no gerador, 2 = a app já sabe e o lugar está livre; continua a recusar sinais se a resposta se perder */
    if (eu && eu.fora && p.acao === 'sinal') { if (eu.fora === 1) this.sql.exec('UPDATE sessoes SET fora = 2 WHERE id = ? AND equip = ?', c.lic, p.equip); return { erro: 'fechada' }; }
    const outras = vivas.filter(s => s.equip !== p.equip && s.fora !== 2).length, tenho = eu && eu.fora !== 2;
    if (!tenho && outras >= c.limite) return { erro: 'limite', limite: c.limite, abertas: outras };
    this.sql.exec('INSERT INTO sessoes (id, equip, tipo, inicio, sinal, fora, nonce) VALUES (?, ?, ?, ?, ?, 0, ?) ON CONFLICT (id, equip) DO UPDATE SET tipo = excluded.tipo, inicio = excluded.inicio, sinal = excluded.sinal, fora = 0, nonce = excluded.nonce', c.lic, p.equip, p.tipo, tenho ? eu.inicio : agora, agora, p.nonce);
    const dados = b64({ id: c.id, equip: p.equip, nonce: p.nonce, ttl: this.ttl, limite: c.limite, abertas: outras + 1 });
    return { dados, assinatura: hex(new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, this.privada, utf8('NL-PASSE|' + dados)))) };
  }

  async gestor(o, lista) {
    const agora = Date.now();
    for (const [k, t] of this.vistos) if (t < agora - 700000) this.vistos.delete(k);
    if (o.n.length < 16 || this.vistos.has(o.n)) return { erro: 'repetido' };
    this.vistos.set(o.n, agora);
    if (o.acao === 'lista') { const v = this.conf('lista'); if (!v || unb64(JSON.parse(v).dados).seq < lista.seq) { this.poe('lista', o.texto); this.eliminadas = null; } }
    else if (o.acao === 'fechar') this.sql.exec('UPDATE sessoes SET fora = 1 WHERE id = ? AND equip = ? AND fora = 0', String(o.id), String(o.equip));
    else if (o.acao !== 'ver') return { erro: 'pedido' };
    this.sql.exec('DELETE FROM sessoes WHERE sinal <= ?', agora - this.ttl);
    return { chave: this.publica, agora, sessoes: this.sql.exec('SELECT id, equip, tipo, inicio, sinal, fora FROM sessoes WHERE fora < 2 ORDER BY id, inicio').toArray() };
  }
}
