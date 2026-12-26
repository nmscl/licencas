/* Contas das aplicações: utilizador e password, ativação com a chave do gerador, dados por conta e GOD Mode.
   A password nunca chega aqui em texto: chega um valor já derivado no equipamento, que volta a ser misturado com sal.
   Nas aplicações de COPIA, e só depois de o cliente aceitar os termos que o dizem, chega também uma cópia fechada com
   a chave pública do GOD Mode. Este servidor não a consegue abrir: a chave privada só se abre com a password do GOD Mode. */
import { DurableObject } from 'cloudflare:workers';

const PUBLICA = '8c61feb4660303739c8836aabf1ecd14dd8be989382a3f66098edec73a6d4862';
const LISTA = 'https://raw.githubusercontent.com/nmscl/licencas/HEAD/estado.json';
const APPS = ['GTR', 'CMT', 'FRM', 'ESC', 'EDC', 'PTV'];
/* versão mínima dos termos, por aplicação, para guardar a cópia fechada da password. Sem entrada, nunca se guarda. */
const COPIA = { GTR: 3, EDC: 2 };
const ABC = '0123456789ABCDEFGHJKMNPQRSTVWXYZ', MIN = 60000, DIA = 86400000, EPOCA = Date.UTC(2020, 0, 1);
const DEMO = 5 * DIA, TOKEN = 90 * DIA, TOKEN_GOD = 2 * 60 * MIN, PARTE = 500000, MAX_SECCAO = 12e6, MAX_CONTA = 40e6;
const utf8 = s => new TextEncoder().encode(s), hex = b => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g) || [], x => parseInt(x, 16));
const unb64 = s => JSON.parse(decodeURIComponent(escape(atob(s))));
const junta = (...l) => { const r = new Uint8Array(l.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of l) { r.set(x, p); p += x.length; } return r; };
const acaso = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async (alg, b) => new Uint8Array(await crypto.subtle.digest(alg, typeof b === 'string' ? utf8(b) : b));
const enc = b => { let bits = 0, v = 0, o = ''; for (const x of b) { v = (v << 8) | x; bits += 8; while (bits >= 5) { bits -= 5; o += ABC[(v >> bits) & 31]; } v &= (1 << bits) - 1; } return bits ? o + ABC[(v << (5 - bits)) & 31] : o; };
const dec = s => { let bits = 0, v = 0; const o = []; for (const c of s) { const n = ABC.indexOf(c); if (n < 0) return null; v = (v << 5) | n; bits += 5; if (bits >= 8) { bits -= 8; o.push((v >> bits) & 255); } v &= (1 << bits) - 1; } return new Uint8Array(o); };
const limpa = s => String(s || '').toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1').replace(/U/g, 'V');
const igual = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };

let pub = null;
async function verifica(env, texto, assinatura) {
  const h = env.PUBLICA || PUBLICA;
  if (!pub || pub.h !== h) pub = { h, k: await crypto.subtle.importKey('raw', unhex(h), { name: 'Ed25519' }, false, ['verify']) };
  return crypto.subtle.verify({ name: 'Ed25519' }, pub.k, assinatura, texto);
}

/* código da conta, com a regra "conta|id" do formato NL */
const bytesConta = async (app, id) => (await sha('SHA-512', `NL-DISPOSITIVO|${app}|conta|${id}`)).slice(0, 5);
async function codigoConta(app, id) {
  const d = await bytesConta(app, id), s = enc((await sha('SHA-512', junta(utf8(`NL-SOMA|${app}|`), d))).slice(0, 2)).slice(0, 2), t = enc(d) + s;
  return `${app}-${t.slice(0, 5)}-${t.slice(5)}`;
}
/* chave NL dentro de uma mensagem: { app, serie, sessoes, dev, fim, key } ou null */
async function leNL(env, texto) {
  const re = /NL[\s-]*([0-9A-Z]{3})[\s-]+([0-9A-Z][0-9A-Z\s-]+)/ig; let m;
  while ((m = re.exec(texto))) {
    const app = limpa(m[1]), s = limpa(m[2]).slice(0, 127), b = s.length === 127 ? dec(s) : null;
    if (b && b.length === 79 && b[0] === 2 && await verifica(env, junta(utf8(`NL-LICENCA|${app}|`), b.subarray(0, 15)), b.subarray(15))) {
      const e = b[9] * 256 + b[10];
      return { app, serie: `${app}-${hex(b.subarray(11, 15))}`, sessoes: b[1], dev: hex(b.subarray(2, 7)), fim: e === 65535 ? 0 : EPOCA + (e + 1) * DIA + 12 * 3600000, key: `NL-${app}-${s.match(/.{1,6}/g).join('-')}` };
    }
    re.lastIndex = m.index + 2;
  }
  return null;
}

/* chave antiga do Gestor de Treino 2027, presa a um equipamento: passa para a primeira conta que a usar */
async function leGT27(env, texto) {
  const m = /GT27[\s-]*[0-9A-Z\s-]+/i.exec(texto), s = m ? limpa(m[0]).slice(4, 129) : '', b = s.length === 125 ? dec(s) : null;
  if (!b || b.length !== 78 || b[0] !== 1 || !await verifica(env, junta(utf8('GT2027-CHAVE|'), b.subarray(0, 14)), b.subarray(14))) return null;
  return { app: 'GTR', serie: `GT27-${hex(b.subarray(10, 14))}`, sessoes: 0, dev: '', livre: true, fim: EPOCA + (b[8] * 256 + b[9] + 1) * DIA + 12 * 3600000, key: 'GT27-' + s.match(/.{1,6}/g).join('-') };
}

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type, authorization, x-versao', 'access-control-allow-methods': 'GET, POST, PUT, OPTIONS', 'access-control-expose-headers': 'x-versao', 'access-control-max-age': '86400', 'cache-control': 'no-store' };
const ESTADO = { pedido: 400, sessao: 401, licenca: 402, dados: 401, proibido: 403, assinatura: 403, bloqueada: 403, existe: 409, equipamento: 409, versao: 409, relogio: 409, repetido: 409, chave: 422, grande: 413, tentativas: 429 };
const responde = (o, status) => Response.json(o, { status: status || (o.erro ? ESTADO[o.erro] || 400 : 200), headers: CORS });
/* Sem recuo: se a jurisdição não existir, o servidor falha em vez de guardar os dados noutro sítio. LOCAL só existe nos testes. */
const ue = (env, ns) => env.LOCAL === 'sim' ? ns : ns.jurisdiction('eu');
const dir = env => { const n = ue(env, env.DIR); return n.get(n.idFromName('contas')); };
const dados = (env, id) => { const n = ue(env, env.DADOS); return n.get(n.idFromName(id)); };
const SEC = /^[a-z0-9-]{1,40}$/, HEX64 = /^[0-9a-f]{64}$/, ID = /^[0-9a-f]{32}$/;

let lista = { t: 0, texto: '' };
async function vaiLista(env) {
  if (Date.now() - lista.t < 10 * MIN) return lista.texto;
  lista.t = Date.now();
  try { const r = await fetch((env.LISTA || LISTA) + '?t=' + Math.floor(Date.now() / MIN), { signal: AbortSignal.timeout(4000) }); if (r.ok) { const j = JSON.parse(await r.text()); if (j.tipo === 'nl-estado' && /^[0-9a-f]{128}$/.test(j.assinatura) && await verifica(env, utf8('NL-ESTADO|' + j.dados), unhex(j.assinatura))) lista.texto = j.dados; } } catch (e) { /* fica a anterior */ }
  return lista.texto;
}

async function leSeccao(d, sec) {
  const s = await d.info(sec); if (!s) return new Response(null, { status: 204, headers: { ...CORS, 'x-versao': '0' } });
  const partes = []; for (let i = 0; i < s.n; i++) partes.push(await d.parte(sec, s.v, i));
  if (partes.some(x => x === null)) return responde({ erro: 'versao', v: s.v }); // mudou a meio da leitura
  return new Response(junta(...partes.map(x => new Uint8Array(x))), { headers: { ...CORS, 'content-type': 'application/json; charset=utf-8', 'x-versao': String(s.v) } });
}
async function poeSeccao(req, d, sec, forcar) {
  const v = +req.headers.get('x-versao'); if (!Number.isInteger(v) || v < 0) return responde({ erro: 'pedido' });
  if (+(req.headers.get('content-length') || 0) > MAX_SECCAO) return responde({ erro: 'grande' });
  const b = new Uint8Array(await req.arrayBuffer()); if (b.length > MAX_SECCAO) return responde({ erro: 'grande' });
  const r = await d.poe(sec, v, b, forcar); return responde(r);
}

/* ficheiro fechado com a password do GOD Mode: só sai depois de entrar e só se abre no equipamento do Nuno */
const godCofre = c => c && c.v === 1 && /^[0-9a-f]{16}$/.test(c.id) && /^[0-9a-f]{64}$/.test(c.pub) && [c.sal, c.iv, c.c].every(x => typeof x === 'string' && x.length <= 8000 && /^[A-Za-z0-9+/=]+$/.test(x)) ? { v: 1, id: c.id, pub: c.pub, sal: c.sal, iv: c.iv, c: c.c } : null;
/* RSA-OAEP 3072 em base64 (384 bytes) e o número da chave pública usada */
const copiaPw = c => c && c.v === 1 && /^[0-9a-f]{16}$/.test(c.id) && typeof c.c === 'string' && /^[A-Za-z0-9+/]{512}$/.test(c.c) ? { v: 1, id: c.id, c: c.c } : null;
const guardada = t => { try { return JSON.parse(t); } catch (e) { return null; } };
const versaoTermos = a => Math.max(0, ...[...String(a || '').matchAll(/(?:^|; )termos-(\d{1,6}) /g)].map(m => +m[1]));
const podeCopia = c => !!COPIA[c.app] && versaoTermos(c.aviso) >= COPIA[c.app];
export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    try { return await trata(req, env); } catch (e) { console.error(e); return responde({ erro: 'servidor' }, 500); }
  }
};

async function trata(req, env) {
  const c = new URL(req.url).pathname.split('/').slice(1), D = dir(env), tok = (/^Bearer ([0-9a-f]{64})$/.exec(req.headers.get('authorization') || '') || [])[1] || '';
  const ip = hex((await sha('SHA-256', 'ip|' + (req.headers.get('cf-connecting-ip') || 'local'))).slice(0, 8));
  if (!c[0]) return responde({ servico: 'nl-contas', v: 1 });
  const eGod = c[0] === 'god';

  if (c[0] === 'dados' && c.length === 2 && SEC.test(c[1])) {
    const q = await D.quem(tok, await vaiLista(env)); if (q.erro) return responde(q);
    if (req.method === 'GET') return leSeccao(dados(env, q.id), c[1]);
    if (req.method === 'PUT') return q.pode ? poeSeccao(req, dados(env, q.id), c[1], false) : responde({ erro: 'licenca' });
  }
  if (eGod && c[1] === 'dados' && c.length === 4 && ID.test(c[2]) && SEC.test(c[3])) {
    const q = await D.godAbre(tok, c[2], req.method === 'PUT' ? 'alterou' : 'viu'); if (q.erro) return responde(q);
    return req.method === 'GET' ? leSeccao(dados(env, c[2]), c[3]) : req.method === 'PUT' ? poeSeccao(req, dados(env, c[2]), c[3], new URL(req.url).searchParams.has('repor')) : responde({ erro: 'pedido' });
  }
  if (req.method !== 'POST' || c.length !== 2) return responde({ erro: 'pedido' }, 404);
  if (+(req.headers.get('content-length') || 0) > 100000) return responde({ erro: 'grande' });
  let p; try { p = JSON.parse(await req.text() || '{}'); } catch (e) { return responde({ erro: 'pedido' }); }
  if (!p || typeof p !== 'object') return responde({ erro: 'pedido' });

  if (c[0] === 'conta') {
    if (c[1] === 'criar') return responde(await D.criar(p, ip));
    if (c[1] === 'entrar') return responde(await D.entrar(p, ip));
    if (c[1] === 'sair') return responde(await D.sair(tok));
    if (c[1] === 'estado') { const r = await D.estado(tok, await vaiLista(env)); if (!r.erro) r.seccoes = await dados(env, r.id).versoes(); return responde(r); }
    if (c[1] === 'ativar') { const texto = String(p.chave || '').slice(0, 5000); const k = await leNL(env, texto) || await leGT27(env, texto); return responde(k ? await D.ativar(tok, k, await vaiLista(env)) : { erro: 'chave', motivo: 'invalida' }); }
    if (c[1] === 'password') return responde(await D.mudaPassword(tok, p, ip));
    if (c[1] === 'termos') return responde(await D.termos(tok, p, ip));
    if (c[1] === 'apagar') { const r = await D.apagar(tok, p, ip); if (!r.erro) await dados(env, r.id).apaga(); return responde(r); }
  }
  if (eGod) {
    if (c[1] === 'definir') {
      if (typeof p.dados !== 'string' || !/^[0-9a-f]{128}$/.test(p.assinatura) || !await verifica(env, utf8('NL-CONTAS|' + p.dados), unhex(p.assinatura))) return responde({ erro: 'assinatura' });
      const o = unb64(p.dados); if (!(Math.abs(o.t - Date.now()) <= 5 * MIN)) return responde({ erro: 'relogio', agora: Date.now() });
      return responde(await D.godDefinir(o));
    }
    if (c[1] === 'entrar') return responde(await D.godEntrar(p, ip));
    if (c[1] === 'sair') return responde(await D.sair(tok));
    if (c[1] === 'contas') return responde(await D.godContas(tok));
    if (c[1] === 'seccoes' && ID.test(p.id)) { const q = await D.godAbre(tok, p.id, 'viu'); return responde(q.erro ? q : { seccoes: await dados(env, p.id).versoes() }); }
    if (['password', 'ver-password', 'bloquear', 'repor', 'copia', 'acessos'].includes(c[1])) return responde(await D.godMuda(tok, c[1], p));
    if (c[1] === 'apagar' && ID.test(p.id)) { const r = await D.godMuda(tok, 'apagar', p); if (!r.erro) await dados(env, p.id).apaga(); return responde(r); }
  }
  return responde({ erro: 'pedido' }, 404);
}

/* Um objeto por conta: os dados de um cliente nunca estão na mesma base que os de outro. */
export class Dados extends DurableObject {
  constructor(ctx, env) { super(ctx, env); this.sql = ctx.storage.sql; this.cria(); }
  cria() {
    this.sql.exec('CREATE TABLE IF NOT EXISTS seccoes (nome TEXT PRIMARY KEY, v INTEGER, n INTEGER, bytes INTEGER, em INTEGER) WITHOUT ROWID');
    this.sql.exec('CREATE TABLE IF NOT EXISTS partes (nome TEXT, i INTEGER, b BLOB, PRIMARY KEY (nome, i))');
  }
  info(nome) { return this.sql.exec('SELECT v, n FROM seccoes WHERE nome = ?', nome).toArray()[0] || null; }
  parte(nome, v, i) { const s = this.info(nome); return s && s.v === v ? this.sql.exec('SELECT b FROM partes WHERE nome = ? AND i = ?', nome, i).toArray()[0].b : null; }
  versoes() { const o = {}; for (const s of this.sql.exec('SELECT nome, v, bytes, em FROM seccoes')) o[s.nome] = { v: s.v, bytes: s.bytes, em: s.em }; return o; }
  poe(nome, v, b, forcar) {
    const s = this.info(nome), atual = s ? s.v : 0; if (!forcar && atual !== v) return { erro: 'versao', v: atual };
    const total = this.sql.exec('SELECT COALESCE(SUM(bytes), 0) t, COUNT(*) c FROM seccoes WHERE nome <> ?', nome).one(); if (total.t + b.length > MAX_CONTA || total.c >= 60) return { erro: 'grande' };
    const n = Math.ceil(b.length / PARTE);
    this.ctx.storage.transactionSync(() => {
      this.sql.exec('DELETE FROM partes WHERE nome = ? AND i >= ?', nome, n);
      for (let i = 0; i < n; i++) this.sql.exec('INSERT INTO partes (nome, i, b) VALUES (?, ?, ?) ON CONFLICT (nome, i) DO UPDATE SET b = excluded.b', nome, i, b.slice(i * PARTE, (i + 1) * PARTE).buffer);
      this.sql.exec('INSERT INTO seccoes (nome, v, n, bytes, em) VALUES (?, ?, ?, ?, ?) ON CONFLICT (nome) DO UPDATE SET v = excluded.v, n = excluded.n, bytes = excluded.bytes, em = excluded.em', nome, atual + 1, n, b.length, Date.now());
    });
    return { v: atual + 1 };
  }
  async apaga() { await this.ctx.storage.deleteAll(); this.cria(); return true; }
}

/* Quem existe, quem entrou, licenças e registo dos acessos GOD Mode. Não guarda dados das aplicações. */
export class Diretorio extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env); this.sql = ctx.storage.sql; const x = s => this.sql.exec(s);
    x('CREATE TABLE IF NOT EXISTS contas (id TEXT PRIMARY KEY, app TEXT, util TEXT, sal TEXT, h TEXT, codigo TEXT, equip TEXT, criada INTEGER, demo INTEGER, aviso TEXT, chave TEXT, serie TEXT, sessoes INTEGER, fim INTEGER, bloq INTEGER DEFAULT 0, entrou INTEGER) WITHOUT ROWID');
    if (!this.um("SELECT 1 x FROM pragma_table_info('contas') WHERE name = 'copia'")) x('ALTER TABLE contas ADD COLUMN copia TEXT');
    x('CREATE UNIQUE INDEX IF NOT EXISTS u_util ON contas (app, util)');
    x('CREATE INDEX IF NOT EXISTS i_equip ON contas (app, equip)');
    x('CREATE UNIQUE INDEX IF NOT EXISTS u_serie ON contas (serie) WHERE serie IS NOT NULL');
    x('CREATE TABLE IF NOT EXISTS entradas (h TEXT PRIMARY KEY, conta TEXT, fim INTEGER) WITHOUT ROWID');
    x('CREATE TABLE IF NOT EXISTS falhas (k TEXT PRIMARY KEY, n INTEGER, desde INTEGER) WITHOUT ROWID');
    x('CREATE TABLE IF NOT EXISTS acessos (n INTEGER PRIMARY KEY AUTOINCREMENT, conta TEXT, em INTEGER, que TEXT)');
    if (!this.um("SELECT 1 x FROM pragma_table_info('acessos') WHERE name = 'util'")) x('ALTER TABLE acessos ADD COLUMN util TEXT');
    x('CREATE INDEX IF NOT EXISTS i_acessos ON acessos (conta, em)');
    x('CREATE TABLE IF NOT EXISTS conf (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID');
  }
  um(s, ...a) { return this.sql.exec(s, ...a).toArray()[0] || null; }
  conf(k) { const r = this.um('SELECT v FROM conf WHERE k = ?', k); return r ? r.v : null; }
  poe(k, v) { this.sql.exec('INSERT INTO conf (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v', k, v); }
  /* contador com janela; devolve true se passou o limite */
  cheio(k, max, janela) { const r = this.um('SELECT n, desde FROM falhas WHERE k = ?', k); return !!r && Date.now() - r.desde < janela && r.n >= max; }
  conta(k, janela) {
    const a = Date.now(), r = this.um('SELECT n, desde FROM falhas WHERE k = ?', k), novo = !r || a - r.desde >= janela;
    this.sql.exec('INSERT INTO falhas (k, n, desde) VALUES (?, 1, ?) ON CONFLICT (k) DO UPDATE SET n = ?, desde = ?', k, a, novo ? 1 : r.n + 1, novo ? a : r.desde);
    this.sql.exec('DELETE FROM falhas WHERE desde < ?', a - DIA);
  }
  mistura(sal, ph) { return sha('SHA-512', `NL-CONTA|${sal}|${ph}`).then(hex); }
  /* Conta a tentativa antes de esperar pela verificação, para pedidos em paralelo não passarem o limite. */
  async confere(quem, ip, sal, h, ph, max, maxGeral) {
    const k = `${quem}|${ip}`; if (this.cheio(k, max, 15 * MIN) || this.cheio(quem, maxGeral, 60 * MIN) || this.cheio('ip|' + ip, 40, 15 * MIN)) return 'tentativas';
    this.conta(k, 15 * MIN); this.conta(quem, 60 * MIN); this.conta('ip|' + ip, 15 * MIN);
    const certo = igual(await this.mistura(sal || 'x', ph), h || '0'.repeat(128)) && !!h; if (!certo) return 'dados';
    for (const x of [k, 'ip|' + ip]) this.sql.exec('UPDATE falhas SET n = n - 1 WHERE k = ?', x); this.sql.exec('DELETE FROM falhas WHERE k = ?', k); this.sql.exec('UPDATE falhas SET n = n - 1 WHERE k = ?', quem);
    return '';
  }
  async abre(conta, dura) { const t = acaso(32); this.sql.exec('INSERT INTO entradas (h, conta, fim) VALUES (?, ?, ?)', hex(await sha('SHA-256', t)), conta, Date.now() + dura); this.sql.exec('DELETE FROM entradas WHERE fim < ?', Date.now()); return t; }
  async entrada(tok) { return HEX64.test(tok) ? this.um('SELECT h, conta, fim FROM entradas WHERE h = ? AND fim > ?', hex(await sha('SHA-256', tok)), Date.now()) : null; }

  /* aplica a lista de chaves eliminadas: a chave sai e começa uma demo nova, uma vez */
  licenca(c, texto) {
    const l = this.eliminadas(texto), a = Date.now();
    if (c.serie && l.has(c.serie)) { c.chave = c.serie = null; c.sessoes = c.fim = 0; c.demo = a + DEMO; this.sql.exec('UPDATE contas SET chave = NULL, serie = NULL, sessoes = 0, fim = 0, demo = ? WHERE id = ?', c.demo, c.id); }
    if (c.serie) return { modo: !c.fim || c.fim > a ? 'ativa' : 'terminada', fim: c.fim, sessoes: c.sessoes, chave: c.chave };
    return { modo: c.demo > a ? 'demo' : 'demo-terminada', fim: c.demo };
  }
  eliminadas(texto) {
    if (this.lista === undefined) { const v = this.conf('lista'); this.lista = v ? unb64(v) : null; }
    if (texto && texto !== this.texto) { this.texto = texto; const n = unb64(texto); if (!this.lista || n.seq > this.lista.seq) { this.lista = n; this.poe('lista', texto); } }
    return new Set(this.lista ? this.lista.eliminadas : []);
  }
  valida(p) { p.util = String(p.util || '').trim().toLowerCase(); return APPS.includes(p.app) && /^[a-z0-9][a-z0-9._@-]{2,59}$/.test(p.util) && HEX64.test(p.ph); }
  publico(c, texto) { return { id: c.id, app: c.app, util: c.util, codigo: c.codigo, criada: c.criada, licenca: this.licenca(c, texto), ...(COPIA[c.app] ? { termos: versaoTermos(c.aviso), copia: c.copia ? JSON.parse(c.copia).id : '' } : {}) }; }

  async criar(p, ip) {
    if (!this.valida(p) || !HEX64.test(p.equip) || typeof p.aviso !== 'string' || !/^[\w.-]{1,20}$/.test(p.aviso)) return { erro: 'pedido' };
    const id = acaso(16), sal = acaso(16), h = await this.mistura(sal, p.ph), codigo = await codigoConta(p.app, id), a = Date.now();
    /* daqui até ao INSERT não há esperas: dois pedidos ao mesmo tempo não criam duas contas */
    if (p.app !== 'GTR' && this.um('SELECT 1 x FROM contas WHERE app = ? AND equip = ?', p.app, p.equip)) return { erro: 'equipamento' };
    if (this.um('SELECT 1 x FROM contas WHERE app = ? AND util = ?', p.app, p.util)) return { erro: 'existe' };
    if (this.cheio('criar|' + ip, 5, DIA)) return { erro: 'tentativas' };
    this.conta('criar|' + ip, DIA);
    this.sql.exec('INSERT INTO contas (id, app, util, sal, h, codigo, equip, criada, demo, aviso, sessoes, fim, entrou) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)', id, p.app, p.util, sal, h, codigo, p.equip, a, a + DEMO, p.aviso + ' ' + new Date(a).toISOString(), a);
    this.poeCopia(id, p.copia);
    return { token: await this.abre(id, TOKEN), conta: this.publico(this.um('SELECT * FROM contas WHERE id = ?', id)) };
  }
  async entrar(p, ip) {
    if (!this.valida(p)) return { erro: 'dados' };
    const c = this.um('SELECT * FROM contas WHERE app = ? AND util = ?', p.app, p.util), e = await this.confere(`${p.app}|${p.util}`, ip, c && c.sal, c && c.h, p.ph, 8, 60);
    if (e) return { erro: e }; if (c.bloq) return { erro: 'bloqueada' };
    this.sql.exec('UPDATE contas SET entrou = ? WHERE id = ?', Date.now(), c.id);
    return { token: await this.abre(c.id, TOKEN), conta: this.publico(c) };
  }
  async sair(tok) { const e = await this.entrada(tok); if (e) this.sql.exec('DELETE FROM entradas WHERE h = ?', e.h); return { ok: true }; }
  async dono(tok) {
    const e = await this.entrada(tok); if (!e || e.conta === 'god') return { erro: 'sessao' };
    const c = this.um('SELECT * FROM contas WHERE id = ?', e.conta); if (!c) return { erro: 'sessao' }; if (c.bloq) return { erro: 'bloqueada' };
    if (e.fim - Date.now() < TOKEN - DIA) this.sql.exec('UPDATE entradas SET fim = ? WHERE h = ?', Date.now() + TOKEN, e.h);
    if (Date.now() - c.entrou > 10 * MIN) this.sql.exec('UPDATE contas SET entrou = ? WHERE id = ?', Date.now(), c.id);
    c.entrada = e.h; return c;
  }
  async quem(tok, texto) { const c = await this.dono(tok); return c.erro ? c : { id: c.id, pode: ['ativa', 'demo'].includes(this.licenca(c, texto).modo) }; }
  async estado(tok, texto) {
    const c = await this.dono(tok); if (c.erro) return c;
    return this.publico(c, texto);
  }
  async ativar(tok, k, texto) {
    const c = await this.dono(tok); if (c.erro) return c; const dev = hex(await bytesConta(c.app, c.id));
    /* uma chave desta conta, ou uma chave de outro tipo (várias sessões, GT27, ou do Gestor IPTV, presa ao código do computador) que ainda não esteja noutra conta */
    if (k.app !== c.app || (k.dev !== dev && !k.sessoes && !k.livre && c.app !== 'PTV') || this.um('SELECT 1 x FROM contas WHERE serie = ? AND id <> ?', k.serie, c.id)) return { erro: 'chave', motivo: 'outra-conta' };
    if (this.eliminadas(texto).has(k.serie)) return { erro: 'chave', motivo: 'eliminada' };
    if (k.fim && k.fim < Date.now()) return { erro: 'chave', motivo: 'terminada' };
    if (c.serie && c.serie !== k.serie && (!c.fim || (k.fim && k.fim < c.fim)) && this.licenca(c, texto).modo === 'ativa') return { erro: 'chave', motivo: 'mais-curta' };
    this.sql.exec('UPDATE contas SET chave = ?, serie = ?, sessoes = ?, fim = ? WHERE id = ?', k.key, k.serie, k.sessoes, k.fim, c.id);
    return this.publico(this.um('SELECT * FROM contas WHERE id = ?', c.id), texto);
  }
  async mudaPassword(tok, p, ip) {
    const c = await this.dono(tok); if (c.erro) return c; if (!HEX64.test(p.ph) || !HEX64.test(p.nova)) return { erro: 'pedido' };
    const e = await this.confere(`${c.app}|${c.util}`, ip, c.sal, c.h, p.ph, 8, 60); if (e) return { erro: e };
    await this.poePassword(c.id, p.nova, c.entrada, p.copia); return { ok: true };
  }
  /* guarda a cópia fechada, só se a conta já aceitou os termos que a permitem */
  poeCopia(id, copia) { const c = this.um('SELECT app, aviso FROM contas WHERE id = ?', id), k = c && podeCopia(c) ? copiaPw(copia) : null; this.sql.exec('UPDATE contas SET copia = ? WHERE id = ?', k ? JSON.stringify(k) : null, id); }
  /* o cliente aceita termos novos; com a password à mão, junta a cópia fechada dela */
  async termos(tok, p, ip) {
    const c = await this.dono(tok); if (c.erro) return c; const v = versaoTermos(p.aviso + ' '); if (!COPIA[c.app] || typeof p.aviso !== 'string' || !/^termos-\d{1,6}$/.test(p.aviso)) return { erro: 'pedido' };
    if (p.copia !== undefined) { if (!HEX64.test(p.ph) || !copiaPw(p.copia)) return { erro: 'pedido' }; const e = await this.confere(`${c.app}|${c.util}`, ip, c.sal, c.h, p.ph, 8, 60); if (e) return { erro: e }; }
    /* daqui para baixo não há esperas; se a password mudou entretanto, a cópia já não serve */
    const n = this.um('SELECT * FROM contas WHERE id = ?', c.id); if (!n) return { erro: 'sessao' };
    if (v > versaoTermos(n.aviso)) this.sql.exec('UPDATE contas SET aviso = ? WHERE id = ?', `${n.aviso ? n.aviso + '; ' : ''}${p.aviso} ${new Date().toISOString()}`, c.id);
    if (p.copia !== undefined && n.h === c.h) this.poeCopia(c.id, p.copia);
    return this.publico(this.um('SELECT * FROM contas WHERE id = ?', c.id));
  }
  async poePassword(id, ph, menos, copia) { const sal = acaso(16), h = await this.mistura(sal, ph); this.sql.exec('UPDATE contas SET sal = ?, h = ? WHERE id = ?', sal, h, id); this.poeCopia(id, copia); /* sem cópia nova, a antiga sai */ this.sql.exec('DELETE FROM entradas WHERE conta = ? AND h <> ?', id, menos || ''); }
  async apagar(tok, p, ip) {
    const c = await this.dono(tok); if (c.erro) return c; if (!HEX64.test(p.ph)) return { erro: 'pedido' };
    const e = await this.confere(`${c.app}|${c.util}`, ip, c.sal, c.h, p.ph, 8, 60); if (e) return { erro: e };
    this.tira(c.id); return { ok: true, id: c.id };
  }
  tira(id, fica) { for (const t of fica ? ['entradas'] : ['entradas', 'acessos']) this.sql.exec(`DELETE FROM ${t} WHERE conta = ?`, id); this.sql.exec('DELETE FROM contas WHERE id = ?', id); }

  /* ---- GOD Mode ---- */
  async godDefinir(o) {
    const util = String(o.util || '').trim().toLowerCase(); if (!/^[a-z0-9][a-z0-9._@-]{2,59}$/.test(util) || !HEX64.test(o.ph)) return { erro: 'pedido' };
    const sal = acaso(16), h = await this.mistura(sal, o.ph), antes = JSON.parse(this.conf('god') || 'null');
    if (antes && o.t <= antes.t) return { erro: 'repetido' };
    const cofre = o.cofre ? godCofre(o.cofre) : null; if (o.cofre && !cofre) return { erro: 'pedido' };
    this.poe('god', JSON.stringify({ util, sal, h, t: o.t, cofre })); this.sql.exec("DELETE FROM entradas WHERE conta = 'god'"); return { ok: true };
  }
  async godEntrar(p, ip) {
    const g = JSON.parse(this.conf('god') || 'null'), util = String(p.util || '').trim().toLowerCase(); if (!HEX64.test(p.ph)) return { erro: 'dados' };
    const e = await this.confere('god', ip, g && g.sal, g && g.util === util ? g.h : null, p.ph, 5, 30); if (e) return { erro: e };
    this.regista('', 'entrou'); return { token: await this.abre('god', TOKEN_GOD), util, dura: TOKEN_GOD, cofre: g.cofre || null };
  }
  async god(tok) { const e = await this.entrada(tok); return !!e && e.conta === 'god'; }
  /* conta '' = ação sobre todas as contas. O registo guarda-se 24 meses. */
  regista(id, que, util, sempre) { const a = Date.now(), u = this.um('SELECT em FROM acessos WHERE conta = ? AND que = ? ORDER BY em DESC LIMIT 1', id, que); if (sempre || !id || !u || a - u.em > 10 * MIN) this.sql.exec('INSERT INTO acessos (conta, em, que, util) VALUES (?, ?, ?, ?)', id, a, que, util || null); this.sql.exec('DELETE FROM acessos WHERE em < ?', a - 730 * DIA); }
  async godAbre(tok, id, que) { if (!await this.god(tok)) return { erro: 'sessao' }; if (!this.um('SELECT 1 x FROM contas WHERE id = ?', id)) return { erro: 'pedido' }; this.regista(id, que); return { ok: true }; }
  async godContas(tok) {
    if (!await this.god(tok)) return { erro: 'sessao' };
    return { contas: this.sql.exec('SELECT * FROM contas ORDER BY app, util').toArray().map(c => ({ ...this.publico(c), bloq: c.bloq, entrou: c.entrou, aviso: c.aviso })) };
  }
  async godMuda(tok, que, p) {
    if (!await this.god(tok)) return { erro: 'sessao' };
    if (que === 'acessos') return { acessos: this.sql.exec('SELECT a.em, a.que, c.app, COALESCE(c.util, a.util) util FROM acessos a LEFT JOIN contas c ON c.id = a.conta ORDER BY a.em DESC, a.n DESC LIMIT 500').toArray() };
    if (que === 'copia') this.regista('', 'fez backup total'); if (que === 'copia') return { contas: this.sql.exec('SELECT * FROM contas').toArray() };
    if (que === 'repor') {
      const c = p.conta || {}; if (!ID.test(c.id) || !APPS.includes(c.app) || !/^[a-z0-9][a-z0-9._@-]{2,59}$/.test(c.util) || !/^[0-9a-f]{128}$/.test(c.h) || !/^[0-9a-f]{32}$/.test(c.sal)) return { erro: 'pedido' };
      const codigo = await codigoConta(c.app, c.id); if (this.um('SELECT 1 x FROM contas WHERE app = ? AND util = ? AND id <> ?', c.app, c.util, c.id)) return { erro: 'existe' };
      if (c.serie && this.um('SELECT 1 x FROM contas WHERE serie = ? AND id <> ?', c.serie, c.id)) return { erro: 'chave' };
      if (!this.um('SELECT 1 x FROM contas WHERE id = ?', c.id)) this.sql.exec('INSERT INTO contas (id, app, util, sal, h, codigo, equip, criada, demo, aviso, chave, serie, sessoes, fim, bloq, entrou) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', c.id, c.app, c.util, c.sal, c.h, codigo, String(c.equip || ''), +c.criada || 0, +c.demo || 0, String(c.aviso || ''), c.chave || null, c.serie || null, +c.sessoes || 0, +c.fim || 0, c.bloq ? 1 : 0, +c.entrou || 0), this.poeCopia(c.id, guardada(c.copia));
      this.regista(c.id, 'repôs'); return { ok: true };
    }
    const c = ID.test(p.id) && this.um('SELECT * FROM contas WHERE id = ?', p.id); if (!c) return { erro: 'pedido' };
    if (que === 'password') { if (!HEX64.test(p.ph)) return { erro: 'pedido' }; await this.poePassword(c.id, p.ph, '', p.copia); this.regista(c.id, 'mudou a password'); }
    /* cada consulta fica no registo, mesmo repetida */
    else if (que === 'ver-password') { if (!c.copia) return { copia: null }; this.regista(c.id, 'viu a password', null, true); return { copia: JSON.parse(c.copia) }; }
    else if (que === 'bloquear') { this.sql.exec('UPDATE contas SET bloq = ? WHERE id = ?', p.sim ? 1 : 0, c.id); this.regista(c.id, p.sim ? 'bloqueou' : 'desbloqueou'); }
    else if (que === 'apagar') { this.sql.exec('UPDATE acessos SET util = ? WHERE conta = ?', c.util, c.id); this.regista(c.id, 'apagou a conta', c.util); this.tira(c.id, true); }
    return { ok: true };
  }
}
