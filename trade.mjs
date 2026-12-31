// Polyester — trade LTC/USDT via API (ConnectRPC) di GitHub Actions runner.
// HTTP LEWAT curl, BUKAN Node fetch (Cloudflare membedakan fingerprint TLS).
// Alur per wallet: login (SIWE) -> GetSpotConfig (symbol LTC-USDT + skala)
// -> GetBalances + equity -> 12x round trip LTC/USDT (BUY lalu SELL, market IOC)
// -> laporkan equity + volume.
// Sizing BUY memakai maxQuoteDebitScaled (belanja sampai $X USDT) — tidak butuh
// harga LTC; SELL memakai resolvedBaseQtyScaled dari respons BUY (tepat yang
// dibeli). PreviewOrder dipakai sebagai gate sebelum CreateOrder (cek saldo +
// validasi tanpa membuat order). Trade TIDAK butuh MFA/step-up (mfa: none).
// Mode (env MODE): trade (default). Wallet (env WALLETS): "1" | "1-10" | "all".
// Input: wallets-bundle.b64 + env POLYESTER_PASSPHRASE (fallback passphrase.txt bila ada).
// Output: results.json (trade-results). KEAMANAN: JWT, private key, passphrase
// TIDAK PERNAH ditulis ke log maupun results.json.
// Rujukan: ~/workspace/polyester/TRADE_API.md
import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { Wallet, verifyMessage } from 'ethers';

const API = 'https://api.testnet.polyester.com';
const HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Accept': 'application/json',
  'Accept-Language': 'en-US,en;q=0.9',
  'Content-Type': 'application/json',
  'Origin': 'https://testnet.polyester.com',
  'Referer': 'https://testnet.polyester.com/',
  'Sec-Fetch-Site': 'same-site',
  'Sec-Fetch-Mode': 'cors',
  'Sec-Fetch-Dest': 'empty',
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let tmpDir = null;
const pick = (obj, ...keys) => { for (const k of keys) { if (obj && obj[k] !== undefined && obj[k] !== null) return obj[k]; } return null; };

function curlJson(method, apiPath, { body = null, token = null, extraHeaders = {} } = {}) {
  const reqFile = path.join(tmpDir, 'req.json');
  const resFile = path.join(tmpDir, 'res.json');
  const args = ['-s', '-o', resFile, '-w', '%{http_code}', '-X', method];
  for (const [k, v] of Object.entries(HEADERS)) args.push('-H', `${k}: ${v}`);
  if (token) args.push('-H', `Authorization: Bearer ${token}`);
  for (const [k, v] of Object.entries(extraHeaders)) args.push('-H', `${k}: ${v}`);
  if (body) {
    fs.writeFileSync(reqFile, JSON.stringify(body));
    args.push('--data-binary', `@${reqFile}`);
  }
  args.push(API + apiPath);
  let code = '0';
  try {
    code = execFileSync('curl', args, { encoding: 'utf8', maxBuffer: 1024 * 1024 }).trim();
  } catch (e) {
    return { status: 0, json: null, text: `curl gagal, exit ${e.status ?? '?'}` };
  }
  let raw = '';
  try { raw = fs.readFileSync(resFile, 'utf8'); } catch { /* kosong */ }
  let json = null;
  try { json = JSON.parse(raw); } catch { /* halaman Cloudflare / non-JSON */ }
  return { status: parseInt(code, 10) || 0, json, text: raw.slice(0, 300) };
}

function decryptPk(encB64, passphrase, index) {
  const encPath = path.join(tmpDir, `w${index}.enc`);
  fs.writeFileSync(encPath, Buffer.from(encB64, 'base64'));
  let out;
  try {
    out = execFileSync('openssl', ['enc', '-d', '-aes-256-cbc', '-pbkdf2', '-pass', `pass:${passphrase}`, '-in', encPath], { encoding: 'utf8', maxBuffer: 1024 * 1024 });
  } catch (e) {
    throw new Error(`dekripsi wallet ${index} gagal (openssl exit ${e.status ?? '?'})`);
  } finally {
    try { fs.unlinkSync(encPath); } catch { /* abaikan */ }
  }
  const m = out.match(/Private key:\s*(0x[0-9a-fA-F]{64})/);
  if (!m) throw new Error('Private key line not found for wallet ' + index);
  return m[1];
}

async function loginWallet(index, encB64, passphrase) {
  const pk = decryptPk(encB64, passphrase, index);
  const wallet = new Wallet(pk);
  const address = wallet.address;
  let ch = null;
  for (const wait of [0, 35000, 70000, 140000]) {
    if (wait) await sleep(wait);
    ch = curlJson('POST', '/v1/auth/wallet-challenge', {
      body: { smart_account_address: address, signer_address: address, uri: 'https://testnet.polyester.com', purpose: 'LOGIN' },
    });
    if (ch.status === 200 && ch.json?.message) break;
    if (ch.status !== 429 && ch.status !== 403) break;
  }
  if (ch.status !== 200 || !ch.json?.message) {
    return { ok: false, address, step: 'challenge', error: `HTTP ${ch.status}` };
  }
  const signature = await wallet.signMessage(ch.json.message);
  if (verifyMessage(ch.json.message, signature).toLowerCase() !== address.toLowerCase()) {
    return { ok: false, address, step: 'sign', error: 'signature verify gagal' };
  }
  const login = curlJson('POST', '/v1/auth/login/wallet', {
    body: { smart_account_address: address, signature, message: ch.json.message },
  });
  const token = login.json?.accessToken ?? login.json?.access_token ?? null;
  if (login.status !== 200 || !token) {
    return { ok: false, address, step: 'login', error: `HTTP ${login.status}` };
  }
  const accountId = login.json?.accountId ?? login.json?.account_id ?? null;
  return { ok: true, address, token, accountId };
}

// --- Spot config: symbol LTC-USDT + skala + min notional ---
function getSpotConfig() {
  const r = curlJson('POST', '/marketdata.v1.MarketDataService/GetSpotConfig', { body: {} });
  if (r.status !== 200 || !r.json?.pairs) return { ok: false, error: `HTTP ${r.status}` };
  const pairs = r.json.pairs || [];
  const assets = r.json.assets || [];
  const ltc = pairs.find((p) => pick(p, 'symbol') === 'LTC-USDT');
  if (!ltc) return { ok: false, error: 'pair LTC-USDT tidak ada di GetSpotConfig' };
  return {
    ok: true,
    ltc: {
      symbolId: Number(pick(ltc, 'symbolId', 'symbol_id')),
      baseScale: Number(pick(ltc, 'baseQuantityScale', 'base_quantity_scale')),
      quoteScale: Number(pick(ltc, 'quoteQuantityScale', 'quote_quantity_scale')),
      minNotional: parseFloat(pick(ltc, 'minNotionalQuote', 'min_notional_quote') || '10'),
      stepSize: pick(ltc, 'stepSize', 'step_size'),
      status: pick(ltc, 'status'),
    },
    pairs, assets,
  };
}

// Decode saldo ledger {hi, lo} (128-bit) -> unit aset, skala 18 desimal TETAP.
// U128 bisa juga datang sebagai string desimal tunggal (protojson fixed64) —
// tangani keduanya. JANGAN pakai quantity_scale aset di sini: proto AssetBalance
// menegaskan saldo ledger SELALU skala 18 desimal, quantity_scale hanya untuk
// ukuran order. (Bug awal: pakai quantity_scale membuat saldo terbaca membengkak
// 10^(18-scale), sehingga fallback jual gagal karena preview menolak jumlah
// jual yang melebihi saldo asli.)
function decodeAmount(hiLo, scale) {
  try {
    let raw;
    if (typeof hiLo === 'string') raw = BigInt(hiLo);
    else {
      const hi = BigInt(String(hiLo?.hi ?? '0'));
      const lo = BigInt(String(hiLo?.lo ?? '0'));
      raw = (hi << 64n) | lo;
    }
    return Number(raw) / (10 ** scale);
  } catch { return NaN; }
}

function getBalances(token, cfg) {
  const r = curlJson('POST', '/ledger.read.v1.LedgerReadService/GetBalances', { token, body: {} });
  if (r.status !== 200 || !r.json?.balances) return { ok: false, error: `HTTP ${r.status}` };
  const byLedgerId = {};
  for (const a of cfg.assets) byLedgerId[String(pick(a, 'ledgerId', 'ledger_id'))] = a;
  const out = {};
  for (const b of r.json.balances) {
    const assetId = pick(b, 'assetId', 'asset_id');
    const asset = byLedgerId[String(assetId)];
    const code = asset ? pick(asset, 'asset', 'assetCode', 'code') : `id:${assetId}`;
    // Skala saldo ledger TETAP 18 desimal (proto AssetBalance), bukan
    // quantity_scale aset (itu hanya untuk ukuran order).
    const scale = 18;
    out[code] = {
      available: decodeAmount(b.available, scale),
      trading: decodeAmount(b.trading, scale),
      reserved: decodeAmount(b.reserved, scale),
      raw_available: b.available,
    };
  }
  return { ok: true, balances: out };
}

function getEquity(token) {
  const r = curlJson('POST', '/ledger.read.v1.LedgerReadService/GetPortfolioEquitySnapshot', { token, body: {} });
  if (r.status !== 200 || !r.json) return { ok: false, error: `HTTP ${r.status}` };
  const q = r.json.totalEquityQ;
  // totalEquityQ diskala 1e9 (Q9, sama seperti btcPriceQ) — laporkan keduanya.
  let usd = null;
  try { usd = Number(BigInt(String(q))) / 1e9; } catch { /* abaikan */ }
  return { ok: true, totalEquityQ: String(q ?? ''), equity_usd: usd };
}

function orderBody({ symbolId, side, sizing, clientOrderId }) {
  return {
    order: {
      symbolId,
      side,
      ...sizing,
      feeAsset: 'QUOTE',
      marketIoc: {},
      selfTradePreventionMode: 'EXPIRE_MAKER',
      clientOrderId,
    },
  };
}

async function previewAndCreate(token, cfg, side, sizing, tag) {
  const body = orderBody({ symbolId: cfg.ltc.symbolId, side, sizing, clientOrderId: tag });
  const pv = curlJson('POST', '/orders.v1.OrdersService/PreviewOrder', { token, body });
  const admissible = pv.json?.admissible;
  if (pv.status !== 200 || admissible !== true) {
    const reason = pick(pv.json?.rejection, 'code') || pick(pv.json, 'message') || `HTTP ${pv.status}`;
    return { ok: false, step: 'preview', error: `order ${side} tidak admissible: ${reason}` };
  }
  const cr = curlJson('POST', '/orders.v1.OrdersService/CreateOrder', { token, body });
  const orderId = pick(cr.json, 'orderId', 'order_id');
  if (cr.status !== 200 || !orderId) {
    return { ok: false, step: 'create', error: `HTTP ${cr.status}: ${(pick(cr.json?.error, 'message') || cr.json?.message || cr.text || '').slice(0, 120)}` };
  }
  return {
    ok: true,
    order_id: String(orderId),
    resolved_base_qty_scaled: pick(cr.json, 'resolvedBaseQtyScaled', 'resolved_base_qty_scaled'),
    submitted_max_quote_debit_scaled: pick(cr.json, 'submittedMaxQuoteDebitScaled', 'submitted_max_quote_debit_scaled'),
  };
}

// Jual 90% saldo SEMUA aset klaim (prioritas) ke USDT bila USDT kurang.
// Diubah 27 Nov 01:52 WIB: sebelumnya hanya 50% dari SATU aset — tidak cukup
// untuk buy $250 (wallet cuma ~$60 USDT; 50% satu aset ~$60-75, total ~$120).
// Sekarang jual 90% dari SEMUA aset klaim (ARB/XRP/BNB/AVAX/TRX/DOGE) supaya
// USDT mencapai ~$250+ dan buy $250 bisa jalan. Aset klaim adalah paper,
// besok klaim lagi ~$500. Caller hanya membaca sold.ok.
// Diubah lagi 27 Nov 02:08 WIB: tambah USDC ke prioritas — klaim memberi 125 USDC
// ($125) yang sebelumnya TIDAK PERNAH dijual fallback; W5 run #11 tetap gagal
// karena AVAX/TRX/DOGE sudah menipis dari fallback run #7/#8, sementara USDC
// $125 masih utuh. Bila pair USDC-USDT tidak ada, kode melewatinya (continue).
// Diubah lagi 27 Nov 04:20 WIB: tambah LTC ke prioritas (PALING DEPAN) — W2 run #23
// gagal di round 3 sell ("Service temporarily unavailable"): buy $300 sudah
// tereksekusi tapi sell ditolak, jadi ~6,5 LTC (~$300) tertahan belum terjual
// dan USDT tinggal ~$140-210 (tidak cukup untuk buy $300 berikutnya). Tanpa LTC
// di fallback, trade ulang W2 akan gagal INSUFFICIENT_FUNDS di round 1.
// Tiap trade 12 round juga menyisakan ~3,9 LTC residual (~$180) — fallback
// menjual 90%-nya ke USDT bila buy preview gagal, jadi modal buy ikut naik.
async function sellToUsdt(token, cfg, balances, tagPrefix) {
  const priority = [...new Set(['LTC','USDC','BTC','ETH','SOL','XRP','ARB','BNB','AVAX','TRX','DOGE', ...Object.keys(balances)])].filter((c) => c !== 'USDT');
  const sold = [];
  for (const code of priority) {
    const pair = cfg.pairs.find((p) => pick(p, 'symbol') === `${code}-USDT`);
    const bal = balances[code]?.available;
    if (!pair || !bal || !(bal > 0)) continue;
    const baseScale = Number(pick(pair, 'baseQuantityScale', 'base_quantity_scale'));
    const step = parseFloat(pick(pair, 'stepSize', 'step_size') || '0');
    let qty = bal * 0.99;
    if (step > 0) qty = Math.floor(qty / step) * step;
    if (qty <= 0) continue;
    const qtyScaled = String(Math.round(qty * (10 ** baseScale)));
    const tag = `${tagPrefix}-sell-${code.toLowerCase()}`;
    const body = orderBody({ symbolId: Number(pick(pair, 'symbolId', 'symbol_id')), side: 'SELL', sizing: { baseQtyScaled: qtyScaled }, clientOrderId: tag });
    let pv = curlJson('POST', '/orders.v1.OrdersService/PreviewOrder', { token, body });
    let shrink = 0;
    while ((pv.status !== 200 || pv.json?.admissible !== true) && shrink < 6) {
      shrink++; qty *= 0.95; if (step > 0) qty = Math.floor(qty / step) * step; if (qty <= 0) break;
      body.order.baseQtyScaled = String(Math.round(qty * (10 ** baseScale)));
      body.order.clientOrderId = tag + '-s' + shrink;
      pv = curlJson('POST', '/orders.v1.OrdersService/PreviewOrder', { token, body });
    }
    if (pv.status !== 200 || pv.json?.admissible !== true) continue;
    const cr = curlJson('POST', '/orders.v1.OrdersService/CreateOrder', { token, body });
    const orderId = pick(cr.json, 'orderId', 'order_id');
    if (cr.status === 200 && orderId) {
      await sleep(8000);
      sold.push({ asset: code, qty, order_id: String(orderId) });
    }
  }
  if (sold.length > 0) return { ok: true, sold };
  return { ok: false, error: 'tidak ada aset klaim yang bisa dijual ke USDT' };
}

async function doTrade(index, session, cfg) {
  const { address, token, accountId } = session;
  const eq0 = getEquity(token);
  let bal0 = getBalances(token, cfg);
  if (bal0.ok) { const pre = await sellToUsdt(token, cfg, bal0.balances, `w${index}-pre`); console.log(`W${index} pre-sell nyangkut: ` + JSON.stringify(pre)); await sleep(5000); bal0 = getBalances(token, cfg); }
  const usdt0 = bal0.ok ? (bal0.balances.USDT?.available ?? 0) : 0;
  // Debit BUY = max(minNotional x 1.2, $300) — margin di atas min notional.
  // Dinaikkan dari $11 ke $250 pada 27 Nov 01:29 WIB (pengguna: volume harus TINGGI
  // untuk kejar VIP 1 = $100K/30 hari = ~$3.333/hari; $100/3 round trip = $600/hari
  // masih terlalu kecil). 8 round trip x $250 = ~$4.000/hari/wallet, di atas pace VIP 1.
  // Dinaikkan LAGI 27 Nov 03:47 WIB atas perintah pengguna ("tiap trade harus gede
  // trus jika bisa"): buy $300 x 12 round trip = ~$7.200/hari/wallet. Buy $300 masih
  // aman: fallback jual 90% aset klaim memberi ~$400-480 USDT, sisakan buffer ~$100+.
  // Saldo paper klaim ~$500/hari dan terakumulasi; uji dulu di W13.
  const d = Math.floor((Date.now() - Date.UTC(2026, 10, 27)) / 86400000);
  const rounds = 12 + d; const buyUsd = Math.max(100, Math.floor(usdt0 * 0.95 / 50) * 50); // Deployment 4: buy daily dibatasi 70% saldo USDT agar tidak INSUFFICIENT_FUNDS sesudah reset
  const buyDebitScaled = String(Math.round(buyUsd * (10 ** cfg.ltc.quoteScale)));
  const legs = [];
  let volumeUsd = 0;
  for (let round = 1; round <= rounds; round++) {
    const tagB = `w${index}-buy-${Date.now()}-${round}`;
    let buyUsdCur = buyUsd;
    let buy = await previewAndCreate(token, cfg, 'BUY', { maxQuoteDebitScaled: String(Math.round(buyUsdCur * (10 ** cfg.ltc.quoteScale))) }, tagB);
    let shrinkTries = 0; while (!buy.ok && buy.step === 'preview' && shrinkTries < 10) { shrinkTries++;
      const balNow = getBalances(token, cfg);
      if (balNow.ok) await sellToUsdt(token, cfg, balNow.balances, `w${index}-r${round}`);
      buyUsdCur = Math.max(50, Math.floor(buyUsdCur * 0.85 / 50) * 50);
      console.log(`W${index} buy insufficient, turun ke $${buyUsdCur} (coba ${shrinkTries})`);
      await sleep(5000);
      buy = await previewAndCreate(token, cfg, 'BUY', { maxQuoteDebitScaled: String(Math.round(buyUsdCur * (10 ** cfg.ltc.quoteScale))) }, tagB + '-s' + shrinkTries);
    }
    if (!buy.ok) return { index, address, ok: false, step: 'buy', error: buy.error };
    const boughtScaled = buy.resolved_base_qty_scaled;
    if (!boughtScaled) return { index, address, ok: false, step: 'buy_resolved', error: 'resolvedBaseQtyScaled kosong' };
    await sleep(5000);
    const tagS = `w${index}-sell-${Date.now()}-${round}`;
    let sellQty = BigInt(String(boughtScaled));
    let sell = await previewAndCreate(token, cfg, 'SELL', { baseQtyScaled: String(sellQty) }, tagS);
    let sellTries = 0; while (!sell.ok && sell.step === 'preview' && sellTries < 10) { sellTries++;
      sellQty = sellQty * 95n / 100n;
      console.log(`W${index} sell insufficient, qty turun ke ${sellQty} (coba ${sellTries})`);
      await sleep(3000);
      sell = await previewAndCreate(token, cfg, 'SELL', { baseQtyScaled: String(sellQty) }, tagS + '-s' + sellTries);
    }
    if (!sell.ok) return { index, address, ok: false, step: 'sell', error: sell.error, buy_order_id: buy.order_id };
    legs.push({ round, buy_order_id: buy.order_id, sell_order_id: sell.order_id, bought_scaled: String(boughtScaled) });
    volumeUsd += buyUsdCur * 2;
    console.log(`W${index} round ${round}/${rounds} OK (buy ${buy.order_id} -> sell ${sell.order_id})`);
    await sleep(5000);
  }
  const balEnd = getBalances(token, cfg);
  if (balEnd.ok) { const post = await sellToUsdt(token, cfg, balEnd.balances, `w${index}-post`); console.log(`W${index} post-sell sisa: ` + JSON.stringify(post)); await sleep(5000); }
  const eq1 = getEquity(token);
  const bal1 = getBalances(token, cfg);
  return {
    index, address, ok: true, account_id: accountId,
    equity_before_usd: eq0.ok ? eq0.equity_usd : null,
    equity_after_usd: eq1.ok ? eq1.equity_usd : null,
    usdt_before: usdt0,
    usdt_after: bal1.ok ? (bal1.balances.USDT?.available ?? null) : null,
    ltc_after: bal1.ok ? (bal1.balances.LTC?.available ?? null) : null,
    volume_usd_est: Math.round(volumeUsd * 100) / 100,
    legs,
  };
}

/* --- Grind MAKER post-only LTC-USDT (fee maker 0,08% vs taker 0,135%) --- // BUY limitGtc postOnly di best bid, tunggu fill (poll GetOrder), SELL postOnly di best ask. // Leg yang 120 dtk tidak terisi di-cancel lalu repost di harga terbaik terbaru (maks 8 attempt/leg). */ function getBook(token, cfg) {   const r = curlJson('POST', '/orderbook.v1.OrderbookService/GetOrderBook', { token, body: { symbolId: cfg.ltc.symbolId, depth: 5 } });   if (r.status !== 200 || !r.json || !r.json.bids || !r.json.bids.length || !r.json.asks || !r.json.asks.length) return { ok: false, error: 'orderbook HTTP ' + r.status };   return { ok: true, bid: r.json.bids[0], ask: r.json.asks[0] }; } function getOrder(token, orderId) {   const r = curlJson('POST', '/orders.v1.OrdersReadService/GetOrder', { token, body: { orderId: String(orderId) } });   if (r.status !== 200 || !r.json || !r.json.order) return { ok: false, error: 'GetOrder HTTP ' + r.status + ': ' + r.text };   return { ok: true, order: r.json.order }; } async function waitOrder(token, orderId, timeoutMs) {   const t0 = Date.now(); let last = null;   while (Date.now() - t0 < timeoutMs) {     const g = getOrder(token, orderId);     if (g.ok) {       last = g.order; const st = String(last.status);       if (st === 'FILLED' || st === '4') return { state: 'filled', order: last, wait_ms: Date.now() - t0 };       if (st === 'CANCELED' || st === '5' || st === 'REJECTED' || st === '6') return { state: 'terminal', order: last, wait_ms: Date.now() - t0 };     }     await sleep(2000);   }   return { state: 'timeout', order: last, wait_ms: Date.now() - t0 }; } async function makerLeg(index, token, cfg, side, qtyScaledWanted, buyUsd, round) {   const legT0 = Date.now(); const attempts = [];   for (let attempt = 1; attempt <= 14; attempt++) {     const book = getBook(token, cfg);     if (!book.ok) return { ok: false, step: 'orderbook', error: book.error, attempts, leg_ms: Date.now() - legT0 };     const bidTicks = BigInt(String(pick(book.bid, 'priceTicks', 'price_ticks'))); const askTicks = BigInt(String(pick(book.ask, 'priceTicks', 'price_ticks'))); const level = side === 'BUY' ? book.bid : book.ask;     let priceTicksBig = side === 'BUY' ? bidTicks : askTicks; if (side === 'BUY' && askTicks - bidTicks >= 20000000n) priceTicksBig += 10000000n; const priceTicks = String(priceTicksBig);     const price = Number(priceTicks) / 1e9;     let qtyScaled = qtyScaledWanted;     if (side === 'BUY') {       const step = parseFloat(cfg.ltc.stepSize || '0.000001');       const qty = Math.floor((buyUsd / price) / step) * step;       qtyScaled = String(Math.round(qty * Math.pow(10, cfg.ltc.baseScale)));     }     const tag = 'w' + index + '-m' + (side === 'BUY' ? 'b' : 's') + '-' + Date.now() + '-' + round + '-' + attempt;     const body = { order: { symbolId: cfg.ltc.symbolId, side, baseQtyScaled: qtyScaled, feeAsset: 'QUOTE', limitGtc: { priceTicks, postOnly: true }, selfTradePreventionMode: 'EXPIRE_MAKER', clientOrderId: tag } };     const pv = curlJson('POST', '/orders.v1.OrdersService/PreviewOrder', { token, body });     if (pv.status !== 200 || !pv.json || pv.json.admissible !== true) {       const reason = (pv.json && pv.json.rejection && pick(pv.json.rejection, 'code')) || (pv.json && pick(pv.json, 'message')) || ('HTTP ' + pv.status);       attempts.push({ attempt, price, preview_error: String(reason) });       if (side === 'SELL' && String(reason).includes('INSUFFICIENT')) { qtyScaledWanted = String(BigInt(qtyScaledWanted) * 95n / 100n); await sleep(3000); continue; }       return { ok: false, step: 'preview', error: side + ' maker tidak admissible: ' + reason, attempts, leg_ms: Date.now() - legT0 };     }     const cr = curlJson('POST', '/orders.v1.OrdersService/CreateOrder', { token, body });     const orderId = cr.json ? pick(cr.json, 'orderId', 'order_id') : null;     if (cr.status !== 200 || !orderId) { attempts.push({ attempt, price, create_error: 'HTTP ' + cr.status + ': ' + cr.text }); await sleep(5000); continue; }     console.log('W' + index + ' round ' + round + ' ' + side + ' maker @' + price + ' qtyScaled=' + qtyScaled + ' order=' + orderId + ' attempt=' + attempt);     const w = await waitOrder(token, orderId, 30000);     const cum = String((w.order && pick(w.order, 'cumQtyScaled', 'cum_qty_scaled')) || '0');     attempts.push({ attempt, price, order_id: String(orderId), state: w.state, status: w.order ? String(w.order.status) : null, cum_qty_scaled: cum, wait_ms: w.wait_ms, avg_price_ticks: w.order ? pick(w.order, 'avgPriceTicks', 'avg_price_ticks') : null, fee_total: w.order ? pick(w.order, 'feeTotal', 'fee_total') : null });     if (w.state === 'filled') return { ok: true, order_id: String(orderId), price, cum_qty_scaled: cum, avg_price_ticks: pick(w.order, 'avgPriceTicks', 'avg_price_ticks'), fee_total: pick(w.order, 'feeTotal', 'fee_total'), attempts, leg_ms: Date.now() - legT0 };     if (w.state === 'terminal') {       if (cum !== '0') return { ok: true, partial: true, order_id: String(orderId), price, cum_qty_scaled: cum, avg_price_ticks: pick(w.order, 'avgPriceTicks', 'avg_price_ticks'), fee_total: pick(w.order, 'feeTotal', 'fee_total'), attempts, leg_ms: Date.now() - legT0 };       await sleep(3000); continue;     }     const cx = curlJson('POST', '/orders.v1.OrdersService/CancelOrder', { token, body: { orderId: String(orderId), symbolId: cfg.ltc.symbolId } });     const w2 = await waitOrder(token, orderId, 180000);     const cum2 = String((w2.order && pick(w2.order, 'cumQtyScaled', 'cum_qty_scaled')) || cum);     attempts[attempts.length - 1].cancel_status = cx.status;     attempts[attempts.length - 1].after_cancel_state = w2.state;     attempts[attempts.length - 1].after_cancel_cum = cum2;     if (w2.state === 'filled' || cum2 !== '0') return { ok: true, partial: w2.state !== 'filled', order_id: String(orderId), price, cum_qty_scaled: cum2, avg_price_ticks: w2.order ? pick(w2.order, 'avgPriceTicks', 'avg_price_ticks') : null, fee_total: w2.order ? pick(w2.order, 'feeTotal', 'fee_total') : null, attempts, leg_ms: Date.now() - legT0 };     if (w2.state === 'timeout') { curlJson('POST', '/orders.v1.OrdersService/CancelAllOrders', { token, body: { requestId: 'w' + index + '-cx-' + Date.now() } }); await sleep(10000); continue; }   }   return { ok: false, step: 'attempts_exhausted', error: side + ' maker tidak terisi setelah 8 attempt', attempts, leg_ms: Date.now() - legT0 }; } async function doGrindMaker(index, session, cfg, rounds) {   const address = session.address, token = session.token, accountId = session.accountId;   curlJson('POST', '/orders.v1.OrdersService/CancelAllOrders', { token, body: { requestId: 'w' + index + '-pre-' + Date.now() } }); await sleep(5000); let buyUsd = 3000;   const eq0 = getEquity(token); const bal0 = getBalances(token, cfg);   const usdt0 = bal0.ok ? (bal0.balances.USDT ? bal0.balances.USDT.available : 0) : 0;   const legs = []; let volumeUsd = 0; let preSell = null; console.log('W' + index + ' grind start USDT=' + usdt0 + ' LTC=' + (bal0.ok && bal0.balances.LTC ? bal0.balances.LTC.available : 'n/a')); if (usdt0 < buyUsd + 100 && bal0.ok && bal0.balances.LTC && bal0.balances.LTC.available > 1) { const step0 = parseFloat(cfg.ltc.stepSize || '0.000001'); const qtyScaled0 = String(Math.round(Math.floor((bal0.balances.LTC.available * 0.98) / step0) * step0 * Math.pow(10, cfg.ltc.baseScale))); preSell = await makerLeg(index, token, cfg, 'SELL', qtyScaled0, buyUsd, 0); console.log('W' + index + ' pre-sell LTC maker ok=' + preSell.ok + ' error=' + (preSell.error || '-') + ' cum=' + (preSell.cum_qty_scaled || '-')); } const balStart = getBalances(token, cfg); let usdtStart = balStart.ok && balStart.balances.USDT ? balStart.balances.USDT.available : usdt0; if (true) { const soldFb = balStart.ok ? await sellToUsdt(token, cfg, balStart.balances, 'w' + index + '-prefb') : { ok: false }; console.log('W' + index + ' pre-fallback sellToUsdt: ' + JSON.stringify(soldFb)); await sleep(5000); const balStart2 = getBalances(token, cfg); if (balStart2.ok && balStart2.balances.USDT) usdtStart = balStart2.balances.USDT.available; } buyUsd = Math.max(800, Math.min(10000, Math.floor(usdtStart * 0.95 / 50) * 50)); console.log('W' + index + ' grind buyUsd=' + buyUsd + ' USDTstart=' + usdtStart); for (let round = 1; round <= rounds; round++) {     if (round % 25 === 0) { const balM = getBalances(token, cfg); if (balM.ok) await sellToUsdt(token, cfg, balM.balances, 'w' + index + '-mid' + round); }     const rT0 = Date.now();     const balR = getBalances(token, cfg); if (balR.ok && balR.balances.USDT) buyUsd = Math.max(100, Math.min(10000, Math.floor(balR.balances.USDT.available * 0.95 / 50) * 50));     let buy = await makerLeg(index, token, cfg, 'BUY', null, buyUsd, round);     let shrinkTries = 0; while (!buy.ok && buy.step === 'preview' && shrinkTries < 8) { shrinkTries++;       const balNow = getBalances(token, cfg);       const sold = balNow.ok ? await sellToUsdt(token, cfg, balNow.balances, 'w' + index + '-gr' + round) : { ok: false };       console.log('W' + index + ' fallback sellToUsdt: ' + JSON.stringify(sold)); buyUsd = Math.max(100, Math.floor(buyUsd * 0.85 / 50) * 50); console.log('W' + index + ' shrink buyUsd=' + buyUsd); await sleep(5000); buy = await makerLeg(index, token, cfg, 'BUY', null, buyUsd, round); } if (!buy.ok) { console.log('W' + index + ' round ' + round + ' buy gagal: ' + buy.error + ' lanjut'); curlJson('POST', '/orders.v1.OrdersService/CancelAllOrders', { token, body: { requestId: 'w' + index + '-rb-' + Date.now() } }); await sleep(10000); continue; }     let remaining = BigInt(buy.cum_qty_scaled);     const sellParts = []; let sellMs = 0, sellNotional = 0, sellAttempts = 0;     while (remaining > 57000000n && sellParts.length < 10) {       const s = await makerLeg(index, token, cfg, 'SELL', String(remaining), buyUsd, round);       if (!s.ok) { console.log('W' + index + ' round ' + round + ' sell gagal: ' + s.error + ' rescue'); curlJson('POST', '/orders.v1.OrdersService/CancelAllOrders', { token, body: { requestId: 'w' + index + '-rs-' + Date.now() } }); await sleep(5000); const balS = getBalances(token, cfg); if (balS.ok) await sellToUsdt(token, cfg, balS.balances, 'w' + index + '-sf' + round); remaining = 0n; break; }       sellParts.push(s); sellMs += s.leg_ms; sellAttempts += s.attempts.length;       sellNotional += (Number(s.cum_qty_scaled) / Math.pow(10, cfg.ltc.baseScale)) * ((Number(s.avg_price_ticks || 0) / 1e9) || s.price);       remaining -= BigInt(s.cum_qty_scaled);     }     if (remaining > 57000000n) console.log('W' + index + ' round ' + round + ' sisa LTC scaled ' + String(remaining));     const qty = Number(buy.cum_qty_scaled) / Math.pow(10, cfg.ltc.baseScale);     const buyNotional = qty * ((Number(buy.avg_price_ticks || 0) / 1e9) || buy.price);     volumeUsd += buyNotional + sellNotional;     const lastSell = sellParts[sellParts.length - 1];     const leg = { round, buy_order_id: buy.order_id, sell_order_ids: sellParts.map((s) => s.order_id), buy_price: buy.price, sell_price: (lastSell ? lastSell.price : null), qty, buy_notional: buyNotional, sell_notional: sellNotional, buy_ms: buy.leg_ms, sell_ms: sellMs, round_ms: Date.now() - rT0, buy_partial: !!buy.partial, buy_fee_total: buy.fee_total, sell_fee_totals: sellParts.map((s) => s.fee_total), buy_attempts: buy.attempts.length, sell_attempts: sellAttempts, buy_attempts_detail: buy.attempts, sell_attempts_detail: sellParts.flatMap((s) => s.attempts) };     legs.push(leg);     console.log('W' + index + ' grind round ' + round + '/' + rounds + ' OK buy@' + buy.price + ' sell@' + (lastSell ? lastSell.price : null) + ' qty=' + qty + ' round_ms=' + leg.round_ms);   }   const eq1 = getEquity(token); const bal1 = getBalances(token, cfg);   const totalMs = legs.reduce((a, l) => a + l.round_ms, 0);   return { index, address, ok: true, account_id: accountId, mode_rounds: rounds, buy_usd: buyUsd, pre_sell: preSell, equity_before_usd: eq0.ok ? eq0.equity_usd : null, equity_after_usd: eq1.ok ? eq1.equity_usd : null, usdt_before: usdt0, usdt_after: bal1.ok ? (bal1.balances.USDT ? bal1.balances.USDT.available : null) : null, ltc_after: bal1.ok ? (bal1.balances.LTC ? bal1.balances.LTC.available : null) : null, volume_usd_est: Math.round(volumeUsd * 100) / 100, avg_round_ms: legs.length ? Math.round(totalMs / legs.length) : null, legs }; }  
const USERNAME_TARGETS = { 1: 'singkatcerita', 2: 'kminang54', 3: 'ricisofficial4567', 4: 'crickpant25', 5: 'geri28168', 6: 'loksnnu', 7: 'mua03388', 8: 'andikaputraaa0706', 9: 'muhammadrizkynursyahputra', 10: 'mrizkynursyahputraa', 11: 'zettapriscilia', 12: 'santihipi', 13: 'fronfron705', 14: 'alifahsultan13', 15: 'rentotbb29', 16: 'jualg7611', 17: 'aambegeb', 18: 'earningmen10', 19: 'yoyomamen48', 20: 'uyahu80', 21: 'uyahhuyahh', 22: 'yuyay842', 23: 'hebrhrhr89', 24: 'kiki12345678c' };
const USERNAME_FALLBACKS = { 1: 'singkatcerita800' };
async function doUsername(index, session) {
  const { address, token, accountId } = session;
  const target = USERNAME_TARGETS[index] || null;
  if (!target) return { index, address, accountId, target, username_before: null, username_after: null, ok: false, step: 'no_target', error: 'tidak ada target username untuk wallet ini' };
  if (index === 1 && address.toLowerCase() !== '0xd62e4085ca6785a5b2c5c82edbdfab99eef90906') {
    return { index, address, accountId, target, username_before: null, username_after: null, ok: false, step: 'address_mismatch', error: 'alamat W1 tidak cocok dengan record, set username dibatalkan' };
  }
  const me0 = curlJson('GET', '/v1/auth/me', { token });
  if (me0.status !== 200 || !me0.json) return { index, address, accountId, target, username_before: null, username_after: null, ok: false, step: 'me_before', error: `HTTP ${me0.status}: ${me0.text}` };
  const before = me0.json.username || null;
  const prof0 = curlJson('GET', '/v1/auth/profile', { token });
  const unlocked = prof0.status === 200 ? (prof0.json?.usernameUnlocked ?? null) : null;
  const nextChangeAt = prof0.status === 200 ? (prof0.json?.nextUsernameChangeAt ?? null) : null;
  if (before && before.toLowerCase() === target.toLowerCase()) { console.log(`W${index} username sudah sesuai target: ${before}`); return { index, address, accountId, target, username_before: before, username_after: before, username_unlocked: unlocked, ok: true, step: 'existing' }; }
  const attempts = [];
  const names = [target, ...(USERNAME_FALLBACKS[index] ? [USERNAME_FALLBACKS[index]] : [])];
  for (const name of names) {
    const patch = curlJson('PATCH', '/v1/auth/profile', { token, body: { username: name } });
    attempts.push({ name, status: patch.status, error: patch.status === 200 ? null : patch.text });
    console.log(`W${index} PATCH username=${name} -> HTTP ${patch.status}${patch.status === 200 ? '' : ' ' + patch.text}`);
    if (patch.status === 200) {
      const me1 = curlJson('GET', '/v1/auth/me', { token });
      const after = (me1.status === 200 && me1.json?.username) || patch.json?.username || null;
      console.log(`W${index} username terverifikasi /me: ${after}`);
      return { index, address, accountId, target, username_before: before, username_after: after, username_unlocked: unlocked, attempts, ok: !!after && after.toLowerCase() === name.toLowerCase(), step: 'patched', error: after ? undefined : 'PATCH 200 tapi /me belum menunjukkan username' };
    }
    const errText = String(patch.text || '').toLowerCase();
    const nameRejected = /taken|reserved|already|exist|unique|invalid|too short|too long/.test(errText);
    if (!nameRejected) break;
  }
  if (!before && attempts.some((a) => a.status === 403 && /FEATURE_LOCKED|not unlocked/i.test(a.error || ''))) {
    const gen = curlJson('POST', '/v1/auth/profile/username-options:generate', { token, body: {} });
    console.log(`W${index} generate username options -> HTTP ${gen.status}${gen.status === 200 ? ' ' + JSON.stringify(gen.json?.usernames || []) : ' ' + gen.text}`);
    if (gen.status === 200 && gen.json?.offerToken) {
      const claim = curlJson('POST', '/v1/auth/profile/username:claim-generated', { token, body: { offerToken: gen.json.offerToken, optionIndex: 0 } });
      const generated = claim.json?.username || (gen.json.usernames || [])[0] || null;
      console.log(`W${index} claim generated ${generated} -> HTTP ${claim.status}${claim.status === 200 ? '' : ' ' + claim.text}`);
      attempts.push({ name: 'generated:' + generated, status: claim.status, error: claim.status === 200 ? null : claim.text });
      if (claim.status === 200) {
        const prof1 = curlJson('GET', '/v1/auth/profile', { token });
        const patch2 = curlJson('PATCH', '/v1/auth/profile', { token, body: { username: target } });
        console.log(`W${index} PATCH sesudah generated username=${target} -> HTTP ${patch2.status}${patch2.status === 200 ? '' : ' ' + patch2.text}`);
        attempts.push({ name: target + ' (sesudah generated)', status: patch2.status, error: patch2.status === 200 ? null : patch2.text });
        const me2 = curlJson('GET', '/v1/auth/me', { token });
        const after2 = (me2.status === 200 && me2.json?.username) || generated;
        return { index, address, accountId, target, username_before: before, username_after: after2, generated_username: generated, username_unlocked: prof1.json?.usernameUnlocked ?? null, next_username_change_at: prof1.json?.nextUsernameChangeAt ?? null, attempts, ok: !!after2 && after2.toLowerCase() === target.toLowerCase(), step: 'generated_then_patch', error: patch2.status === 200 ? undefined : `PATCH sesudah generated HTTP ${patch2.status}: ${patch2.text}` };
      }
    } else {
      attempts.push({ name: 'generate-options', status: gen.status, error: gen.text });
    }
  }
  return { index, address, accountId, target, username_before: before, username_after: before, username_unlocked: unlocked, next_username_change_at: nextChangeAt, profile_status: prof0.status, attempts, ok: false, step: 'patch', error: attempts.map((a) => `${a.name}: HTTP ${a.status} ${a.error || ''}`).join(' | ') };
}
function parseWallets(spec, all) {
  if (!spec || spec === 'all') return all;
  const out = [];
  for (const part of String(spec).split(',')) {
    const p = part.trim();
    if (p.includes('-')) {
      const [a, b] = p.split('-').map(Number);
      for (let i = a; i <= b; i++) out.push(i);
    } else if (p) out.push(Number(p));
  }
  return out.filter((i) => all.includes(i));
}

async function main() {
  const mode = process.env.MODE || 'trade';
  if (mode !== 'trade' && mode !== 'balances' && mode !== 'rewards' && mode !== 'vip' && mode !== 'fees' && mode !== 'grind' && mode !== 'grindtest' && mode !== 'cancelall' && mode !== 'checkpoints' && mode !== 'sellall' && mode !== 'username') throw new Error('MODE tidak dikenal: ' + mode);
  let passphrase = process.env.POLYESTER_PASSPHRASE || process.env.WALLET_PASSPHRASE || null;
  if (!passphrase && fs.existsSync('passphrase.txt')) passphrase = fs.readFileSync('passphrase.txt', 'utf8').trim();
  if (!passphrase) throw new Error('POLYESTER_PASSPHRASE belum di-set');
  const bundleB64 = fs.readFileSync('wallets-bundle.b64', 'utf8').trim();
  const bundle = JSON.parse(Buffer.from(bundleB64, 'base64').toString('utf8'));
  const all = Object.keys(bundle).map(Number).sort((a, b) => a - b);
  const indices = parseWallets(process.env.WALLETS || '1', all);
  console.log(`Mode trade, wallet: ${indices.map((i) => 'W' + i).join(',')}`);
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'poly-trade-'));
  const cfg = (mode === 'trade' || mode === 'grind' || mode === 'grindtest' || mode === 'fees' || mode === 'cancelall' || mode === 'sellall') ? getSpotConfig() : { ok: true, assets: [], pairs: [] };
  if (!cfg.ok) throw new Error('GetSpotConfig gagal: ' + cfg.error);
  if (cfg.ltc) console.log(`LTC-USDT symbolId=${cfg.ltc.symbolId} baseScale=${cfg.ltc.baseScale} quoteScale=${cfg.ltc.quoteScale} minNotional=$${cfg.ltc.minNotional}`);
  const results = {};
  let okCount = 0;
  for (const i of indices) {
    try {
      const lg = await loginWallet(i, bundle[String(i)], passphrase);
      if (!lg.ok) { results[i] = { index: i, address: lg.address, ok: false, step: lg.step, error: lg.error }; console.log(`W${i} login GAGAL (${lg.step}): ${lg.error}`); }
      else {
        let r;
        if (mode === 'cancelall') { const cx = curlJson('POST', '/orders.v1.OrdersService/CancelAllOrders', { token: lg.token, body: { requestId: 'w' + i + '-' + Date.now() } }); await sleep(5000); const bal = getBalances(lg.token, cfg); r = { index: i, address: lg.address, ok: cx.status === 200, step: 'cancelall', cancel_status: cx.status, cancel: cx.json, cancel_text: cx.json ? null : cx.text, balances: bal.ok ? bal.balances : null }; } else if (mode === 'fees') { const fr = curlJson('GET', '/v1/spot/fee-rates', { token: lg.token }); const ob = curlJson('POST', '/orderbook.v1.OrderbookService/GetOrderBook', { token: lg.token, body: { symbolId: cfg.ltc.symbolId, depth: 5 } }); r = { index: i, address: lg.address, account_id: lg.accountId, ok: fr.status === 200, step: 'fees', fee_status: fr.status, fee_rates: fr.json, fee_text: fr.json ? null : fr.text, ltc_cfg: cfg.ltc, ltc_pair_raw: cfg.pairs.find((p) => pick(p, 'symbol') === 'LTC-USDT') || null, pairs: cfg.pairs.map((p) => pick(p, 'symbol')), orderbook_status: ob.status, orderbook: ob.json, orderbook_text: ob.json ? null : ob.text }; } else if (mode === 'vip') { const vp = curlJson('GET', '/v1/vip/status', { token: lg.token }); const vt = curlJson('GET', '/v1/vip/tiers', { token: lg.token }); r = { index: i, address: lg.address, accountId: lg.accountId, ok: vp.status === 200, vip_status: vp.status, vip: vp.json, tiers_status: vt.status, tiers: vt.json, error: vp.status === 200 ? undefined : (vp.text || ('HTTP ' + vp.status)) }; } else if (mode === 'checkpoints') { const cp = curlJson('POST', '/checkpoints.v1.CheckpointService/ListMyCheckpoints', { token: lg.token, body: {} }); const cp2 = curlJson('GET', '/v1/checkpoints', { token: lg.token }); r = { index: i, address: lg.address, accountId: lg.accountId, ok: cp.status === 200 || cp2.status === 200, cp_status: cp.status, checkpoints: cp.json, cp_text: cp.json ? null : cp.text, cp2_status: cp2.status, checkpoints2: cp2.json, cp2_text: cp2.json ? null : cp2.text }; } else if (mode === 'rewards') { const rw = curlJson('GET', '/v1/rewards/awards', { token: lg.token }); r = { index: i, address: lg.address, accountId: lg.accountId, ok: rw.status === 200, awards_status: rw.status, awards: rw.json, error: rw.status === 200 ? undefined : (rw.text || ('HTTP ' + rw.status)) }; }
        else if (mode === 'username') r = await doUsername(i, { address: lg.address, token: lg.token, accountId: lg.accountId });
      else if (mode === 'sellall') { const bal = getBalances(lg.token, cfg); const sold = bal.ok ? await sellToUsdt(lg.token, cfg, bal.balances, 'w' + i + '-sellall') : { ok: false, error: bal.error }; await sleep(5000); const bal2 = getBalances(lg.token, cfg); r = { index: i, address: lg.address, ok: sold.ok, step: 'sellall', sold, balances_after: bal2.ok ? Object.fromEntries(Object.entries(bal2.balances).map(([k, v]) => [k, v.available])) : null }; }
        else if (mode === 'balances') { const bal = getBalances(lg.token, cfg); const eq = getEquity(lg.token); const me = curlJson('GET', '/v1/auth/me', { token: lg.token }); r = { index: i, address: lg.address, accountId: lg.accountId, username: me.json?.username || null, equity_usd: eq.ok ? eq.equity_usd : null, ok: bal.ok, balances: bal.ok ? Object.fromEntries(Object.entries(bal.balances).map(([k, v]) => [k, v.available])) : null, error: bal.ok ? undefined : bal.error }; }
        else if (mode === 'grind' || mode === 'grindtest') r = await doGrindMaker(i, { address: lg.address, token: lg.token, accountId: lg.accountId }, cfg, mode === 'grind' ? ({1:350,2:350,3:350,4:350,5:350,6:350,7:350,8:350,9:350,10:350,11:350,12:350,13:350,14:350,15:350,16:350,17:350,18:350,19:350,20:350,21:350,22:350,23:350,24:350,25:350,26:350,27:350,28:350,29:350,30:350}[i] || 60) : 10);       else r = await doTrade(i, { address: lg.address, token: lg.token, accountId: lg.accountId }, cfg);
        results[i] = r;
        if (r.ok) { okCount++; console.log(`W${i} trade OK — equity $${r.equity_before_usd} -> $${r.equity_after_usd}, volume ~$${r.volume_usd_est}`); }
        else console.log(`W${i} trade GAGAL (${r.step}): ${r.error}`);
      }
    } catch (e) {
      results[i] = { index: i, ok: false, step: 'exception', error: e.message };
      console.log(`W${i} GAGAL (exception): ${e.message}`);
    }
    if (i !== indices[indices.length - 1]) await sleep(35000);
  }
  const out = { mode, ran_at: new Date().toISOString(), ok: okCount, total: indices.length, results };
  fs.writeFileSync('results.json', JSON.stringify(out, null, 2));
  console.log(`SELESAI trade: ${okCount}/${indices.length}.`);
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

main().catch((e) => { console.error('ERROR:', e.message); process.exit(1); });
