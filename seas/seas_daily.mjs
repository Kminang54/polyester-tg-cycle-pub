// $SEAS Holiday Streak daily check-in — 250 akun Solana dari SATU phrase Nilly.
// Derivasi ed25519 m/44'/501'/i'/0' i=0..249. Phrase didekripsi transient di memori saja,
// tidak pernah dicetak/ditulis. Sign message login gratis (tanpa tx, tanpa fee).
// Pakai: node seas_daily.mjs [--from 1] [--to 250] [--delay 3000] [--status-only]
import { execFileSync } from 'child_process';
import fs from 'fs';
import * as bip39 from 'bip39';
import { derivePath } from 'ed25519-hd-key';
import nacl from 'tweetnacl';
import bs58 from 'bs58';

const BASE = 'https://os.seasonsprotocol.com';
const KEY_FILE = process.env.SEAS_KEY_FILE || '/home/hatch/workspace/.nilly-enc-key';
const ENC_NILLY1 = process.env.SEAS_ENC_FILE || '/home/hatch/workspace/nilly-wallet.txt.enc';
const EXPECTED_1 = '3fzbzyZ7XjBGfbjy8ajT5yT33fG4bqZNuV9uCwYS24DH';
const STATE_FILE = process.env.SEAS_STATE_FILE || new URL('./state.json', import.meta.url).pathname;
const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';

const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const FROM = parseInt(opt('--from', '1'), 10);
const TO = parseInt(opt('--to', '250'), 10);
const DELAY = parseInt(opt('--delay', '3000'), 10);
const STATUS_ONLY = args.includes('--status-only');
const sleep = ms => new Promise(r => setTimeout(r, ms));

// --- phrase transient ---
const dec = execFileSync('openssl', ['enc', '-d', '-aes-256-cbc', '-pbkdf2', '-pass', `file:${KEY_FILE}`, '-in', ENC_NILLY1], { encoding: 'utf8', maxBuffer: 1024 * 1024 });
const mPhrase = dec.match(/Seed phrase \(12 kata\):\s*([a-z ]+)/);
if (!mPhrase) { console.error('STOP: phrase tidak ditemukan di file terenkripsi Nilly'); process.exit(2); }
const phrase = mPhrase[1].trim();
if (!bip39.validateMnemonic(phrase)) { console.error('STOP: mnemonic tidak valid'); process.exit(2); }
const seedHex = bip39.mnemonicToSeedSync(phrase).toString('hex');

function wallet(i) { // i = 0-based
  const derived = derivePath(`m/44'/501'/${i}'/0'`, seedHex);
  const kp = nacl.sign.keyPair.fromSeed(derived.key);
  return { kp, address: bs58.encode(Buffer.from(kp.publicKey)) };
}
if (wallet(0).address !== EXPECTED_1) { console.error('STOP: alamat akun 1 tidak cocok dengan catatan'); process.exit(2); }

// --- state (device id per akun dari header server; tanpa token sesi) ---
let state = {};
try { state = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')); } catch {}
const saveState = () => fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 1), { mode: 0o600 });

async function req(path, { method = 'GET', body, cookie, device } = {}) {
  const headers = { 'user-agent': UA, accept: 'application/json', origin: BASE, referer: BASE + '/' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (cookie) headers.cookie = cookie;
  if (device) headers['x-seas-device'] = device;
  const res = await fetch(BASE + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text: json ? null : text.slice(0, 300), setCookie: res.headers.get('set-cookie'), device: res.headers.get('x-seas-device') };
}

async function login(w) {
  const ch = await req('/api/auth/challenge', { method: 'POST', body: { publicKey: w.address, purpose: 'login' } });
  if (ch.status !== 200 || !ch.json?.message || !ch.json?.nonce) throw new Error(`challenge ${ch.status} ${JSON.stringify(ch.json || ch.text)}`);
  const msg = ch.json.message;
  if (!msg.startsWith('os.seasonsprotocol.com wants you to sign in') || !msg.includes(w.address) || !msg.includes(`Nonce: ${ch.json.nonce}`))
    throw new Error('challenge message tidak sesuai format/domain/alamat');
  const sig = nacl.sign.detached(new TextEncoder().encode(msg), w.kp.secretKey);
  const auth = await req('/api/auth', { method: 'POST', body: { publicKey: w.address, signature: Array.from(sig), nonce: ch.json.nonce, label: null, provider: 'Phantom' } });
  if (auth.status !== 200) throw new Error(`auth ${auth.status} ${JSON.stringify(auth.json || auth.text)}`);
  const cookie = (auth.setCookie || '').split(';')[0];
  if (!cookie.includes('=')) throw new Error('auth ok tapi tidak ada cookie sesi');
  return cookie;
}

const pick = s => s ? {
  today: s.today, claimedToday: s.claimedToday, justClaimed: s.justClaimed ?? null,
  streak: s.streak, longestStreak: s.longestStreak, daysClaimed: s.daysClaimed,
  total: s.provisional?.total, todayReward: s.provisional?.today,
  breakdown: s.provisional?.breakdown, nextClaimAt: s.nextClaimAt,
  campaign: s.campaign, tier: s.tier ?? s.status ?? null,
  block: s.block ?? null, eligibility: s.eligibility ?? null,
  keys: Object.keys(s),
  checkinSignals: s.checkinSignals ?? null,
  verification: s.verification ?? null,
  turnstileSiteKey: s.turnstileSiteKey ?? null,
  status: s.status ?? null, offered: s.offered ?? null, days: s.days ?? null,
} : null;

async function loginRetry(w, n) {
  for (let attempt = 1; ; attempt++) {
    try { return await login(w); }
    catch (e) {
      if (/ 429 /.test(e.message) && attempt <= 5) {
        console.log(JSON.stringify({ rateLimited: true, account: n, attempt, waitSec: 70 }));
        await sleep(70000); continue;
      }
      throw e;
    }
  }
}

async function runAccount(n) { // n = 1-based
  const w = wallet(n - 1);
  const cookie = await loginRetry(w, n);
  const before = await req('/api/checkin', { cookie });
  if (before.status !== 200) throw new Error(`GET checkin ${before.status} ${JSON.stringify(before.json || before.text)}`);
  let after = before.json, posted = false, postStatus = null;
  if (!STATUS_ONLY && !before.json.claimedToday && before.json.campaign?.active) {
    const device = state[n]?.device || undefined;
    const post = await req('/api/checkin', { method: 'POST', cookie, device, body: undefined });
    postStatus = post.status; posted = true;
    if (post.device) { state[n] = { ...(state[n] || {}), device: post.device, address: w.address }; saveState(); }
    if (post.status !== 200) {
      const e = new Error(`POST checkin ${post.status} ${JSON.stringify(post.json || post.text)}`);
      e.httpStatus = post.status; e.before = pick(before.json); throw e;
    }
    after = post.json;
  }
  const rewards = await req('/api/rewards/claim', { cookie });
  return {
    account: n, address: w.address, posted, postStatus,
    before: pick(before.json), after: pick(after),
    rewardsStatus: rewards.status, rewards: rewards.json,
  };
}

const results = [];
let consecutiveFail = 0, stopped = null;
for (let n = FROM; n <= TO; n++) {
  try {
    const r = await runAccount(n);
    results.push(r); consecutiveFail = 0;
    console.log(JSON.stringify({ ok: true, account: n, posted: r.posted, postStatus: r.postStatus, today: r.after?.today, claimedToday: r.after?.claimedToday, justClaimed: r.after?.justClaimed, streak: r.after?.streak, daysClaimed: r.after?.daysClaimed, total: r.after?.total, block: r.after?.block ?? null, rewardsStatus: r.rewards?.status ?? null, claimable: r.rewards?.claimable ?? null, owed: r.rewards?.owed ?? null }));
    if (r.after?.block || r.rewards?.status === 'blocked') { stopped = `akun ${n} kena block: ${JSON.stringify(r.after?.block || r.rewards)}`; console.log('STOP_BLOCK', stopped); break; }
  } catch (e) {
    consecutiveFail++;
    results.push({ account: n, error: e.message, httpStatus: e.httpStatus || null, before: e.before || null });
    console.log(JSON.stringify({ ok: false, account: n, error: e.message, httpStatus: e.httpStatus || null, beforeClaimedToday: e.before?.claimedToday ?? null, beforeStreak: e.before?.streak ?? null, beforeTotal: e.before?.total ?? null }));
    if (e.httpStatus === 429) { stopped = `rate limit 429 di akun ${n}`; break; }
    if (consecutiveFail >= 3) { stopped = `3x gagal beruntun, terakhir akun ${n}`; break; }
  }
  if (n < TO) await sleep(DELAY);
}

const ok = results.filter(r => !r.error);
const claimed = ok.filter(r => r.after?.claimedToday);
const summary = {
  range: [FROM, TO], attempted: results.length, ok: ok.length,
  claimedToday: claimed.length,
  failed: results.filter(r => r.error).map(r => r.account),
  totalReward: claimed.reduce((a, r) => a + (r.after?.total || 0), 0),
  streaks: [...new Set(claimed.map(r => r.after?.streak))],
  today: ok[0]?.after?.today, nextClaimAt: ok[0]?.after?.nextClaimAt,
  stopped,
  at: new Date().toISOString(),
};
console.log('SUMMARY ' + JSON.stringify(summary));
fs.writeFileSync(new URL('./last_run.json', import.meta.url).pathname,
  JSON.stringify({ summary, results }, null, 1), { mode: 0o600 });
if (stopped) process.exit(3);
