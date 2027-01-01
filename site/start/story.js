'use strict';
// One night, one request, one seal. The scroll position moves the seal and fills the record.
const $ = s => document.querySelector(s), all = s => [...document.querySelectorAll(s)];
const scenarios = WORDS.cases, here = document.currentScript.src;
const calm = matchMedia('(prefers-reduced-motion:reduce)').matches;
let scenario = scenarios.bank, tampered = false, touched = false, approved = false, signed = null, key = null, sceneNo = -1;
const seal = (() => { try { return createSeal($('#seal')); } catch (e) { console.warn(e); return null; } })();
const flat = () => { $('#seal').hidden = true; $('#still').hidden = false; $('#lead').style.display = 'none'; };
if (!seal) flat();
$('#seal').addEventListener('webglcontextlost', flat);
// The dots of the second ring: the ML-DSA-87 signature of the public test receipt.
const second = Uint8Array.from(hybridReceipt.pqCoseHex.slice(-9254).match(/../g), h => parseInt(h, 16));

const recordText = () => JSON.stringify({ clock: '03:12', action: scenario.action, subject: tampered ? scenario.altered : scenario.subject, receiver: scenario.receiver, agent: scenario.agent, ruleText: scenario.ruleText, decision: scenario.approval });
const bytes = s => new TextEncoder().encode(s), subtle = window.crypto?.subtle;
async function makeKey() {
  for (const a of [{ name: 'Ed25519' }, { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' }]) try { return { a, ...await subtle.generateKey(a, false, ['sign', 'verify']) }; } catch { /* next */ }
  return null;
}
let turn = 0;
async function seals(fresh) {
  const mine = ++turn;
  if (subtle) {
    key ??= await makeKey();
    if (fresh) { const keep = tampered; tampered = false; const m = bytes(recordText()); tampered = keep; signed = key && new Uint8Array(await subtle.sign(key.a, key.privateKey, m)); const d = new Uint8Array(await subtle.digest('SHA-256', m)); seal?.pattern(d, second); lock?.sealed(d); }
    const ok = key && signed && await subtle.verify(key.a, key.publicKey, signed, bytes(recordText()));
    if (mine !== turn) return;
    $('#sig').textContent = !key ? WORDS.sigNone : ok ? WORDS.sigOk : WORDS.sigBad;
  } else { seal?.pattern(Uint8Array.from({ length: 32 }, (_, i) => i * 37 + 11 & 255), second); $('#sig').textContent = WORDS.sigHttps; }
}
function writeRecord() {
  for (const e of all('[data-t]')) if (e.id !== 'value') e.textContent = scenario[e.dataset.t];
  const v = $('#value'), a = scenario.subject, b = scenario.altered;
  v.replaceChildren(...(tampered ? [...b].map((c, i) => { if (c === a[i]) return c; const m = document.createElement('mark'); m.textContent = c; return m; }) : [a]));
  $('#record').classList.toggle('bad', tampered);
  $('#tamper').textContent = tampered ? WORDS.putBack : scenario.alter;
  $('#decision').textContent = approved ? scenario.approval : WORDS.held;
  $('#decision').classList.toggle('wait', !approved);
  $('#approve').disabled = approved;
  $('#approve').textContent = approved ? WORDS.approved : WORDS.approve;
  $('#rows').replaceChildren(...scenario.rows.map((r, i) => { const tr = document.createElement('tr'); tr.className = i === 2 ? 'gap' : ''; for (const t of [r, i === 2 ? WORDS.noRecord : r]) { const td = document.createElement('td'); td.textContent = t; tr.append(td); } return tr; }));
}
const alter = v => { if (v !== tampered) { tampered = v; writeRecord(); seals(false); if (sceneNo === 5) play(v ? 'cutChain' : 'run'); } };
$('#institution').onchange = e => { scenario = scenarios[e.target.value]; tampered = approved = false; writeRecord(); seals(true); };
$('#approve').onclick = () => { approved = true; writeRecord(); play('approval'); };
$('#tamper').onclick = () => { touched = true; alter(!tampered); };
let still = calm;
$('#pause').onclick = e => { still = !still; const words = still ? WORDS.move : WORDS.stop; e.target.setAttribute('aria-label', words); e.target.title = words; e.target.classList.toggle('off', still); };
if (calm) $('#pause').hidden = true;

// The mechanism. Each mode is one thing the system does; the parts move accordingly.
const LOOP = ['request', 'halt', 'approval', 'write'], LONG = { request: 2.4, halt: 2.8, approval: 2.3, write: 3.8 }, TARGET = { request: [.965, .1], halt: [.765, .07], approval: [.17, .09], write: [.52, .06] };
const mech = { mode: 'request', u: 0, speed: 1, tick: 0, gap: 0, core: 0, sun: 0, byte: 0, rim: 0, web: [0, 0, 0], press: 0, hold: 0, wave: 2, waveK: 0, scan: 0, scanK: 0, lamp: 0, t: 0 };
const play = m => { mech.mode = m; mech.u = 0; steps(); };
function steps() { all('#steps li').forEach((li, i) => { const on = LOOP[i] === mech.mode; li.classList.toggle('on', on); li.classList.toggle('wait', on && mech.mode === 'halt'); }); $('#lead').classList.toggle('wait', mech.mode === 'halt'); }
all('#steps button').forEach((b, i) => { b.onclick = () => play(LOOP[i]); });
function work(dt, loop) {
  const m = mech, bump = (a, b) => m.u < a || m.u > b ? 0 : Math.sin((m.u - a) / (b - a) * Math.PI), part = (a, b) => ease(clamp((m.u - a) / (b - a), 0, 1));
  m.u += dt; m.t += dt;
  if (loop && m.u > LONG[m.mode]) play(LOOP[(LOOP.indexOf(m.mode) + 1) % 4]);
  if (!loop && m.mode === 'request' && m.u > LONG.request) m.u = 0;
  let speed = 1, hold = 0, gap = 0;
  m.wave = 2; m.waveK = m.press = m.lamp = 0; m.scanK *= Math.exp(-dt * 2);
  if (m.mode === 'request') { speed = 1.5; m.wave = 1.12 - .24 * part(0, 1.3); m.waveK = bump(0, 2.2) * 1.3; }
  if (m.mode === 'halt') { speed = 0; hold = 1; gap = 1; m.wave = .885; m.waveK = still ? 0 : .35 + .35 * Math.sin(m.u * 5); }
  if (m.mode === 'approval') { hold = m.u > .7 ? 0 : 1; gap = 1; speed = m.u > .9 ? 3 : 0; m.press = bump(0, 1.3); m.core = -Math.PI * 2 * part(.1, 1.2); m.lamp = bump(.3, 2.3); m.wave = .9 - .75 * part(.7, 1.9); m.waveK = bump(.6, 2.2); }
  if (m.mode === 'write') { speed = 1 + 5 * (1 - part(0, 1.6)); m.scan = Math.PI * 2 * part(.1, 2.1); if (m.u < 2.1 && !still) m.scanK = 1; m.wave = .2 + 1.1 * part(2, 3.1); m.waveK = bump(1.9, 3.2) * 1.2; }
  if (m.mode === 'cutChain' || m.mode === 'dialLock') speed = 0;
  // Brakes are quick, starting is slow.
  m.speed += (speed - m.speed) * (1 - Math.exp(-dt * (speed < m.speed ? 9 : 3)));
  m.hold += (hold - m.hold) * (still ? 1 : 1 - Math.exp(-dt * 8));
  m.gap += (gap - m.gap) * (still ? 1 : 1 - Math.exp(-dt * 5));
  const d = dt * m.speed;
  m.tick += d * 2; m.byte += d * .11; m.sun -= d * .15;
  // The rim goes tooth by tooth, like the hand of a watch.
  const f = m.tick % 1, x = Math.min(1, f * 3.2) - 1; m.rim = -(Math.floor(m.tick) + 1 + x * x * (2.7 * x + 1.7)) * Math.PI / 64;
  m.web[0] -= d * .15; m.web[1] += d * .19; m.web[2] -= d * .31;
}
// The real check of a public test receipt with two signatures. Its code comes with the first press.
let tool;
const load = () => tool ??= new Promise((ok, no) => { const s = document.createElement('script'); s.src = new URL('check.js', here); s.onload = ok; s.onerror = () => { tool = undefined; no(Error('check.js')); }; document.head.append(s); });
const number = n => n.toLocaleString(WORDS.locale), told = (e, words, bad) => { e.textContent = words; e.classList.toggle('bad', bad); };
async function check(changed, out, then) {
  try {
    await load();
    receiptCheck(hybridReceipt, changed); // the first run warms the code up, the second one is timed
    then(receiptCheck(hybridReceipt, changed));
  } catch (e) { console.warn(e); told(out, WORDS.checkFailed, true); }
}
const time = r => number(Math.max(1, Math.round(r.ms)));
$('#second').onclick = () => check(false, $('#second-result'), r => { const ok = r.checks.find(c => c[0] === 'ml-dsa-87')[1]; told($('#second-result'), ok ? WORDS.secondOk(number(r.bytes), time(r)) : WORDS.secondBad, !ok); play('write'); });
const bench = changed => check(changed, $('#bench-result'), r => {
  for (const [id, ok] of r.checks) { const li = $(`[data-check="${id}"]`); li.className = ok ? 'ok' : 'no'; }
  const no = r.checks.filter(c => !c[1]).length;
  $('#bench-amount').textContent = `${r.amount} ${r.currency}`; $('#bench').classList.toggle('bad', changed);
  told($('#bench-result'), r.accepted ? WORDS.receiptOk(r.checks.length, time(r)) : WORDS.receiptBad(r.checks.length, no), !r.accepted);
});
$('#bench-run').onclick = () => bench(false);
$('#bench-change').onclick = () => bench(true);
// The line from the step under the headline to the part of the seal that is at work.
function lead(state, show) {
  const box = $('#lead'), on = $('#steps .on button'), aim = TARGET[mech.mode];
  box.style.opacity = on && aim ? show : 0;
  if (!on || !aim || show < .02 || innerWidth <= 860) return;
  const last = $('#steps li:last-child button').getBoundingClientRect(), r = on.getBoundingClientRect(), top = box.getBoundingClientRect().top, y = r.bottom - top - 1, [x2, y2] = seal.place(state, aim[0], Math.PI * 1.13, aim[1]);
  const turnAt = Math.max(last.right + 14, x2 - Math.abs(y - y2) * .8);
  box.querySelector('path').setAttribute('d', `M${r.right} ${y}H${turnAt}L${x2} ${y2}`);
  box.querySelector('circle').setAttribute('cx', x2); box.querySelector('circle').setAttribute('cy', y2);
}

// In the first scene the seal is the dial of a black box.
const lock = seal && subtle ? createLock(seal) : null;
$('#open-box').hidden = !lock;

// Where the seal stands in each scene. x, y: part of the screen, from the middle. s: size.
const wide = [
  { x: .44, y: -.03, s: .84, rx: -.2, ry: -.42, rz: 0, apart: 0, second: 0, shadow: 0, lift: 0, rec: 0, cmp: 0 },
  { x: .46, y: -.96, s: 1.95, rx: -1.24, ry: 0, rz: .5, apart: 0, second: 0, shadow: 0, lift: 0, rec: 1, cmp: 0 },
  { x: .46, y: -.96, s: 1.95, rx: -1.24, ry: 0, rz: 1.1, apart: .32, second: 0, shadow: 0, lift: 0, rec: 1, cmp: 0 },
  { x: .46, y: -.96, s: 1.95, rx: -1.24, ry: 0, rz: 1.7, apart: 0, second: 0, shadow: 0, lift: 0, rec: 1, cmp: 0 },
  { x: .66, y: -.5, s: .42, rx: -.16, ry: -.14, rz: 6.283, apart: 0, second: 0, shadow: 1, lift: 0, rec: 1, cmp: 0 },
  { x: .68, y: -.56, s: .5, rx: -.14, ry: -.18, rz: 6.283, apart: 0, second: 0, shadow: 1, lift: .05, rec: 1, cmp: 0 },
  { x: .46, y: -.96, s: 1.95, rx: -1.24, ry: 0, rz: 6.283, apart: 0, second: 0, shadow: 0, lift: .5, rec: 0, cmp: 1 },
  { x: .43, y: -.02, s: .88, rx: -.38, ry: -.3, rz: 6.283, apart: 0, second: 1, shadow: 0, lift: 0, rec: 0, cmp: 0 },
];
const phone = wide.map((k, i) => ({ ...k, ...[{ x: .02, y: .33, s: .44 }, { x: 0, y: -.3, s: 1 }, { x: 0, y: -.3, s: 1 }, { x: 0, y: -.3, s: 1 }, { x: .56, y: .07, s: .25 }, { x: .62, y: .04, s: .3 }, { x: 0, y: -.3, s: 1 }, { x: 0, y: .37, s: .52 }][i] }));
const ease = t => t * t * (3 - 2 * t), clamp = (v, a, b) => Math.min(b, Math.max(a, v));
const scenes = all('.scene'), rec = $('#record'), cmp = $('#compare');
let sharp = 2, slow = 0, cur = { ...wide[0], crack: 0 }, mx = 0, my = 0, lx = 0, ly = 0, last = 0, fit = 1;
addEventListener('pointermove', e => { mx = e.clientX / innerWidth * 2 - 1; my = 1 - e.clientY / innerHeight * 2; }, { passive: true });
function where() {
  const mid = innerHeight / 2;
  const c = scenes.map(s => { const r = s.getBoundingClientRect(); return innerWidth <= 860 ? r.bottom - innerHeight * .5 : r.top + r.height / 2; });
  if (c[0] >= mid) return 0;
  for (let i = 0; i < c.length - 1; i++) if (c[i + 1] > mid) return i + (mid - c[i]) / (c[i + 1] - c[i]);
  return c.length - 1;
}
function frame(now) {
  requestAnimationFrame(frame);
  if (document.hidden || $('#story').getBoundingClientRect().bottom < 0) return;
  // 60 pictures a second are enough, also on a 240 Hz screen. A slow machine gets a less sharp seal.
  if (now - last < 14) return;
  const gone = now - last, dt = Math.min(.1, gone / 1000 || .016); last = now;
  slow = gone > 28 && gone < 200 ? slow + 1 : Math.max(0, slow - 2);
  if (slow > 24 && sharp > 1) { sharp = sharp > 1.5 ? 1.5 : 1; slow = 0; }
  const p = where(), i = Math.min(6, Math.floor(p)), f = ease(clamp((p - i - .4) / .5, 0, 1)), K = innerWidth <= 860 ? phone : wide, k = {};
  for (const n in K[0]) k[n] = K[i][n] + (K[i + 1][n] - K[i][n]) * f;
  const n = Math.floor(p + .32); // the change happens when the heading is on the screen
  if (n !== sceneNo) {
    sceneNo = n;
    if (n >= 4 && !approved) { approved = true; writeRecord(); }
    if (n <= 2 && approved) { approved = false; writeRecord(); }
    play(['request', 'request', 'halt', approved ? 'run' : 'halt', 'write', tampered ? 'cutChain' : 'run', 'run', 'run'][n]);
    if (n !== 5) touched = false;
    if (!touched) alter(n === 5);
    for (const e of all('.record [data-from]')) e.classList.toggle('on', n >= +e.dataset.from);
  }
  const go = still ? 1 : 1 - Math.exp(-dt * 9);
  for (const m in k) cur[m] += (k[m] - cur[m]) * go;
  cur.crack += ((tampered ? 1 : 0) - cur.crack) * (still ? 1 : 1 - Math.exp(-dt * 11));
  lx += ((still ? 0 : mx) - lx) * .06; ly += ((still ? 0 : my) - ly) * .06;
  const idle = still ? 0 : now / 1000;
  // A wide low window must not cut the seal's size below what the column allows.
  fit = innerWidth <= 860 ? Math.min(1, innerWidth / innerHeight / .48) : clamp(innerWidth / innerHeight / 1.6, .72, 1);
  work(still ? 0 : dt, sceneNo === 0 && !still);
  const state = { ...cur, sharp, m: mech, apart: cur.apart + mech.gap * .26 * (sceneNo === 0 ? 1 : 0), s: cur.s * fit, rx: cur.rx + ly * .13 + Math.sin(idle * .5) * .03, ry: cur.ry + lx * .16 + Math.cos(idle * .4) * .04, rz: cur.rz, crack: cur.crack, glow: .5, lx: lx + Math.sin(idle * .32) * .3, ly };
  if (lock) lock.step(still ? 0 : dt, p, state, innerWidth <= 860);
  if (seal) { seal.draw(state); lead(state, clamp(1 - p * 4, 0, 1)); }
  $('#seal').style.zIndex = p > 3.45 && p < 5.6 ? 2 : 0;
  const phoneNow = innerWidth <= 860;
  rec.style.opacity = clamp(cur.rec * 1.3 - .3, 0, 1);
  rec.style.transform = `translate(${(1 - cur.rec) * 60}px,${phoneNow ? 0 : '-50%'})`;
  cmp.style.opacity = clamp(cur.cmp * 1.3 - .3, 0, 1);
  cmp.style.visibility = cur.cmp > .25 ? 'visible' : 'hidden';
  cmp.style.transform = `translate(${(1 - cur.cmp) * 60}px,${phoneNow ? 0 : '-50%'})`;
}
const menu = () => $('header').classList.toggle('solid', $('#story').getBoundingClientRect().bottom < innerHeight * .6);
addEventListener('scroll', menu, { passive: true }); menu();
writeRecord();
document.fonts.load('600 20px Archivo').catch(() => {}).then(() => { lock?.engrave(); return seals(true); }).then(() => { requestAnimationFrame(frame); if (lock) setTimeout(lock.show, 1000); });
