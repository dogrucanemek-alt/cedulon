'use strict';
// The lock of the black box. Its code is the beginning of the last record's own SHA-256. The box works it out again
// from the record as it stands, so a changed record no longer fits its code. Behind the lid: a chain of sample records.
const KINDS = WORDS.kinds;
const hex = b => [...b].map(v => v.toString(16).padStart(2, '0').toUpperCase());
function createLock(seal) {
  const box = createBox(seal), el = { hero: $('.hero'), panel: $('#lock'), code: $('#code'), form: $('#lock-form'), say: $('#lock-say'), said: $('#lock-seal'), change: $('#lock-change'), dial: $('#dial'), light: $('#light'), pick: $('#pick'), open: $('#open-box') };
  const b = { of: box, show: 1, door: 0, leak: 0, lamp: 0, inside: 0, turn: 0, cut: 2, cutK: 0, time: 0, mark: 0 };
  const names = [...document.querySelectorAll('#names span')];
  let showing = 0, close2 = 0, sealBytes = null, mode = 'closed', turns = null, held = 0, drag = null, chosen = -1, view = null, chain = null, busy = 0, door = 0, zoom = 0, back = 0, nowSeal = null;
  const set = m => { mode = m; el.hero.dataset.lock = m; el.panel.hidden = m === 'closed'; el.light.hidden = el.pick.hidden = true; chosen = -1; };
  const say = (words, bad = false) => { el.say.textContent = words; el.say.classList.toggle('bad', bad); };
  const near = (a, target, way) => { const d = ((target - a) % TAU + TAU) % TAU; return way > 0 ? a + d : a + d - TAU; };
  const spot = v => { const i = sealBytes ? sealBytes.indexOf(v) : -1; return (i < 0 ? v / 256 + .5 / 32 : i / 32) * TAU; };
  // Turn the dial to one number after the other, each time the other way round, as on a safe.
  const turnTo = list => new Promise(done => {
    const steps = []; let a = mech.byte;
    list.forEach((v, i) => { const way = i % 2 ? -1 : 1, to = near(a, spot(v), way) + way * (i ? 0 : TAU); steps.push({ from: a, to, on: sealBytes?.includes(v) }); a = to; });
    if (still) { mech.byte = a; done(); return; }
    turns = { steps, i: 0, u: 0, done };
  });
  async function digest(text) { return new Uint8Array(await subtle.digest('SHA-256', bytes(text))); }
  // 168 sample records. Each one carries the seal of the one before it.
  const words = (r, before) => JSON.stringify({ no: r.no, is: r.is, decision: r.decision, sum: r.sum, previous: before });
  async function build() {
    if (chain || !subtle) return;
    const list = []; let before = '';
    for (let i = 0; i < box.NODES; i++) {
      const human = box.human(i), kind = human ? KINDS[3] : box.denied(i) ? KINDS[7] : KINDS[[0, 1, 2, 4, 5, 6][(i * 5 + (i >> 3)) % 6]];
      const r = { no: i + 1, is: kind[0], decision: kind[1], sum: human ? WORDS.money(number(101000 + i * 7919 % 380000)) : kind === KINDS[0] || box.denied(i) ? WORDS.money(number(1200 + i * 3571 % 91000)) : '' };
      r.seal = hex(await digest(words(r, before))).join(''); before = r.seal; list.push(r);
    }
    chain = list;
  }
  // Goes through the chain from the first record and tells where it stops.
  async function walk() { let before = ''; for (const r of chain) { if (hex(await digest(words(r, before))).join('') !== r.seal) return r.no; before = r.seal; } return 0; }
  // On the first visit the box opens once by itself, shows what is in it and shuts again. The first touch ends it.
  async function show() {
    if (still || mode !== 'closed' || showing || !sealBytes || scrollY > 40 || document.hidden) return;
    try { if (localStorage.getItem('black-box')) return; localStorage.setItem('black-box', '1'); } catch { /* no storage: it is shown again next time */ }
    const mine = showing = ++busy, wait = ms => new Promise(r => setTimeout(r, ms)), on = () => showing === mine && mode === 'closed';
    mech.mode = 'dialLock'; await turnTo([...sealBytes.slice(0, 3)]); if (!on()) return;
    door = 1; await wait(6200); if (!on()) return;
    endShow(); play('request');
  }
  function endShow() { if (!showing) return; showing = 0; turns?.done(); turns = null; door = 0; }
  async function start() {
    if (mode !== 'closed') return;
    endShow();
    set('locked'); el.code.value = ''; held = 1; mech.mode = 'dialLock';
    say('');
    if (!still) await new Promise(r => setTimeout(r, 60));
    if (matchMedia('(pointer:fine)').matches) el.code.focus({ preventScroll: true });
    build();
  }
  async function attempt() {
    const typed = el.code.value.replace(/[^0-9a-f]/gi, '').toUpperCase(), mine = ++busy;
    if (typed.length !== 6) { say(WORDS.three, true); return; }
    say(WORDS.turning);
    const list = typed.match(/../g).map(h => parseInt(h, 16));
    nowSeal = await digest(recordText()); await turnTo(list);
    if (mine !== busy || mode !== 'locked') return;
    const first = hex(sealBytes).join(''), same = hex(nowSeal).join('') === first;
    if (same && typed === first.slice(0, 6)) { await build(); if (mine !== busy) return; set('open'); door = 1; said(); el.change.focus({ preventScroll: true }); return; }
    b.mark = 0; shake = 1;
    const changed = hex(nowSeal.slice(0, 3)).join(' ');
    say(same ? WORDS.wrong : typed === changed.replace(/ /g, '') ? WORDS.newSeal : WORDS.changed(changed), true);
  }
  let shake = 0;
  function said() {
    const people = chain.filter((_, i) => box.human(i)).length, no = chain.filter((_, i) => box.denied(i)).length;
    $('#inside-say').textContent = b.cut > 1 ? WORDS.inside(box.NODES, people, no) : $('#inside-say').textContent;
  }
  function close(quiet) {
    if (mode === 'closed') return;
    busy++; turns?.done(); turns = null; door = 0; if (b.cut < 2) mend(); held = 0; set('closed'); if (tampered && sceneNo === 0) { touched = false; alter(false); }
    if (sceneNo === 0) play('request'); if (!quiet) el.open.focus({ preventScroll: true });
  }
  async function breakOne() {
    const i = chosen >= 0 ? chosen : 94, r = chain[i]; r.was = [r.is, r.sum];
    if (r.sum) r.sum = r.sum.replace(/\d/, d => String((+d + 4) % 9 + 1)); else r.is = KINDS[(KINDS.findIndex(k => k[0] === r.is) + 1) % 3][0];
    const at = await walk(); b.cut = (at - .5) / box.NODES; b.cutK = still ? 2 : 0; r.at = i;
    el.change.textContent = WORDS.putBack; $('#inside-head').textContent = WORDS.broken; pick(i);
    $('#inside-say').textContent = WORDS.brokenSay(at);
  }
  function mend() { const r = chain.find(x => x.was); if (r) { [r.is, r.sum] = r.was; delete r.was; } b.cut = 2; b.cutK = 0; el.change.textContent = WORDS.change; $('#inside-head').textContent = WORDS.opened; if (mode === 'open') { said(); pick(chosen); } }
  function pick(i) {
    chosen = i; el.light.hidden = el.pick.hidden = i < 0 || mode !== 'open'; if (i < 0 || !chain) return;
    const r = chain[i]; el.light.replaceChildren(...[[WORDS.record(r.no), 'b'], [[r.is, r.sum].filter(Boolean).join(', '), 'span'], ...(r.was ? [[WORDS.before(r.was.filter(Boolean).join(', ')), 'span']] : []), [r.decision, 'span'], [WORDS.sealIs(`${r.seal.slice(0, 2)} ${r.seal.slice(2, 4)} ${r.seal.slice(4, 6)}`), 'span']].map(([t, tag]) => { const e = document.createElement(tag); e.textContent = t; return e; }));
    el.light.classList.toggle('bad', !!r.was);
  }
  function nearest(e) {
    if (!view) return -1; const r = $('#seal').getBoundingClientRect(); let best = 34, at = -1;
    for (let i = 0; i < box.NODES; i++) { const [x, y] = box.node(i, view, b, r.width, r.height), d = Math.hypot(x - e.clientX + r.left, y - e.clientY + r.top); if (d < best) { best = d; at = i; } }
    return at;
  }
  const angle = e => { const r = el.dial.getBoundingClientRect(); return Math.atan2(e.clientX - r.left - r.width / 2, r.top + r.height / 2 - e.clientY); };
  el.open.onclick = start;
  el.form.onsubmit = e => { e.preventDefault(); attempt(); };
  el.code.oninput = () => { const t = el.code.value.replace(/[^0-9a-f]/gi, '').toUpperCase().slice(0, 6); el.code.value = (t.match(/..?/g) ?? []).join(' '); if (t.length && t.length % 2 === 0 && t.length < 6) { const v = parseInt(t.slice(-2), 16); turnTo([v]); } if (t.length === 6) attempt(); };
  $('#lock-auto').onclick = () => { el.code.value = el.said.textContent; attempt(); };
  $('#lock-tamper').onclick = async () => { touched = true; alter(!tampered); words1(); say(tampered ? WORDS.tampered : ''); };
  el.change.onclick = () => b.cut > 1 ? breakOne() : mend();
  for (const e of document.querySelectorAll('[data-close]')) e.onclick = () => close();
  el.panel.onkeydown = e => { if (e.key === 'Escape') close(); };
  el.dial.onpointerdown = e => { if (mode === 'closed') { start(); return; } if (mode === 'open') { const i = nearest(e); if (b.cut > 1 || i >= 0) pick(i); return; } turns = null; drag = { a: angle(e), moved: 0 }; el.dial.setPointerCapture(e.pointerId); };
  el.dial.onpointermove = e => { if (mode === 'open') { const i = nearest(e); el.dial.style.cursor = i >= 0 ? 'pointer' : 'default'; if (e.pointerType === 'mouse' && i >= 0 && i !== chosen) pick(i); return; } if (!drag) return; const a = angle(e), d = Math.atan2(Math.sin(a - drag.a), Math.cos(a - drag.a)); drag.a = a; drag.moved += Math.abs(d); mech.byte -= d; };
  el.dial.onpointerup = el.dial.onpointercancel = () => {
    if (!drag) return; const moved = drag.moved; drag = null; if (moved < .06 || !sealBytes) return;
    const i = ((Math.round(mech.byte / TAU * 32) % 32) + 32) % 32; mech.byte = Math.round(mech.byte / TAU * 32) / 32 * TAU; b.mark = 1;
    const had = el.code.value.replace(/\s/g, ''), next = (had.length >= 6 ? '' : had.slice(0, had.length - had.length % 2)) + hex([sealBytes[i]])[0];
    el.code.value = next.match(/../g).join(' '); if (next.length === 6) attempt();
  };
  function words1() { $('#lock-what').textContent = `${scenario.action}: ${tampered ? scenario.altered : scenario.subject}, ${scenario.receiver}`; $('#lock-tamper').textContent = tampered ? WORDS.tamperBack : WORDS.tamperFirst; }
  set('closed');
  return {
    get busy() { return mode !== 'closed'; },
    sealed(v) { sealBytes = v; el.said.textContent = hex(v.slice(0, 3)).join(' '); words1(); },
    close, show,
    // One picture further. p: where the page stands. state: where the seal stands.
    step(dt, p, state, phoneNow) {
      if (mode !== 'closed' && p > .45) close(true); if (showing && (p > .12 || mech.mode !== 'dialLock')) { endShow(); if (sceneNo === 0 && mech.mode === 'dialLock') play('request'); }
      const soft = k => still ? 1 : 1 - Math.exp(-dt * k);
      b.time += still ? 0 : dt; b.turn -= still || b.inside < .01 ? 0 : dt * .03;
      b.show = clamp(1 - p * 2.4, 0, 1);
      if (turns) {
        const s = turns.steps[turns.i], far = Math.abs(s.to - s.from); turns.u += dt / (.35 + far * .11) * (showing ? 1.7 : 1); const u = clamp(turns.u, 0, 1);
        mech.byte = s.from + (s.to - s.from) * ease(u); b.mark = s.on ? clamp((u - .93) / .07, 0, 1) : 0;
        if (turns.u > 1.22) { turns.u = 0; if (++turns.i >= turns.steps.length) { const d = turns.done; turns = null; d(); } }
      } else if (!drag && mode !== 'locked') b.mark *= 1 - soft(4);
      // The bolts draw back first, then light falls through the gap, then the lid swings.
      b.leak += (door - b.leak) * soft(5); b.lamp = b.leak;
      b.door += ((door && b.leak > .5 ? 1 : 0) - b.door) * soft(door ? 1.7 : 4); if (b.door < .0005) b.door = 0;
      b.inside += ((door && b.door > .12 ? 1 : 0) - b.inside) * soft(door ? 1.5 : 6);
      if (b.cut < 2) b.cutK += dt * .55;
      zoom += ((door ? 1 : 0) - zoom) * soft(2); close2 += ((door && !showing ? 1 : 0) - close2) * soft(2); back += ((phoneNow && mode === 'locked' ? 1 : 0) - back) * soft(6); state.s *= 1 - back * .4; state.y += back * .2; shake *= 1 - soft(5);
      const e = ease(clamp(zoom, 0, 1)), e2 = ease(clamp(close2, 0, 1));
      state.door = b.door; state.box = b;
      state.s *= 1 + e2 * (phoneNow ? .12 : .17); state.x -= e2 * (phoneNow ? .1 : .06); state.ry += e * .36 * (1 - clamp(p * 3, 0, 1)); state.rx += e * .1; state.rz += Math.sin(b.time * 60) * .012 * shake;
      view = { ...seal.stand(state, box.HALF) };
      const r = $('#seal').getBoundingClientRect(), mid = seal.place(state, 0, 0, 0), edge = seal.place(state, mode === 'open' ? 1.25 : .98, 0, 0), size = Math.hypot(edge[0] - mid[0], edge[1] - mid[1]) * 2;
      el.dial.style.cssText = `left:${mid[0] - size / 2}px;top:${mid[1] - size / 2}px;width:${size}px;height:${size}px;border-radius:${mode === 'open' ? '8%' : '50%'};visibility:${p < .3 ? 'visible' : 'hidden'};cursor:${mode === 'open' ? el.dial.style.cursor || 'default' : mode === 'locked' ? drag ? 'grabbing' : 'grab' : 'pointer'}`;
      names.forEach((n, k) => { const on = b.inside > .6; n.style.opacity = on ? clamp((b.inside - .6) * 3, 0, 1) * b.show : 0; if (on) { const [x, y, far] = box.product(k, view, b, r.width, r.height), [cx, cy] = box.middle(view, b, r.width, r.height), l = Math.hypot(x - cx, y - cy) || 1; n.style.transform = `translate(${x + (x - cx) / l * (far + n.offsetWidth * .5 + 5)}px,${y + (y - cy) / l * (far + 21)}px) translate(-50%,-50%)`; } });
      if (chosen >= 0 && mode === 'open') { const [x, y] = box.node(chosen, view, b, r.width, r.height), up = y < box.middle(view, b, r.width, r.height)[1], w = el.light.offsetWidth, h = el.light.offsetHeight, side = Math.min(size * .5, r.width / 2) - 8; el.pick.style.transform = `translate(${x}px,${y}px)`; el.light.style.transform = `translate(${clamp(x - w / 2, Math.max(8, mid[0] - side), Math.min(r.width - 8, mid[0] + side) - w)}px,${clamp(up ? y - h - 22 : y + 22, 70, r.height - h - 8)}px)`; }
      return state;
    },
    engrave: () => box.engraveLid(),
    state: b, chain: () => chain, mode: () => mode,
  };
}
