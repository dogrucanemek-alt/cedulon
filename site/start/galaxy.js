'use strict';
// The galaxy of the Verax site (verax-ai.com, assets/sky.js), star for star: the same hashes give the same places,
// colours and sizes. There it fills the screen; here the seal's own WebGL draws it inside the box.
// What is new is the chain: 168 sample records on the three arms, the first one in the middle, the newest one outside.
const GALAXY = (() => {
  const HEX = { cy: 0x5ce1ff, gold: 0xe9b84c, amber: 0xf2913c, verd: 0x8fbfb0, deny: 0xe0645c, unm: 0x7a4fa8, pale: 0xb8cbe3, core: 0xbfe4f6 };
  function hash01(seed) { let h = 2166136261; for (let i = 0; i < seed.length; i++) { h ^= seed.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967296; }
  const gauss = s => (hash01(s + ':g1') + hash01(s + ':g2') + hash01(s + ':g3') - 1.5) * 1.6;
  const ARMS = 3, SWEEP = Math.PI * 2.05, R0 = 4.5, R1 = 42, ARM_B = Math.log(R1 / R0) / SWEEP, SEAT_T = Math.log(24 / R0) / Math.log(R1 / R0);
  const spiral = (arm, t) => { const a = t * SWEEP, r = R0 * Math.exp(ARM_B * a), b = a + arm * Math.PI * 2 / ARMS; return [Math.cos(b) * r, 0, Math.sin(b) * r]; };
  function hashPoint(seed, radius) {
    const theta = hash01(`${seed}:u`) * Math.PI * 2, phi = Math.acos(Math.min(1, Math.max(-1, 2 * hash01(`${seed}:v`) - 1))), r = radius * Math.cbrt(hash01(`${seed}:w`));
    return [r * Math.sin(phi) * Math.cos(theta), r * Math.cos(phi) * .55, r * Math.sin(phi) * Math.sin(theta)];
  }
  function armPoint(arm, seed) {
    const t = .13 + Math.pow(hash01(seed + ':t'), .75) * .87, p = spiral(arm, t), spread = .55 + 1.9 * t, q = spiral(arm, Math.min(1, t + .01));
    let x = q[0] - p[0], z = q[2] - p[2]; const l = Math.hypot(x, z) || 1; x /= l; z /= l;
    const s = gauss(seed + ':s') * spread, a = gauss(seed + ':a') * spread * .6;
    return [p[0] - z * s + x * a, gauss(seed + ':y') * (.22 + .45 * t), p[2] + x * s + z * a];
  }
  const SEATS = [0, 1, 2].map(k => spiral(k, SEAT_T)), far = (p, q) => Math.hypot(p[0] - q[0], p[1] - q[1], p[2] - q[2]);
  const stars = n => Math.round(n * .75);
  function thin(n, place, seed) { const kept = []; for (let i = 0; i < n; i++) { const p = place(i); if (SEATS.some(s => far(s, p) < 7) && hash01(`${seed}:${i}:keep`) >= .25) continue; kept.push({ i, p }); } return kept; }
  const armTint = i => { const r = hash01(`arm:${i}:c`); return r < .05 ? HEX.deny : r < .1 ? HEX.gold : r < .13 ? HEX.unm : r < .45 ? 0xdbe7f3 : r < .55 ? 0xffffff : HEX.pale; };
  const recTint = i => { const r = hash01(`rec:${i}:flag`); return r < .05 ? HEX.deny : r < .09 ? HEX.unm : r < .2 ? HEX.gold : HEX.pale; };
  // Every point of the galaxy. kind 0: a star, 1: a soft glow, 2: a plain disc.
  function points(lite) {
    const list = [], add = (p, hex, size, bright, kind, phase = 0) => list.push({ p, hex, size, bright, kind, phase });
    for (const { i, p } of thin(stars(lite ? 4200 : 9200), i => armPoint(i % ARMS, `arm:${i}`), 'arm')) add(p, armTint(i), .09 + hash01(`arm:${i}:s`) * .15, 1, 0);
    for (let k = 0; k < ARMS; k++) for (let j = 0; j < (lite ? 14 : 30); j++) { const t = .16 + j / 30 * .82, p = spiral(k, t); add([p[0], gauss(`haze:${k}:${j}`) * .3, p[2]], 0x6f9ac8, 5 + 7 * t, .075, 1); }
    for (let k = 0; k < ARMS; k++) { const n = stars(420); for (const { p } of thin(n, i => { const q = spiral(k, .16 + Math.pow(i / n, .6) * .84); q[1] = .05; return q; }, `spine:${k}`)) add(p, 0xb8d6ea, .17, 1, 0); }
    for (const { i, p } of thin(stars(lite ? 520 : 1200), i => { if (hash01(`rec:${i}:home`) < .6) { const s = SEATS[Math.floor(hash01(`rec:${i}:pl`) * 3)], h = hashPoint(`rec:${i}`, 5.2); return [s[0] + h[0], s[1] + h[1], s[2] + h[2]]; } return armPoint(i % ARMS, `rec:${i}`); }, 'rec')) add(p, recTint(i), .08 + hash01(`rec:${i}:s`) * .1, 1, 0);
    list.forEach((s, i) => { s.phase = hash01(`${i}:ph`); });
    return list;
  }
  return { HEX, hash01, gauss, ARMS, R0, R1, SEATS, SEAT_T, spiral, armPoint, points };
})();
function createGalaxy(seal, view, common) {
  const { gl, link } = seal, { HEX, ARMS, R0, R1, SEATS, SEAT_T, spiral, hash01, gauss } = GALAXY, lite = innerWidth < 700, UNIT = 1.23 / R1, NODES = 168;
  // The Verax page looks from a yaw of 2.1, here a little more from above, since the box is square. y is up on the disc, z is its axis.
  const a = .98 - Math.PI / 2, G = [1, 0, 0, 0, Math.cos(a), Math.sin(a), 0, -Math.sin(a), Math.cos(a)], YAW = -2.1, BACK = -.6;
  const disc = p => [p[0] * UNIT, -p[2] * UNIT, p[1] * UNIT];
  // How far along the chain a place is: 0 in the middle, 1 at the rim.
  const along = p => { const t = Math.log(Math.max(R0, Math.hypot(p[0], p[2])) / R0) / Math.log(R1 / R0); return Math.pow(Math.min(1, Math.max(0, (t - .16) / .84)), 4 / 3); };
  const human = i => i % 7 === 3 || i % 23 === 5, denied = i => !human(i) && i % 31 === 12;
  const nodes = Array.from({ length: NODES }, (_, i) => {
    const p = spiral(i % ARMS, .16 + .84 * Math.pow((i + .5) / NODES, .75)), s = SEATS[i % ARMS], d = Math.hypot(p[0] - s[0], p[2] - s[2]);
    if (d < 4) { const k = 4 / (d || 1); p[0] = s[0] + (p[0] - s[0]) * k; p[2] = s[2] + (p[2] - s[2]) * k; } // beside a product's mark, not behind it
    return { p, at: [...disc(p), (i + .5) / NODES] };
  });
  // A star's colour is used as light, a glow's colour as it is written: this is how three.js treats the two.
  const rgb = (hex, light) => [hex >> 16 & 255, hex >> 8 & 255, hex & 255].map(v => { v /= 255; return !light ? v : v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; });
  const row = (p, seq, size, hex, bright, kind, phase) => [...disc(p), seq, size * UNIT, ...rgb(hex, kind === 0), bright, kind, phase];
  const cloud = [], top = [];
  for (const s of GALAXY.points(lite)) cloud.push(...row(s.p, along(s.p), s.size, s.hex, s.bright, s.kind, s.phase));
  for (const [size, hex, bright, kind] of [[14, HEX.cy, .55, 1], [6, 0xffffff, .9, 1], [3, HEX.core, 1, 2]]) cloud.push(...row([0, 0, 0], -1, size, hex, bright, kind, 0));
  nodes.forEach(({ p }, i) => {
    const hex = human(i) ? HEX.gold : denied(i) ? HEX.deny : 0xdbe7f3, big = human(i) || denied(i), seq = (i + .5) / NODES;
    top.push(...row(p, seq, big ? 2.5 : 1.5, big ? hex : HEX.cy, big ? .62 : .2, 1, 0), ...row(p, seq, big ? .66 : .4, big ? hex : 0xe6eef7, big ? 1 : .85, 2, 0));
  });
  const SIZE = 11, STRIDE = SIZE * 4;
  function buffer(list, use) {
    const vao = gl.createVertexArray(), b = gl.createBuffer();
    gl.bindVertexArray(vao); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(list), use);
    for (const [i, n, at] of [[0, 4, 0], [1, 4, 16], [2, 3, 32]]) { gl.enableVertexAttribArray(i); gl.vertexAttribPointer(i, n, gl.FLOAT, false, STRIDE, at); }
    return { vao, b, n: list.length / SIZE };
  }
  const thread = Array.from({ length: ARMS }, (_, k) => buffer(Array.from({ length: 91 }, (_, j) => { const p = spiral(k, .14 + j / 90 * .86); return row(p, along(p), 0, 0x9fc4dd, .28, 3, 0); }).flat(), gl.STATIC_DRAW));
  const sky = buffer(cloud, gl.STATIC_DRAW), chain = buffer(top, gl.STATIC_DRAW);
  // Stars that leave the middle and ride the arms; a product lights up as one passes.
  const flows = []; for (let k = 0; k < ARMS; k++) for (let j = 0; j < (lite ? 6 : 10); j++) { const id = `flow:${k}:${j}`; flows.push({ arm: k, t: hash01(id), speed: 1 / (22 + hash01(id + ':v') * 12), side: gauss(id + ':s') * .45 }); }
  const riders = buffer(flows.flatMap(() => Array(4 * SIZE).fill(0)), gl.DYNAMIC_DRAW), pulse = [0, 0, 0], ride = new Float32Array(flows.length * 4 * SIZE);
  const soft = (x, y, v) => { const t = Math.min(1, Math.max(0, (v - x) / (y - x))); return t * t * (3 - 2 * t); };
  const at2 = (program, names) => Object.fromEntries(names.map(n => [n, gl.getUniformLocation(program, n)])), SHARED = ['R', 'T', 'S', 'asp', 'foc', 'dist', 'G', 'H', 'turn'];
  const PLACE = `${view} uniform mat3 G; uniform float H, turn; vec3 spot(vec3 q){ float c=cos(turn), s=sin(turn); return R*((G*vec3(c*q.x-s*q.y,s*q.x+c*q.y,q.z)+vec3(0.,0.,${BACK}))*S)+T; }`;
  const star = link(`#version 300 es
  layout(location=0) in vec4 pos; layout(location=1) in vec4 tint; layout(location=2) in vec3 more; ${PLACE} uniform float cut, cutK, show, time; out vec3 C; out float kind;
  void main(){
    vec3 w=spot(pos.xyz); gl_Position=look(w); float seq=pos.w, b=more.x, px=tint.x*S*foc*H*.5/(dist-w.z); kind=more.y;
    if(kind<.5){ float tw=.78+.22*sin(time*1.1+more.z*6.2831); b*=tw*tw; }
    // A star smaller than two pixels is drawn at that size and weaker.
    if(kind<2.5){ float least=kind<.5?1.9:1.; if(px<least) b*=px/least; if(kind<.5) b*=1.9; gl_PointSize=max(px,least); }
    // A star that has drifted off an arm does not shine through the wall.
    float c2=cos(turn), s2=sin(turn); vec3 in2=G*vec3(c2*pos.x-s2*pos.y,s2*pos.x+c2*pos.y,pos.z); b*=smoothstep(1.27,1.2,max(abs(in2.x),abs(in2.y)));
    // After a changed record the check stops: from there on, outwards, the lights go out.
    float gone=seq<0.?0.:step(cut,seq)*smoothstep(0.,.12,cutK*.7-(seq-cut)); b*=1.-gone*.9;
    C=mix(tint.yzw,vec3(.5,.16,.05),gone*.8)*b*show*smoothstep(0.,.3,show*1.3-max(seq,0.)*.95); }`, `#version 300 es
  precision highp float; in vec3 C; in float kind; out vec4 o;
  void main(){ float d=length(gl_PointCoord-.5)*2., a=1.;
    if(kind<.5){ float k=smoothstep(1.,0.,d); a=k*k+exp(-d*d*3.2)*.5; a*=a*step(d,1.); }
    else if(kind<1.5) a=d<.18?mix(1.,.85,d/.18):d<.45?mix(.85,.22,(d-.18)/.27):max(0.,mix(.22,0.,(d-.45)/.55));
    else if(kind<2.5) a=smoothstep(1.,.72,d);
    o=vec4(C*a,0.); }`);
  // The three products, each with its own mark, turned to the reader.
  const mark = link(`#version 300 es
  layout(location=0) in vec4 pos; ${PLACE} uniform vec3 seat; uniform float size; out float unit;
  void main(){ vec3 w=spot(seat); gl_Position=look(w); float px=size*S*foc*H*.5/(dist-w.z); gl_PointSize=px*1.08+pos.x*0.; unit=3.5*1.08/(px*1.08); }`, `#version 300 es
  precision highp float; in float unit; uniform vec3 ink, fill; uniform float show; uniform int id; out vec4 o;
  float seg(vec2 p, vec2 a, vec2 b){ vec2 q=p-a, r=b-a; return length(q-r*clamp(dot(q,r)/dot(r,r),0.,1.)); }
  float hexa(vec2 p, float r){ p=abs(p); return max(dot(p,vec2(.5,.8660254)),p.x)-r*.8660254; }
  void main(){ vec2 p=(gl_PointCoord-.5)*3.5*1.08; p.y=-p.y; float r=length(p), w=unit*.75, d=1e3; vec2 q=p/.85;
    if(id==0){ d=min(abs(length(q)-.95),abs(length(q)-.42)); vec2 t=abs(q); t=t.x>t.y?t:t.yx; d=min(d,seg(t,vec2(1.08,0.),vec2(1.4,0.))); }
    else if(id==1){ d=min(seg(q,vec2(-.58,-.75),vec2(-.58,.2)),min(seg(q,vec2(0.,-.75),vec2(0.,.8)),seg(q,vec2(.58,-.75),vec2(.58,-.1)))); vec2 e=vec2(q.x/.98,(q.y+.75)/.38); if(q.y<-.75) d=min(d,abs(length(e)-1.)/length(vec2(e.x/.98,e.y/.38))*length(e)); }
    else d=min(abs(hexa(q,1.05)),abs(hexa(q,.52)));
    float line=max(1.-smoothstep(w*.5,w*1.7,d*.85),1.-smoothstep(w*.5,w*1.7,abs(r-1.75))), in1=1.-smoothstep(1.75-w,1.75+w,r), al=max(in1*.97,line*step(r,1.75+w*2.))*show;
    o=vec4(mix(fill,ink,line)*al,al); }`);
  const atStar = at2(star, [...SHARED, 'cut', 'cutK', 'show', 'time']), atMark = at2(mark, [...SHARED, 'seat', 'size', 'ink', 'fill', 'show', 'id']);
  const PRODUCTS = [['Conarium', HEX.cy, 0x08222e], ['Tugra', HEX.verd, 0x0f2420], ['Cedulon', HEX.amber, 0x2b1a09]], halos = buffer(Array(3 * SIZE).fill(0), gl.DYNAMIC_DRAW), halo = new Float32Array(3 * SIZE);
  let before = 0;
  function move(time) {
    const dt = Math.min(.1, Math.max(0, time - before)); before = time; let o = 0;
    for (const f of flows) {
      const was = f.t; f.t += dt * f.speed; if (f.t >= 1) f.t -= 1; if (was < SEAT_T && f.t >= SEAT_T) pulse[f.arm] = 1;
      const fade = soft(.05, .12, f.t) * (1 - soft(.96, 1, f.t));
      for (const [i, size, hex, b] of [[0, 1.5, 0xffffff, .95], [1, .9, 0xdbe7f3, .5], [2, .7, 0xdbe7f3, .3], [3, .5, 0xb8cbe3, .16]]) { const p = spiral(f.arm, Math.max(0, f.t - .009 * i)); p[0] += f.side; p[1] = .15; ride.set(row(p, along(p), size, hex, b * fade, 1, 0), o); o += SIZE; }
    }
    PRODUCTS.forEach(([, hex], k) => { pulse[k] *= Math.exp(-dt * 2.2); halo.set(row(SEATS[k], -1, 7.04 * (1 + .6 * pulse[k]), hex, .72, 1, 0), k * SIZE); });
    for (const [to, data] of [[riders, ride], [halos, halo]]) { gl.bindBuffer(gl.ARRAY_BUFFER, to.b); gl.bufferSubData(gl.ARRAY_BUFFER, 0, data); }
  }
  const shared = (at, v, b) => { common(at, v, v.R, v.T); gl.uniformMatrix3fv(at.G, false, G); gl.uniform1f(at.H, v.h); gl.uniform1f(at.turn, YAW + b.turn); };
  // Where a place of the galaxy stands on the canvas, in CSS pixels.
  function onScreen([x, y, z], v, b, width, height) {
    const c = Math.cos(YAW + b.turn), s = Math.sin(YAW + b.turn), mul = (M, p) => [0, 1, 2].map(r => M[r] * p[0] + M[r + 3] * p[1] + M[r + 6] * p[2]), p = mul(G, [c * x - s * y, s * x + c * y, z]);
    p[2] += BACK; const w = mul(v.R, p.map(k => k * v.S)).map((k, i) => k + v.T[i]), d = v.dist - w[2];
    return [(w[0] * v.foc / v.asp / d + 1) / 2 * width, (1 - w[1] * v.foc / d) / 2 * height, 2.8 * UNIT * v.S * v.foc * height / 2 / d];
  }
  return {
    NODES, human, denied, names: PRODUCTS.map(p => p[0]),
    draw(v, b) {
      move(b.time);
      gl.useProgram(star); shared(atStar, v, b); for (const [k, x] of [['cut', b.cut], ['cutK', b.cutK], ['show', b.inside], ['time', b.time]]) gl.uniform1f(atStar[k], x);
      gl.blendFunc(gl.ONE, gl.ONE); gl.depthMask(false);
      for (const t of thread) { gl.bindVertexArray(t.vao); gl.drawArrays(gl.LINE_STRIP, 0, t.n); }
      for (const t of [sky, riders, chain, halos]) { gl.bindVertexArray(t.vao); gl.drawArrays(gl.POINTS, 0, t.n); }
      gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
      gl.useProgram(mark); shared(atMark, v, b); gl.bindVertexArray(halos.vao);
      PRODUCTS.forEach(([, ink, fill], k) => { gl.uniform3fv(atMark.seat, disc(SEATS[k])); gl.uniform1f(atMark.size, 5.6 * UNIT); gl.uniform3fv(atMark.ink, rgb(ink)); gl.uniform3fv(atMark.fill, rgb(fill)); gl.uniform1f(atMark.show, soft(.5, .95, b.inside)); gl.uniform1i(atMark.id, k); gl.drawArrays(gl.POINTS, 0, 1); });
      gl.depthMask(true);
    },
    node: (i, v, b, w, h) => onScreen(nodes[i].at, v, b, w, h),
    middle: (v, b, w, h) => onScreen([0, 0, 0], v, b, w, h),
    product: (k, v, b, w, h) => onScreen(disc(SEATS[k]), v, b, w, h),
  };
}
