'use strict';
// The black box. Its lid carries the seal, and the seal is its dial. Inside is the galaxy (galaxy.js).
function createBox(seal) {
  const { gl, link, mesh } = seal, HALF = 1.34, CORNER = .2, N = 384, q = Math.SQRT1_2;
  // A rounded square with half width h, one point on each ray from the middle, with its outward normal.
  function square(h, c) {
    const d = (x, y) => { const a = Math.abs(x) - h + c, b = Math.abs(y) - h + c; return Math.hypot(Math.max(a, 0), Math.max(b, 0)) + Math.min(Math.max(a, b), 0) - c; };
    return Array.from({ length: N + 1 }, (_, i) => {
      const a = i / N * TAU, x = Math.cos(a), y = Math.sin(a); let lo = 0, hi = h * 2;
      for (let k = 0; k < 30; k++) { const m = (lo + hi) / 2; if (d(x * m, y * m) < 0) lo = m; else hi = m; }
      const px = x * lo, py = y * lo, e = 1e-4, nx = d(px + e, py) - d(px - e, py), ny = d(px, py + e) - d(px, py - e), l = Math.hypot(nx, ny);
      return [px, py, nx / l, ny / l];
    });
  }
  const circle = r => Array.from({ length: N + 1 }, (_, i) => { const a = i / N * TAU, x = Math.cos(a), y = Math.sin(a); return [r * x, r * y, x, y]; });
  // Bands between two outlines. side: how far the normal looks outwards, up: how far to the front.
  function bands(list) {
    const v = [], idx = [];
    for (const [A, za, B, zb, side, up] of list) {
      const at = v.length / 6;
      for (let i = 0; i <= N; i++) for (const [p, z] of [[A[i], za], [B[i], zb]]) v.push(p[0], p[1], z, p[2] * side, p[3] * side, up);
      for (let i = 0; i < N; i++) { const k = at + i * 2; idx.push(k, k + 2, k + 1, k + 2, k + 3, k + 1); }
    }
    return mesh(v, idx);
  }
  const out = square(HALF, CORNER), face = square(HALF - .028, CORNER - .028), inner = square(HALF - .1, CORNER - .06), dot = circle(.0005), hole = circle(1.018), hole2 = circle(1.034);
  const lid = bands([[dot, -.14, hole, -.14, 0, 1], [hole, -.14, hole, -.014, -1, 0], [hole, -.014, hole2, 0, -q, q], [hole2, 0, face, 0, 0, 1], [face, 0, out, -.028, q, q], [out, -.028, out, -.16, 1, 0], [out, -.16, dot, -.16, 0, -1]]);
  const shell = bands([[inner, -.175, face, -.175, 0, 1], [face, -.175, out, -.2, q, q], [out, -.2, out, -2.1, 1, 0]]);
  const room = bands([[inner, -.175, inner, -2.05, -1, 0], [inner, -2.05, dot, -2.05, 0, 1]]);

  // What is cut into the lid. Red: height. Green: amber paint. Blue: white paint.
  function plate() {
    const size = 2048, c = document.createElement('canvas'), g = c.getContext('2d');
    c.width = c.height = size;
    g.fillStyle = '#800000'; g.fillRect(0, 0, size, size);
    g.translate(size / 2, size / 2); g.scale(size / 2 / HALF, size / 2 / HALF);
    g.strokeStyle = '#300000'; g.lineWidth = .006;
    g.beginPath(); g.arc(0, 0, 1.075, 0, TAU); g.stroke();
    for (const x of [-1, 1]) for (const y of [-1, 1]) {
      g.save(); g.translate(x * 1.155, y * 1.155);
      g.fillStyle = '#200000'; g.beginPath(); g.arc(0, 0, .068, 0, TAU); g.fill();
      g.fillStyle = '#d00000'; g.beginPath(); g.arc(0, 0, .056, 0, TAU); g.fill();
      g.rotate(x * y * .4); g.fillStyle = '#100000'; g.beginPath(); for (let i = 0; i < 6; i++) g.lineTo(.029 * Math.cos(i * TAU / 6), .029 * Math.sin(i * TAU / 6)); g.fill();
      g.restore();
    }
    g.fillStyle = '#80ff00'; g.beginPath(); g.moveTo(0, -1.05); g.lineTo(-.032, -1.112); g.lineTo(.032, -1.112); g.fill();
    g.fillStyle = '#4000b0'; g.textAlign = 'center'; g.textBaseline = 'middle'; g.font = '620 .062px Archivo, sans-serif'; g.letterSpacing = '.03px';
    g.fillText(WORDS.lid, 0, 1.2);
    return c;
  }
  const tex = gl.createTexture();
  function engraveLid() {
    gl.activeTexture(gl.TEXTURE2); gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, plate());
    gl.generateMipmap(gl.TEXTURE_2D); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
  }
  const view = 'uniform mat3 R; uniform vec3 T; uniform float S, asp, foc, dist; vec4 look(vec3 w){ float z=w.z-dist; return vec4(w.x*foc/asp,w.y*foc,-z*1.002-.2,-z); }';
  const solid = link(`#version 300 es
  in vec3 pos; in vec3 nor; ${view} out vec3 P,N,V;
  void main(){ P=pos; N=nor; vec3 w=R*(pos*S)+T; V=vec3(0,0,dist)-w; gl_Position=look(w); }`, `#version 300 es
  precision highp float; in vec3 P,N,V; uniform mat3 R; uniform sampler2D K; uniform vec2 L; uniform float part, leak, lamp, alpha, dim; out vec4 o;
  ${LIGHTS}
  float n2(vec2 p){ return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453); }
  void main(){
    vec3 n=N; vec3 paint=vec3(0.); float cut=0.;
    bool front=part<.5&&N.z>.5&&P.z>-.01;
    if(front){ vec2 uv=P.xy/${(HALF * 2).toFixed(3)}+.5; uv.y=1.-uv.y; float e=1./2048.; vec3 k=texture(K,uv).rgb;
      n.xy-=vec2(texture(K,uv+vec2(e,0.)).r-texture(K,uv-vec2(e,0.)).r,-(texture(K,uv+vec2(0.,e)).r-texture(K,uv-vec2(0.,e)).r))*1.6; paint=k; cut=smoothstep(.4,.1,k.r); }
    // The sides are ribbed, as the case of a flight recorder is.
    if(part>.5&&part<1.5&&abs(N.z)<.3){ float z=(P.z+.34)/.17, f=fract(z)-.5; if(P.z<-.34&&P.z>-1.98){ n.z+=smoothstep(.16,.3,abs(f))*(1.-smoothstep(.36,.47,abs(f)))*sign(f)*1.1; cut=smoothstep(.16,.28,abs(f))*.75; } }
    // Powder coating: a fine grain that breaks the light.
    vec2 gr=(abs(N.z)>.5?P.xy:vec2(P.x+P.y,P.z))*420.; n+=(vec3(n2(floor(gr)),n2(floor(gr)+3.),n2(floor(gr)+9.))-.5)*.07;
    n=normalize(R*n); vec3 v=normalize(V), r=reflect(-v,n), ld=normalize(vec3(L.x*1.2-.55,L.y+.8,.9)); float fr=pow(1.-max(dot(n,v),0.),4.), lam=max(dot(n,ld),0.);
    vec3 col=vec3(.0022,.003,.006)+env(r,.55)*.032*(1.+6.*fr)+vec3(.011,.0135,.022)*lam*lam;
    if(abs(N.z)>.6&&abs(N.z)<.8) col+=env(r,.2)*.5; // the edges are bare metal
    col*=1.-cut*.8;
    col+=vec3(1.,.42,.05)*paint.g*(.6+.8*lamp)+vec3(.55,.62,.75)*paint.b*(.3+lam*.5);
    // Light from inside lies on the inner edge of the frame.
    if(part>.5&&part<1.5&&N.z>.5){ float d=max(abs(P.x),abs(P.y))-${(HALF - .1).toFixed(3)}; col+=vec3(.10,.34,1.)*leak*(exp(-max(d,0.)*42.)*.9+.02); }
    // The inner side of the lid: six bolts around a ring, lit from the room.
    if(part<.5&&N.z<-.5){ float q=length(P.xy), a=mod(atan(P.y,P.x),1.0472)-.5236, bolt=length(vec2(q*cos(a)-1.0,q*sin(a))), ring=abs(q-.82); vec3 lit=vec3(.006,.022,.085)*leak*(.12+.88*smoothstep(2.3,.1,length(P.xy-vec2(1.5,0.)))); col=col*.4+lit*(1.-.75*smoothstep(.02,.0,abs(bolt-.075)-.004))*(1.-.7*smoothstep(.012,.0,ring-.006))+lit*1.6*smoothstep(.05,.03,bolt); }
    if(part>1.5){ float d=length(P-vec3(0.,0.,-.78)); vec3 m=abs(N.z)>.5?vec3(P.xy,0.):vec3(abs(N.x)>abs(N.y)?P.y:P.x,P.z,0.); vec2 g=abs(fract(m.xy*3.2+.5)-.5); vec2 fw=max(fwidth(m.xy*3.2),vec2(.006)), ln=1.-smoothstep(fw*.6,fw*1.7,g); float grid=max(ln.x*min(1.,.05/fw.x),ln.y*min(1.,.05/fw.y)), deep=smoothstep(-2.1,-.2,P.z);
      col=vec3(.0004,.0009,.003)+vec3(.014,.06,.24)*(.10/(.12+d*d))*dim+vec3(.02,.09,.34)*grid*(.05+.16*deep)*dim; }
    col=(col*(2.51*col+.03))/(col*(2.43*col+.59)+.14);
    o=vec4(pow(col,vec3(.4545))*alpha,alpha); }`);
  const atS = {};
  for (const n of ['R', 'T', 'S', 'asp', 'foc', 'dist', 'K', 'L', 'part', 'leak', 'lamp', 'alpha', 'dim']) atS[n] = gl.getUniformLocation(solid, n);

  const common = (at, v, M, T) => { gl.uniformMatrix3fv(at.R, false, M); gl.uniform3fv(at.T, T); for (const k of ['S', 'asp', 'foc', 'dist']) gl.uniform1f(at[k], v[k]); };
  const galaxy = createGalaxy(seal, view, common);
  return {
    HALF, engraveLid, galaxy, NODES: galaxy.NODES, human: galaxy.human, denied: galaxy.denied, node: galaxy.node, product: galaxy.product, middle: galaxy.middle,
    solid(v, b) {
      gl.useProgram(solid); gl.activeTexture(gl.TEXTURE2); gl.bindTexture(gl.TEXTURE_2D, tex); gl.uniform1i(atS.K, 2); gl.uniform2f(atS.L, v.lx, v.ly);
      for (const [k, x] of [['leak', b.leak], ['lamp', b.lamp], ['alpha', b.show], ['dim', b.inside]]) gl.uniform1f(atS[k], x);
      for (const [part, m, M, T] of [[2, room, v.R, v.T], [1, shell, v.R, v.T], [0, lid, v.R2, v.T2]]) { if (part === 2 && b.door < .002) continue; common(atS, v, M, T); gl.uniform1f(atS.part, part); gl.bindVertexArray(m.vao); gl.drawElements(gl.TRIANGLES, m.n, gl.UNSIGNED_INT, 0); }
    },
    light(v, b) { if (b.inside > .01) galaxy.draw(v, b); },
  };
}
