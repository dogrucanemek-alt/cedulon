'use strict';
// The seal: an engraved metal mechanism. Its threads, its rim and its numbers come from one SHA-256.
// From the outside in: rim (256 bits), number ring (32 bytes), 18 wheels that roll between two gears,
// a well with three layers of threads that turn against each other, and the disc with the mark.
// Drawn with WebGL 2, without a library. createSeal(canvas) returns null where WebGL 2 is missing.
const TAU = Math.PI * 2;
// The lamps around the metal, shared with the black box.
const LIGHTS = `float box(vec3 d, vec3 c, vec3 u, vec3 v, vec2 h, float b){ float t=dot(d,c); if(t<=0.) return 0.; vec3 q=d/t-c; vec2 a=abs(vec2(dot(q,u),dot(q,v)))-h; return smoothstep(b,-b,max(a.x,a.y)); }
  vec3 env(vec3 d, float b){
    vec3 c=mix(vec3(.004,.008,.022),vec3(.02,.05,.13),smoothstep(-.6,1.,d.y));
    vec3 k=normalize(vec3(L.x*1.3-.35,L.y*1.1+.75,.85));
    vec3 u=normalize(cross(vec3(0,1,0),k)), v=cross(k,u);
    c+=vec3(1.,1.06,1.18)*3.*box(d,k,u,v,vec2(.42,.16),.05+b);
    vec3 k2=normalize(vec3(1.,.1,.35)); u=normalize(cross(vec3(0,1,0),k2)); v=cross(k2,u);
    c+=vec3(.12,.36,1.)*2.6*box(d,k2,u,v,vec2(.16,.95),.08+b);
    vec3 k3=normalize(vec3(-1.,-.35,.4)); u=normalize(cross(vec3(0,1,0),k3)); v=cross(k3,u);
    c+=vec3(.2,.5,1.)*1.1*box(d,k3,u,v,vec2(.1,.8),.1+b);
    return c; }`;

// The engraving as a height picture. Red: how high the metal stands. Green: where blue enamel lies.
function engrave(bytes, second, size) {
  const c = document.createElement('canvas');
  c.width = c.height = size;
  const g = c.getContext('2d', { willReadFrequently: false });
  g.fillStyle = '#000';
  g.fillRect(0, 0, size, size);
  g.translate(size / 2, size / 2);
  g.scale(size / 2 / 1.5, size / 2 / 1.5);
  const { cos, sin } = Math;
  const ring = (a, b, color) => { g.beginPath(); g.arc(0, 0, b, 0, TAU); g.arc(0, 0, a, TAU, 0, true); g.fillStyle = color; g.fill(); };
  ring(.85, .914, '#001a00');
  // The number ring: the 32 bytes, clockwise from the top.
  g.font = '600 .054px Archivo, sans-serif';
  g.textAlign = 'center';
  g.textBaseline = 'middle';
  g.fillStyle = '#ff1a00';
  bytes.forEach((v, i) => {
    g.save();
    g.rotate(i / 32 * TAU);
    g.fillText(v.toString(16).padStart(2, '0').toUpperCase(), 0, -.881);
    g.restore();
  });
  // The rim: 256 teeth, one for each bit.
  for (let i = 0; i < 256; i++) {
    const bit = bytes[i >> 3] & (128 >> (i % 8));
    g.save();
    g.rotate(i / 256 * TAU);
    g.fillStyle = bit ? '#ff0000' : '#500000';
    g.fillRect(-.0045, -.985, .009, bit ? .046 : .026);
    g.restore();
  }
  // The mark in the middle.
  g.strokeStyle = '#ff0000';
  g.lineCap = 'butt';
  g.lineWidth = .026;
  for (const r of [.145, .098, .051]) { g.beginPath(); g.arc(.008, 0, r, TAU * .115, TAU * .885); g.stroke(); }
  // The second seal: every byte of a real 4,627-byte ML-DSA-87 signature is one dot.
  const rows = 13;
  let at = 0;
  for (let row = 0; row < rows; row++) {
    const r = 1.095 + row * .0255, inRow = Math.round(4627 * r / Array.from({ length: rows }, (_, i) => 1.095 + i * .0255).reduce((a, b) => a + b));
    const count = row === rows - 1 ? 4627 - at : inRow;
    for (let i = 0; i < count; i++, at++) {
      const v = second ? second[at] : (at * 73) & 255, a = i / count * TAU, s = .0032 + v / 255 * .0042;
      g.fillStyle = `rgb(${120 + (v >> 1)},0,0)`;
      g.beginPath();
      g.arc(r * cos(a), r * sin(a), s, 0, TAU);
      g.fill();
    }
  }
  return c;
}

// The threads: three layers, one in each colour channel, so that each can turn on its own.
function threads(bytes, size) {
  const c = document.createElement('canvas');
  c.width = c.height = size;
  const g = c.getContext('2d');
  g.fillStyle = '#000';
  g.fillRect(0, 0, size, size);
  g.translate(size / 2, size / 2);
  g.scale(size / 2 / .72, size / 2 / .72);
  g.globalCompositeOperation = 'lighter';
  const { cos, sin } = Math, phase = i => bytes[i] / 255 * TAU;
  const weave = (count, radius, width, tone) => {
    g.lineWidth = width;
    g.strokeStyle = tone;
    for (let l = 0; l < count; l++) {
      const f = l / (count - 1);
      g.beginPath();
      for (let p = 0; p <= 900; p++) { const t = p / 900 * TAU, r = .25 + (radius(t, f) - .25) * .79; g.lineTo(r * cos(t), r * sin(t)); }
      g.stroke();
    }
  };
  const n = 8 + bytes[0] % 5, k = 5 + bytes[4] % 4, w = 12 + bytes[10] % 10;
  weave(24, (t, f) => .47 + .22 * f + (.075 - .02 * f) * cos(n * t + phase(1) + 3.8 * f) + .022 * sin(n * 2 * t + phase(3) - 5 * f), .0024, '#c00000');
  weave(12, (t, f) => .735 + .018 * cos(n * t + phase(1)) + (.02 + .012 * f) * sin(w * t + 4.6 * f), .0025, '#00a800');
  weave(20, (t, f) => .34 + .19 * f + (.035 + .045 * f) * sin(k * t + phase(5) - 4 * f) + .016 * cos(2 * k * t + phase(6) + 4 * f), .0026, '#00b800');
  weave(20, (t, f) => .34 + .37 * f + (.03 + .03 * f) * cos((k + 4) * t + phase(8) + f * 7) + .02 * sin(n * t - 6 * f), .0026, '#0000b8');
  return c;
}

function createSeal(canvas) {
  const gl = canvas.getContext('webgl2', { alpha: true, antialias: true, premultipliedAlpha: true });
  if (!gl) return null;
  const vs = `#version 300 es
  in vec3 pos; in vec3 nor; uniform mat3 R; uniform vec3 T; uniform vec2 off; uniform float S, asp, foc, dist, dz, spin;
  out vec3 P, N, V; out vec2 W;
  void main(){ float c=cos(spin), s=sin(spin); mat2 m=mat2(c,s,-s,c);
    P=pos; vec3 q=vec3(m*pos.xy+off,pos.z+dz); W=q.xy; vec3 n=vec3(m*nor.xy,nor.z);
    vec3 w=R*(q*S)+T; V=vec3(0,0,dist)-w; N=n;
    float z=w.z-dist; gl_Position=vec4(w.x*foc/asp,w.y*foc,(-z*1.002-.2),-z); }`;
  const fs = `#version 300 es
  precision highp float; in vec3 P,N,V; in vec2 W; uniform mat3 R; uniform sampler2D H, G; uniform vec2 L, wave, scan; uniform vec3 web; uniform float crack, spin, glow, kind, hold, lamp, time, phi, mark; out vec4 o;
  const vec3 AMBER=vec3(1.,.42,.05), BLUE=vec3(.12,.45,1.);
  ${LIGHTS}
  vec2 h2(vec2 p){ p=vec2(dot(p,vec2(127.1,311.7)),dot(p,vec2(269.5,183.3))); return fract(sin(p)*43758.5453); }
  vec2 turn(vec2 p, float a){ float c=cos(a), s=sin(a); return vec2(c*p.x-s*p.y,s*p.x+c*p.y); }
  // Light that belongs to the story: a wave between rim and middle, and a writing head that goes round.
  float signal(vec2 p){ float r=length(p), w=(r-wave.x)/.04, a=mod(scan.x-atan(p.x,p.y),6.2831853); return exp(-w*w)*wave.y*1.5+exp(-a*1.5)*scan.y*1.1; }
  float cone(vec2 rad, vec3 v){ vec3 ld=normalize(vec3(L.x*1.2-.55,L.y+.8,.9)); return pow(abs(dot(normalize(ld.xy-v.xy*.6),rad)),14.); }
  float cone2(vec2 rad){ return pow(abs(dot(normalize(vec2(.95,-.3)+L*.4),rad)),22.); }
  // The well: a dark floor and three layers of threads above each other. The eye looks past the upper ones.
  vec3 well(vec2 p, vec3 v, vec2 dx, vec2 dy){
    vec3 vo=transpose(R)*v; vec2 par=vo.xy/max(vo.z,.3); vec3 ld=normalize(vec3(L.x*1.2-.55,L.y+.8,.9));
    vec2 q=p-par*.24; float r=length(q); vec2 rd=q/max(r,1e-4);
    vec3 col=vec3(.0006,.004,.02)+vec3(.008,.05,.22)*(cone(rd,v)*.55+cone2(rd)*.5);
    col*=.72+.28*sin(r*520.); col+=BLUE*exp(-max(r-.24,0.)*11.)*(.10+.5*lamp); col*=smoothstep(.235,.30,r)*(1.-smoothstep(.62,.70,r));
    for(int i=2;i>=0;i--){
      float fi=float(i), wa=web[i]; q=p-par*(.012+.075*fi); r=length(q); float a=atan(q.y,q.x), win=smoothstep(.246,.27,r)*(1.-smoothstep(.672,.69,r));
      float dir=i==1?-1.:1.; vec2 u=turn(q*(1.+win*.014*sin(a*(6.+fi*3.)-dir*time*(1.1+.3*fi))/max(r,.1)),-wa);
      vec2 uv=u/1.44+.5; uv.y=1.-uv.y; vec3 m=vec3(i==0,i==1,i==2); float e=1./float(textureSize(G,0).x);
      vec2 gx=turn(dx,-wa)/1.44, gy=turn(dy,-wa)/1.44;
      #define TH(o) dot(textureGrad(G,uv+(o),gx,gy).rgb,m)
      float h=TH(vec2(0.)); vec2 d=vec2(TH(vec2(e,0.))-TH(vec2(-e,0.)),-(TH(vec2(0.,e))-TH(vec2(0.,-e))));
      vec2 so=turn(vec2(-.012,-.014),-wa)/1.44; col*=1.-.6*win*smoothstep(.0,.5,dot(textureLod(G,uv+vec2(so.x,-so.y),2.2).rgb,m));
      vec3 n=normalize(R*vec3(-turn(d,wa)*1.7,1.)), rf=reflect(-v,n); rd=q/max(r,1e-4); vec3 metal=mix(vec3(.30,.37,.52),vec3(.95,.98,1.),h);
      float lam=max(dot(n,ld),0.); vec3 c=(env(rf,.12)*.9+vec3(.80,.88,1.)*cone(rd,v)*.75+vec3(.1,.36,1.)*cone2(rd)*.9+lam*lam*.42)*metal;
      c=mix(c,(c*.55+.10)*vec3(.10,.36,1.),min(1.,fi*.8))*(1.-.24*fi); c+=mix(BLUE,AMBER,hold)*signal(p)*(1.-.2*fi)+BLUE*glow*.14;
      col=mix(col,c,win*smoothstep(.10,.52,h)); }
    return col; }
  void main(){
    vec2 dx=dFdx(P.xy), dy=dFdy(P.xy); dx=turn(dx,spin); dy=turn(dy,spin);
    vec2 p=W; vec3 n=normalize(N); float edge=1.; vec2 id=vec2(0.);
    if(crack>.001){
      vec2 q=p*2.6+.6*vec2(sin(p.y*3.),cos(p.x*3.)), g=floor(q), f=fract(q); float a=9., b=9.; vec2 mr=vec2(0.);
      for(int y=-1;y<=1;y++) for(int x=-1;x<=1;x++){ vec2 c=vec2(x,y), r=c+h2(g+c)-f; float d=dot(r,r); if(d<a){a=d;mr=r;id=g+c;} }
      for(int y=-2;y<=2;y++) for(int x=-2;x<=2;x++){ vec2 c=vec2(x,y), r=c+h2(g+c)-f; if(dot(mr-r,mr-r)>1e-5) b=min(b,dot(.5*(mr+r),normalize(r-mr))); }
      edge=b; }
    float gap=crack*.016;
    vec2 rnd=h2(id+7.)-.5;
    float face=smoothstep(.85,.97,abs(N.z));
    vec2 uv=(P.xy+rnd*crack*.035)/3.+.5; uv.y=1.-uv.y;
    vec2 e=vec2(1.)/vec2(textureSize(H,0));
    float h=texture(H,uv).r, en=texture(H,uv).g; bool plain=kind>1.5; if(plain){ h=.62; en=0.; }
    vec2 d=vec2(texture(H,uv+vec2(e.x,0)).r-texture(H,uv-vec2(e.x,0)).r, -(texture(H,uv+vec2(0,e.y)).r-texture(H,uv-vec2(0,e.y)).r));
    float cs=cos(spin), sn=sin(spin); d=plain?vec2(0.):mat2(cs,sn,-sn,cs)*d;
    n=normalize(n+face*vec3(-d*1.9,0.)+vec3(rnd*crack*.55,0.));
    if(face<.5&&!plain){ float a=atan(P.y,P.x); vec2 t=vec2(-sin(a+spin),cos(a+spin)); n=normalize(n+vec3(t*sin(a*256.)*.55*(1.-abs(N.z)),0.)); }
    n=normalize(R*n); vec3 v=normalize(V); vec3 r=reflect(-v,n); float fr=pow(1.-max(dot(n,v),0.),4.);
    vec3 metal=mix(vec3(.30,.37,.52),vec3(.93,.96,1.),h);
    float rough=mix(.35,.08,h);
    vec3 col=env(r,rough)*metal*(.5+.5*h);
    // Turned metal: the light stands as two bright cones on the face.
    vec2 rad=normalize((kind>2.5&&kind<3.5?turn(P.xy,spin):p)+1e-5); vec3 ld=normalize(vec3(L.x*1.2-.55,L.y+.8,.9));
    float cone=cone(rad,v), cone2=cone2(rad);
    col+=face*(vec3(.78,.86,1.)*cone*.62+vec3(.1,.34,1.)*cone2*.7)*metal*(.35+.65*h);
    float lam=max(dot(n,ld),0.); col+=face*h*metal*lam*lam*.3;
    vec3 enamel=vec3(.0006,.004,.022)+env(r,.02)*vec3(.4,.7,1.)*.02*(1.+4.*fr)+vec3(.01,.05,.2)*cone*.35;
    float isE=face*smoothstep(.02,.12,en)*(1.-smoothstep(.12,.5,h));
    col=mix(col,enamel,isE*.93);
    vec3 sig=mix(BLUE,AMBER,hold); float R0=length(p), si=signal(p);
    if(kind>1.5&&kind<2.5&&face>.5) col=well(p+rnd*crack*.05,v,dx,dy)*max(.55,1.+dot(rnd,vec2(1.2))*crack);
    else if(kind>2.5&&kind<3.5){ float q=length(P.xy); col=mix(col,vec3(dot(col,vec3(.33))),.3)*vec3(.40,.58,.92); col*=.6+.4*smoothstep(.0,.004,abs(q-.033)-.0015); if(face>.5&&q<.021){ float g=1.-q/.021; col=sig*(.14+1.7*lamp)*(.25+g*1.2)+vec3(.9,.95,1.)*pow(max(dot(normalize(n+R*vec3(P.xy*16.,0.)),normalize(ld+v)),0.),60.)*.8; } }
    else if(kind>3.5&&face>.5){ float sg=6.2831853/18., a=mod(atan(p.y,p.x)-phi+sg*.5,sg)-sg*.5; float q=length(vec2(R0-.765,a*.765)); col=(vec3(.002,.010,.045)+vec3(.02,.10,.42)*cone*.4)*smoothstep(.052,.115,q)*smoothstep(.70,.735,R0)*(1.-smoothstep(.80,.83,R0))+sig*(lamp*.16+si*.10)*exp(-q*22.); }
    if(kind>.5&&kind<1.5&&face>.5){ col=mix(vec3(.001,.007,.034)+env(r,.05)*vec3(.4,.7,1.)*.02+vec3(.01,.05,.2)*cone*.5, env(r,.1)*vec3(.6,.8,1.)*.5+vec3(.1,.33,1.)*(.22+.8*h)+cone*.5, smoothstep(.25,.6,h)); }
    // The number that stands at the mark of the dial.
    if(kind<.5&&R0>.85&&R0<.915) col+=AMBER*mark*1.5*smoothstep(.3,.7,h)*smoothstep(.085,.06,abs(atan(p.x,p.y)));
    col+=fr*vec3(.05,.14,.4)*.6;
    if(kind<1.5||kind>2.5){ col+=sig*h*si*(kind>.5&&kind<1.5?.25:.9)*face; if(kind<.5&&R0>.925) col+=AMBER*hold*(.05+h*h)*.95*(face*.8+.2); if(kind<.5&&R0<.24) col+=mix(BLUE,vec3(1.),.35)*lamp*h*.8*face; }
    col+=vec3(.03,.16,.7)*h*glow*.22*face*(plain?0.:1.);
    if(crack>.001){ float hot=exp(-max(edge-gap,0.)*70.)*crack; col=mix(col,vec3(dot(col,vec3(.35)))*vec3(1.,.74,.5),crack*.5); col+=vec3(1.,.36,.04)*hot*.5; if(edge<gap) { o=vec4(vec3(.02,.006,.0),1.); return; } }
    col=(col*(2.51*col+.03))/(col*(2.43*col+.59)+.14);
    o=vec4(pow(col,vec3(.4545)),1.); }`;
  const shade = (type, src) => { const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s); if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw Error(gl.getShaderInfoLog(s)); return s; };
  const link = (a, b, second = 'nor') => { const p = gl.createProgram(); gl.attachShader(p, shade(gl.VERTEX_SHADER, a)); gl.attachShader(p, shade(gl.FRAGMENT_SHADER, b)); gl.bindAttribLocation(p, 0, 'pos'); gl.bindAttribLocation(p, 1, second); gl.linkProgram(p); if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw Error(gl.getProgramInfoLog(p)); return p; };
  const coin = link(vs, fs), at = {};
  for (const n of ['R', 'T', 'S', 'asp', 'foc', 'dist', 'dz', 'spin', 'H', 'L', 'crack', 'glow', 'kind', 'G', 'off', 'web', 'wave', 'scan', 'hold', 'lamp', 'time', 'phi', 'mark']) at[n] = gl.getUniformLocation(coin, n);
  const dark = link('#version 300 es\nin vec3 pos; out vec2 q; uniform vec4 B; void main(){ q=pos.xy; gl_Position=vec4(B.xy+pos.xy*B.zw,.99,1.); }',
    '#version 300 es\nprecision highp float; in vec2 q; out vec4 o; uniform float a; void main(){ float d=length(q); o=vec4(0.,0.,0.,a*smoothstep(1.,.45,d)); }');
  const atB = gl.getUniformLocation(dark, 'B'), atA = gl.getUniformLocation(dark, 'a');

  // One ring is a turned profile: back, inner wall, bevel, face, bevel, outer wall.
  function lathe(a, b, high) {
    const v = [], idx = [], v0 = Math.max(a, .0001), bev = .011, q = Math.SQRT1_2, N = 320;
    const line = [[v0, 0, -1, 0], [v0, high - bev, -1, 0], [v0, high - bev, -q, q], [v0 + bev, high, -q, q], [v0 + bev, high, 0, 1], [b - bev, high, 0, 1], [b - bev, high, q, q], [b, high - bev, q, q], [b, high - bev, 1, 0], [b, 0, 1, 0]];
    for (let i = 0; i <= N; i++) { const t = i / N * TAU, c = Math.cos(t), s = Math.sin(t); for (const [r, z, nr, nz] of line) v.push(r * c, r * s, z, nr * c, nr * s, nz); }
    const m = line.length;
    for (let i = 0; i < N; i++) for (let j = 0; j < m - 1; j += 2) { const p = i * m + j, r = p + m; idx.push(p, r, p + 1, r, r + 1, p + 1); }
    return mesh(v, idx);
  }
  function mesh(v, idx) {
    const vao = gl.createVertexArray();
    gl.bindVertexArray(vao);
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(v), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 24, 0);
    gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 3, gl.FLOAT, false, 24, 12);
    gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint32Array(idx), gl.STATIC_DRAW);
    return { vao, n: idx.length };
  }
  // A gear: n teeth on the pitch circle, looking out (way 1) or in (way -1), and a plain edge at the other side.
  function gear(n, pitch, plain, high, way) {
    const v = [], idx = [], tip = pitch + way * .009, root = pitch - way * .011, b = .004, q = Math.SQRT1_2, line = [];
    for (let i = 0; i < n; i++) for (const [f, r] of [[-.29, root], [-.13, tip], [.13, tip], [.29, root]]) line.push([(i + f) / n * TAU, r]);
    const put = (r, a, z, nx, ny, nz) => { v.push(r * Math.cos(a), r * Math.sin(a), z, nx, ny, nz); return v.length / 6 - 1; };
    line.forEach(([a, r], i) => {
      const [a2, r2] = line[(i + 1) % line.length], ex = r2 * Math.cos(a2) - r * Math.cos(a), ey = r2 * Math.sin(a2) - r * Math.sin(a), l = Math.hypot(ex, ey) || 1, nx = ey / l * way, ny = -ex / l * way;
      const strip = (p, m) => { const k = [put(p[0], a, p[1], ...m), put(p[0] + r2 - r, a2, p[1], ...m), put(p[2], a, p[3], ...m), put(p[2] + (p[4] ? 0 : r2 - r), a2, p[3], ...m)]; idx.push(k[0], k[1], k[2], k[1], k[3], k[2]); };
      strip([r, 0, r, high - b], [nx, ny, 0]);
      strip([r, high - b, r - way * b, high], [nx * q, ny * q, q]);
      strip([r - way * b, high, plain, high, 1], [0, 0, 1]);
    });
    return mesh(v, idx);
  }
  // Two gears and 18 wheels between them. The teeth meet: 141 + 2 x 12 = 165.
  const SUN = 141, WHEEL = 12, RING = 165, WHEELS = 18, AXLE = .765;
  const core = lathe(0, .235, .09), well = lathe(.243, .694, .06), bytesRing = lathe(.842, .922, .08), rim = lathe(.928, 1, .1), floor = lathe(.70, .842, .012);
  const sunGear = gear(SUN, .705, .69, .072, 1), ringGear = gear(RING, .825, .846, .068, -1), wheel = gear(WHEEL, .06, 0, .064, 1), outer = lathe(1.06, 1.435, .07);
  const quad = gl.createVertexArray();
  gl.bindVertexArray(quad);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 0, 1, -1, 0, -1, 1, 0, 1, 1, 0]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 0, 0);

  const tex = gl.createTexture(), tex2 = gl.createTexture(), aniso = gl.getExtension('EXT_texture_filter_anisotropic');
  function pattern(bytes, second) {
    const size = Math.min(gl.getParameter(gl.MAX_TEXTURE_SIZE), innerWidth < 700 ? 1536 : 3072);
    for (const [unit, t, picture] of [[0, tex, engrave(bytes, second, size)], [1, tex2, threads(bytes, Math.round(size * .67))]]) {
      gl.activeTexture(gl.TEXTURE0 + unit);
      gl.bindTexture(gl.TEXTURE_2D, t);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, picture);
      gl.generateMipmap(gl.TEXTURE_2D);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
      if (aniso) gl.texParameterf(gl.TEXTURE_2D, aniso.TEXTURE_MAX_ANISOTROPY_EXT, 8);
    }
  }
  const asp0 = () => canvas.clientWidth / canvas.clientHeight, foc = 2.6, dist = 4.6, half = dist / foc;
  // Rotation: z, then y, then x. Column order.
  const matrix = s => { const [cx, sx, cy, sy, cz, sz] = [s.rx, s.ry, s.rz].flatMap(a => [Math.cos(a), Math.sin(a)]); return [cy * cz, sx * sy * cz + cx * sz, -cx * sy * cz + sx * sz, -cy * sz, -sx * sy * sz + cx * cz, cx * sy * sz + sx * cz, sy, -sx * cy, cx * cy]; };
  // Where a point of the seal stands on the canvas, in CSS pixels.
  function place(s, r, a, z) {
    const R = matrix(s), q = [r * Math.cos(a) * s.s, r * Math.sin(a) * s.s, z * s.s], w = [0, 1, 2].map(i => R[i] * q[0] + R[i + 3] * q[1] + R[i + 6] * q[2]), d = dist - w[2] - s.lift * .6;
    return [((w[0] + s.x * half * asp0()) * foc / asp0() / d + 1) / 2 * canvas.clientWidth, (1 - (w[1] + s.y * half) * foc / d) / 2 * canvas.clientHeight];
  }
  // The lid turns on a hinge at its right edge and takes the seal with it.
  const times = (A, B) => Array.from({ length: 9 }, (_, n) => [0, 1, 2].reduce((t, k) => t + A[k * 3 + n % 3] * B[Math.floor(n / 3) * 3 + k], 0));
  function stand(s, hinge = 0) {
    const R = matrix(s), asp = canvas.clientWidth / canvas.clientHeight, T = [s.x * half * asp, s.y * half, s.lift * .6], a = (s.door || 0) * 2.75, c = Math.cos(a), n = Math.sin(a), D = [c, 0, -n, 0, 1, 0, n, 0, c], off = [hinge - c * hinge, 0, n * hinge];
    return { R, T, R2: times(R, D), T2: T.map((t, r) => t + s.s * (R[r] * off[0] + R[r + 6] * off[2])), S: s.s, asp, foc, dist, h: canvas.height, lx: s.lx, ly: s.ly };
  }
  const rest = { core: 0, sun: 0, byte: 0, rim: 0, web: [0, 0, 0], press: 0, hold: 0, wave: 2, waveK: 0, scan: 0, scanK: 0, lamp: 0, t: 0 };
  function draw(s) {
    const m = s.m || rest;
    const dpr = Math.min(devicePixelRatio || 1, s.sharp || 2), w = Math.round(canvas.clientWidth * dpr), h = Math.round(canvas.clientHeight * dpr);
    if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
    gl.viewport(0, 0, w, h);
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    if (s.s <= .001) return;
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    const asp = w / h;
    const b = s.box && s.box.show > .004 ? s.box : null, v = stand(s, b ? b.of.HALF : 0);
    if (b) { gl.enable(gl.DEPTH_TEST); b.of.solid(v, b); }
    if (s.shadow > .01) {
      gl.disable(gl.DEPTH_TEST);
      gl.useProgram(dark);
      const r = s.s / half * (1.16 + s.lift * .5);
      gl.uniform4f(atB, s.x + (.02 + s.lift * .06) / asp, s.y - .035 - s.lift * .12, r / asp, r);
      gl.uniform1f(atA, s.shadow * .72);
      gl.bindVertexArray(quad);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    }
    gl.enable(gl.DEPTH_TEST);
    gl.useProgram(coin);
    gl.uniformMatrix3fv(at.R, false, v.R2);
    gl.uniform3fv(at.T, v.T2);
    gl.uniform1f(at.mark, b ? b.mark : 0);
    for (const [k, v] of [['S', s.s], ['asp', asp], ['foc', foc], ['dist', dist], ['crack', s.crack], ['glow', s.glow]]) gl.uniform1f(at[k], v);
    gl.uniform2f(at.L, s.lx, s.ly);
    gl.uniform1i(at.H, 0);
    gl.uniform1i(at.G, 1);
    gl.uniform3fv(at.web, m.web);
    gl.uniform2f(at.wave, m.wave, m.waveK);
    gl.uniform2f(at.scan, m.scan, m.scanK);
    // The wheels follow from the two gears, as in a real drive.
    const phi = (m.byte * RING + m.sun * SUN) / (RING + SUN), open = s.apart * .42;
    for (const [k, v] of [['hold', m.hold], ['time', m.t], ['phi', phi], ['lamp', m.lamp]]) gl.uniform1f(at[k], v);
    const put = (part, kind, z, spin, x = 0, y = 0) => { gl.uniform1f(at.kind, kind); gl.uniform1f(at.dz, z); gl.uniform1f(at.spin, spin); gl.uniform2f(at.off, x, y); gl.bindVertexArray(part.vao); gl.drawElements(gl.TRIANGLES, part.n, gl.UNSIGNED_INT, 0); };
    put(core, 0, 1.7 * open - m.press * .05, m.core);
    put(well, 2, .75 * open, m.sun);
    put(sunGear, 5, .75 * open, m.sun);
    put(bytesRing, 0, 0, m.byte);
    put(ringGear, 5, 0, m.byte);
    put(rim, 0, -.75 * open, m.rim);
    put(floor, 4, .2 * open, 0);
    for (let i = 0; i < WHEELS; i++) {
      const a = phi + i / WHEELS * TAU, x = AXLE * Math.cos(a), y = AXLE * Math.sin(a), near = ((m.scan - Math.atan2(x, y)) % TAU + TAU) % TAU;
      gl.uniform1f(at.lamp, Math.min(1.4, .12 + m.hold * .9 + m.lamp * .5 + Math.exp(-near * 1.5) * m.scanK + Math.exp(-(((AXLE - m.wave) / .07) ** 2)) * m.waveK));
      put(wheel, 3, .35 * open, a + Math.PI - Math.PI / WHEEL + (a - m.sun) * SUN / WHEEL, x, y);
    }
    gl.uniform2f(at.off, 0, 0);
    gl.uniform1f(at.lamp, m.lamp);
    if (s.second > .01) {
      gl.uniform1f(at.kind, 1);
      gl.uniform1f(at.crack, 0);
      gl.uniform1f(at.dz, (1 - s.second) * -2.6);
      gl.uniform1f(at.spin, (1 - s.second) * 1.6);
      gl.bindVertexArray(outer.vao);
      gl.drawElements(gl.TRIANGLES, outer.n, gl.UNSIGNED_INT, 0);
    }
    if (b) b.of.light(v, b);
  }
  return { pattern, draw, place, stand, gl, link, mesh };
}
