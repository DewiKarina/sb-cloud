/* SB Cloud dashboard — vanilla JS SPA, hash routing.
   Semua data berasal dari API backend (same origin, /api/*).
   Tidak ada data contoh: kalau API mengembalikan kosong, tampilkan 0 / "belum ada". */
'use strict';

var TOKEN_KEY = 'sbcloud_token';
var ZONE_KEY = 'sbcloud_zone';
var view = document.getElementById('view');
var pageTitle = document.getElementById('pageTitle');

function esc(s){ if(s===null||s===undefined) return ''; return String(s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];}); }
function getToken(){ return localStorage.getItem(TOKEN_KEY); }
function setToken(t){ if(t) localStorage.setItem(TOKEN_KEY,t); else localStorage.removeItem(TOKEN_KEY); }
function getZoneId(){ return localStorage.getItem(ZONE_KEY) || ''; }
function setZoneId(id){ if(id) localStorage.setItem(ZONE_KEY,id); else localStorage.removeItem(ZONE_KEY); }
function fmtNum(n){ if(n===null||n===undefined||isNaN(n)) return '0'; return Number(n).toLocaleString('id-ID'); }
function fmtBytes(n){ if(!n) return '0 B'; var u=['B','KB','MB','GB','TB']; var i=0; while(n>=1024&&i<u.length-1){n/=1024;i++;} return n.toFixed(i?1:0)+' '+u[i]; }
function fmtDate(s){ if(!s) return '—'; var d=new Date(s); return isNaN(d)?esc(s):d.toLocaleString('id-ID'); }
function toast(msg, kind){ var t=document.createElement('div'); t.className='toast '+(kind||''); t.textContent=msg; document.getElementById('toastRoot').appendChild(t); setTimeout(function(){ t.remove(); }, 4500); }
function showLoading(msg){ view.innerHTML='<div class="loading">'+esc(msg||'Memuat…')+'</div>'; }
function showError(msg){ view.innerHTML='<div class="alert error">'+esc(msg)+'</div>'; }

/* ---- API client ---- */
async function api(path, opts){
  opts = opts || {};
  var headers = {'Content-Type':'application/json'};
  var tok = getToken();
  if(tok) headers['Authorization']='Bearer '+tok;
  // Timeout: tanpa ini, fetch yang menggantung membuat halaman membeku
  // selamanya di "Memuat…" / "API: memeriksa…" tanpa pernah error.
  var controller = (typeof AbortController !== 'undefined') ? new AbortController() : null;
  var timer = null;
  if(controller){ timer = setTimeout(function(){ controller.abort(); }, opts.timeout || 15000); }
  var res;
  try {
    res = await fetch(path, {method:opts.method||'GET', headers:headers, body:opts.body?JSON.stringify(opts.body):undefined, signal:controller?controller.signal:undefined});
  } catch(e){ throw new Error('Gagal menghubungi server: '+e.message); }
  finally { if(timer) clearTimeout(timer); }
  var json = null;
  try { json = await res.json(); } catch(e){ throw new Error('Respons server bukan JSON (HTTP '+res.status+')'); }
  if(!json.ok){ var m = (json.error&&json.error.message) || ('HTTP '+res.status); var err = new Error(m); err.code = json.error && json.error.code; err.status = res.status; throw err; }
  return json.data;
}
async function apiForm(path, formData){
  var headers = {};
  var tok = getToken();
  if(tok) headers['Authorization']='Bearer '+tok;
  var controller = (typeof AbortController !== 'undefined') ? new AbortController() : null;
  var timer = null;
  if(controller){ timer = setTimeout(function(){ controller.abort(); }, 15000); }
  var res;
  try {
    res = await fetch(path, {method:'POST', headers:headers, body:formData, signal:controller?controller.signal:undefined});
  } finally { if(timer) clearTimeout(timer); }
  var json = await res.json().catch(function(){ return null; });
  if(!json || !json.ok){ throw new Error((json&&json.error&&json.error.message)||('HTTP '+res.status)); }
  return json.data;
}
function apiErr(e){ return e && e.message ? e.message : 'Terjadi kesalahan.'; }

/* ---- Auth state ---- */
var currentUser = null;
async function loadMe(){
  try { var d = await api('/api/auth/me'); currentUser = d.user || d; }
  catch(e){ currentUser = null; }
  var ub = document.getElementById('userBox');
  ub.textContent = currentUser ? (currentUser.email||'') + (currentUser.name ? ' · '+currentUser.name : '') : 'Belum masuk';
  document.getElementById('logoutBtn').style.display = currentUser ? '' : 'none';
  return currentUser;
}
function requireAuth(){
  if(!getToken()){ location.hash = '#/login'; return false; }
  return true;
}

/* ---- Zones ---- */
var zonesCache = [];
async function loadZones(){
  // TIDAK BOLEH throw: semua pemanggil (init, login, signup, semua render*)
  // mengandalkannya, dan satu throw di sini dulu mematikan boot aplikasi.
  // Backend mengembalikan {zones:[...]} dibungkus {ok:true,data:...},
  // jadi api() menghasilkan OBJEK, bukan array — buka dengan asList().
  try {
    var d = await api('/api/zones');
    zonesCache = asList(d && d.zones !== undefined ? d.zones : d);
  } catch(e){ zonesCache = []; }
  if(!Array.isArray(zonesCache)) zonesCache = [];
  try {
    var sel = document.getElementById('zoneSelect');
    var cur = getZoneId();
    if(sel){
      sel.innerHTML = '<option value="">— pilih zona —</option>' + zonesCache.map(function(z){
        return '<option value="'+esc(z.id)+'"'+(String(z.id)===String(cur)?' selected':'')+'>'+esc(z.name||z.domain||z.id)+'</option>';
      }).join('');
    }
    if(cur && !zonesCache.some(function(z){ return String(z.id)===String(cur); })) setZoneId('');
  } catch(e){ /* dropdown gagal dirender: jangan matikan halaman */ }
  return zonesCache;
}
function activeZone(){ return zonesCache.find(function(z){ return String(z.id)===String(getZoneId()); }) || null; }
function needZone(){
  if(!getZoneId()){ view.innerHTML = '<div class="card"><h2>Belum ada zona dipilih</h2><p class="muted">Pilih zona dari dropdown di sidebar, atau buat zona baru di halaman DNS.</p><p><a class="btn" href="#/dns">Ke halaman DNS</a></p></div>'; return false; }
  return true;
}
document.getElementById('zoneSelect').addEventListener('change', function(e){
  setZoneId(e.target.value);
  render();
});
document.getElementById('zoneAddBtn').addEventListener('click', function(){ location.hash = '#/dns'; setTimeout(function(){ openZoneModal(); }, 300); });
document.getElementById('logoutBtn').addEventListener('click', async function(){
  try { await api('/api/auth/logout', {method:'POST'}); } catch(e){}
  setToken(null); currentUser = null; location.hash = '#/login'; render();
});
document.getElementById('menuBtn').addEventListener('click', function(){ document.getElementById('sidebar').classList.add('open'); });
document.getElementById('sidebarClose').addEventListener('click', function(){ document.getElementById('sidebar').classList.remove('open'); });

/* ---- Modal helpers ---- */
function openModal(title, bodyHtml, onSubmit, submitLabel){
  var root = document.getElementById('modalRoot');
  root.innerHTML = '<div class="modal-backdrop"><form class="modal" id="modalForm"><h2>'+esc(title)+'</h2><div>'+bodyHtml+'</div><div class="modal-actions"><button type="button" class="btn btn-secondary" id="modalCancel">Batal</button><button type="submit" class="btn">'+esc(submitLabel||'Simpan')+'</button></div></form></div>';
  var form = document.getElementById('modalForm');
  document.getElementById('modalCancel').onclick = closeModal;
  root.querySelector('.modal-backdrop').addEventListener('click', function(e){ if(e.target===this) closeModal(); });
  form.addEventListener('submit', function(e){ e.preventDefault(); if(onSubmit) onSubmit(new FormData(form)); });
  return form;
}
function closeModal(){ document.getElementById('modalRoot').innerHTML=''; }
function field(name, label, value, type, attrs){
  return '<label>'+esc(label)+'<input name="'+esc(name)+'" type="'+esc(type||'text')+'" value="'+esc(value===undefined?'':value)+'" '+(attrs||'')+'></label>';
}
function selectField(name, label, options, selected){
  return '<label>'+esc(label)+'<select name="'+esc(name)+'">'+options.map(function(o){
    var v = typeof o==='string'?o:o.value, t = typeof o==='string'?o:o.label;
    return '<option value="'+esc(v)+'"'+(String(v)===String(selected)?' selected':'')+'>'+esc(t)+'</option>';
  }).join('')+'</select></label>';
}
function confirmAction(msg, fn){
  var root = document.getElementById('modalRoot');
  root.innerHTML = '<div class="modal-backdrop"><div class="modal"><h2>Konfirmasi</h2><p>'+esc(msg)+'</p><div class="modal-actions"><button class="btn btn-secondary" id="cfCancel">Batal</button><button class="btn btn-danger" id="cfOk">Ya, lanjutkan</button></div></div></div>';
  document.getElementById('cfCancel').onclick = closeModal;
  document.getElementById('cfOk').onclick = function(){ closeModal(); fn(); };
}

/* ---- SVG line chart (tanpa library) ---- */
function lineChart(points, opts){
  opts = opts || {};
  var w = 720, h = 220, pad = 28;
  if(!points || !points.length) return '<div class="empty">Belum ada data untuk grafik ini.</div>';
  var vals = points.map(function(p){ return p.value||0; });
  var max = Math.max.apply(null, vals.concat([1]));
  var stepX = (w-2*pad)/Math.max(points.length-1,1);
  var xy = points.map(function(p,i){ return [pad+i*stepX, h-pad-(p.value||0)/max*(h-2*pad)]; });
  var d = xy.map(function(p,i){ return (i?'L':'M')+p[0].toFixed(1)+','+p[1].toFixed(1); }).join(' ');
  var labels = points.filter(function(_,i){ return i%Math.ceil(points.length/6)===0; }).map(function(p,i,arr){
    var idx = points.indexOf(p); return '<text x="'+(pad+idx*stepX)+'" y="'+(h-6)+'" font-size="10" fill="#6b7280" text-anchor="middle">'+esc(p.label||'')+'</text>';
  }).join('');
  return '<svg viewBox="0 0 '+w+' '+h+'" style="width:100%;height:auto" role="img" aria-label="Grafik"><path d="'+d+' L'+(pad+(points.length-1)*stepX)+','+(h-pad)+' L'+pad+','+(h-pad)+' Z" fill="rgba(246,130,31,.12)"/><path d="'+d+'" fill="none" stroke="#f6821f" stroke-width="2"/>'+labels+'<text x="'+pad+'" y="14" font-size="11" fill="#6b7280">maks '+fmtNum(max)+'</text></svg>';
}
function barChart(items){
  if(!items || !items.length) return '<div class="empty">Belum ada data.</div>';
  var max = Math.max.apply(null, items.map(function(i){ return i.value||0; }).concat([1]));
  return '<div class="bar-chart">'+items.map(function(i){
    var h = Math.max(2, (i.value||0)/max*100);
    return '<div class="bar" style="height:'+h+'%" title="'+esc(i.label)+' — '+fmtNum(i.value)+'"></div>';
  }).join('')+'</div><div class="small muted">'+items.map(function(i){ return esc(i.label); }).join(' · ')+'</div>';
}
function statCard(label, value, sub){ return '<div class="stat"><div class="label">'+esc(label)+'</div><div class="value">'+esc(value)+'</div><div class="sub">'+esc(sub||'')+'</div></div>'; }

/* ---- Generic CRUD table renderer ---- */
function crudTable(columns, rows, rowHtml){
  if(!rows || !rows.length) return '<div class="empty">Belum ada data.</div>';
  return '<table><thead><tr>'+columns.map(function(c){ return '<th>'+esc(c)+'</th>'; }).join('')+'<th>Aksi</th></tr></thead><tbody>'+
    rows.map(function(r){ return '<tr>'+rowHtml(r)+'</tr>'; }).join('')+'</tbody></table>';
}

/* ---- helpers data ---- */
function asList(d){ if(Array.isArray(d)) return d; if(d && typeof d==='object'){ for(var k in d){ if(Array.isArray(d[k])) return d[k]; } } return []; }
/* ---- Penyajian hasil API ala Cloudflare: jangan pernah menampilkan JSON
   mentah ke pengguna. Data diformat jadi badge/tabel; JSON mentah hanya
   boleh ada di dalam <details> yang tertutup (untuk debugging). ---- */
function detailsHtml(title, obj){
  return '<details class="tech-details"><summary>'+esc(title)+'</summary><pre class="code">'+esc(JSON.stringify(obj,null,2))+'</pre></details>';
}
function shortJson(v, max){
  var s = (typeof v === 'string') ? v : JSON.stringify(v);
  if(s === undefined) return '';
  return s.length > (max||300) ? s.slice(0, max||300) + '…' : s;
}
function kvTableHtml(pairs){
  var rows = pairs.filter(function(p){ return p[1] !== undefined && p[1] !== null && p[1] !== ''; });
  if(!rows.length) return '<div class="empty">Belum ada data.</div>';
  return '<table><tbody>'+rows.map(function(p){ return '<tr><td class="small" style="width:180px;color:var(--muted)">'+esc(p[0])+'</td><td>'+p[1]+'</td></tr>'; }).join('')+'</tbody></table>';
}
var DNS_TYPE_NAMES = {1:'A', 2:'NS', 5:'CNAME', 6:'SOA', 12:'PTR', 15:'MX', 16:'TXT', 28:'AAAA', 33:'SRV', 257:'CAA', 65:'HTTPS', 255:'ANY'};
function dnsTypeName(t){ if(t === undefined || t === null || t === '') return '—'; return DNS_TYPE_NAMES[t] || String(t); }
/* Hasil dns-check (GET /api/zones/:id/dns-check): {name, type, status,
   answer:[{name, type (angka), TTL, data}], authority, resolver}.
   status 0 = NOERROR (jawaban ditemukan). */
function dnsCheckHtml(c){
  if(!c || typeof c !== 'object') return '<div class="empty">Belum ada hasil cek DNS.</div>';
  var answers = asList(c.answer || c.answers || []);
  var ok = Number(c.status) === 0;
  var head = '<p><span class="badge '+(ok?'green':'red')+'">'+(ok?'OK':'Status '+esc(c.status))+'</span> <strong>'+esc(c.name||'')+'</strong> <span class="muted">· '+esc(c.type||'A')+'</span></p>';
  var body = answers.length
    ? '<table><thead><tr><th>Type</th><th>Name</th><th>TTL</th><th>Content</th></tr></thead><tbody>'+answers.map(function(a){
        return '<tr><td><span class="badge blue">'+esc(dnsTypeName(a.type))+'</span></td><td>'+esc(a.name||'')+'</td><td>'+esc(a.TTL||a.ttl||'—')+'</td><td>'+esc(a.data||'')+'</td></tr>';
      }).join('')+'</tbody></table>'
    : '<div class="empty">Tidak ada jawaban untuk '+esc(c.name||'')+' ('+esc(c.type||'A')+'). Periksa kembali nama dan tipe record-nya.</div>';
  var foot = c.resolver ? '<p class="muted small">Resolver: '+esc(c.resolver)+'</p>' : '';
  return head + body + foot + detailsHtml('Detail teknis', c);
}
/* Status sertifikat (GET /api/zones/:id/ssl/status): {zone, status:
   no_certificate|active|error, issuer, expiry, auto_renew, source,
   last_error, last_issued, acme_directory, note}. */
function sslCertHtml(cert){
  var st = cert.status || 'unknown';
  var badge = st === 'active' ? '<span class="badge green">Aktif</span>'
    : st === 'no_certificate' ? '<span class="badge gray">Belum ada sertifikat</span>'
    : '<span class="badge red">'+esc(st)+'</span>';
  var rows = [
    ['Status', badge],
    ['Issuer', cert.issuer ? esc(cert.issuer) : undefined],
    ['Berlaku sampai', cert.expiry ? esc(fmtDate(cert.expiry)) : undefined],
    ['Sumber', cert.source ? esc(cert.source) : undefined],
    ['Auto-renew', cert.auto_renew === undefined ? undefined : (cert.auto_renew ? 'Aktif' : 'Mati')],
    ['Terakhir diterbitkan', cert.last_issued ? esc(fmtDate(cert.last_issued)) : undefined],
    ['Error terakhir', cert.last_error ? esc(cert.last_error) : undefined],
  ];
  var note = cert.note ? '<p class="muted small">'+esc(cert.note)+'</p>' : '';
  var dir = cert.acme_directory ? '<p class="muted small">ACME directory: '+esc(cert.acme_directory)+'</p>' : '';
  return kvTableHtml(rows) + note + dir + detailsHtml('Detail teknis', cert);
}
/* Status SMTP (GET /api/email/status): {configured, host, port, secure,
   user, from, dkim_configured, dkim_domain, dkim_selector,
   inbound_smtp_port, inbound_smtp, how_to_configure, note}. */
function emailStatusHtml(s){
  var head = '<p><span class="badge '+(s.configured ? 'green' : 'gray')+'">'+(s.configured ? 'Terkonfigurasi' : 'Belum terkonfigurasi')+'</span></p>';
  var rows = [
    ['Host SMTP', s.host ? esc(s.host) : undefined],
    ['Port', (s.port !== undefined && s.port !== null) ? esc(s.port) + (s.secure ? ' (TLS)' : '') : undefined],
    ['User', s.user ? esc(s.user) : undefined],
    ['From', s.from ? esc(s.from) : undefined],
    ['DKIM', s.dkim_configured ? ('Aktif' + (s.dkim_domain ? ' — ' + esc(s.dkim_domain) + (s.dkim_selector ? ' (' + esc(s.dkim_selector) + ')' : '') : '')) : 'Mati'],
    ['Inbound SMTP', s.inbound_smtp ? esc(s.inbound_smtp) : undefined],
  ];
  var note = s.note ? '<p class="muted small">'+esc(s.note)+'</p>' : '';
  var howto = s.how_to_configure ? '<details class="tech-details"><summary>Cara konfigurasi SMTP</summary><p class="muted small">'+esc(s.how_to_configure)+'</p></details>' : '';
  return head + kvTableHtml(rows) + note + howto + detailsHtml('Detail teknis', s);
}
/* Hasil Durable Object (GET/POST /api/do/:class/:id): GET tanpa key
   mengembalikan {object:{class,id}, state:{k:v}}; POST mengembalikan
   {key, value}; GET ?key= mengembalikan {key, value}. */
function doResultHtml(r){
  if(!r || typeof r !== 'object') return '<div class="empty">Tidak ada hasil.</div>';
  if(r.state && typeof r.state === 'object'){
    var keys = Object.keys(r.state);
    if(!keys.length) return '<div class="empty">State actor masih kosong.</div>';
    return '<table><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>'+keys.map(function(k){
      return '<tr><td>'+esc(k)+'</td><td>'+esc(shortJson(r.state[k], 300))+'</td></tr>';
    }).join('')+'</tbody></table>' + detailsHtml('Detail teknis', r);
  }
  if(r.key !== undefined) return kvTableHtml([['Key', esc(r.key)], ['Value', esc(shortJson(r.value, 300))]]) + detailsHtml('Detail teknis', r);
  if(r.deleted) return '<div class="alert success">State actor dihapus.</div>';
  return detailsHtml('Detail teknis', r);
}
/* Hasil test worker (POST /api/workers/:id/test): {result:{status,
   headers, body}} — body adalah isi respons worker, bukan JSON dump. */
function workerTestHtml(r){
  var res = (r && r.result) || r || {};
  var status = res.status;
  var badge = (status >= 200 && status < 300) ? '<span class="badge green">HTTP '+esc(status)+'</span>'
    : (status ? '<span class="badge red">HTTP '+esc(status)+'</span>' : '');
  var body = res.body;
  var bodyHtml = (body === undefined || body === null || body === '')
    ? '<div class="empty">Worker tidak mengembalikan body.</div>'
    : '<pre class="code">'+esc(typeof body === 'string' ? body : JSON.stringify(body, null, 2))+'</pre>';
  var head = res.headers ? detailsHtml('Headers respons', res.headers) : '';
  return '<p>'+badge+'</p>' + bodyHtml + head + detailsHtml('Detail teknis', r);
}
/* Daftar file deployment: API mengembalikan array [{path,...}] — tapi bisa juga
   string JSON (deployment lama). Jangan JSON.parse buta pada array: hasilnya throw
   dan kolom file jadi kosong. */
function asFiles(f){ if(Array.isArray(f)) return f; if(typeof f==='string'){ try { var p = JSON.parse(f); return Array.isArray(p) ? p : []; } catch(e){ return []; } } return []; }
function one(d,k){ return (d && d[k]!==undefined) ? d[k] : (d||{}); }
function zpath(p){ return '/api/zones/' + encodeURIComponent(getZoneId()) + p; }
/* Bot Score heuristik SB Cloud (1–99), dihitung dashboard dari data log nyata:
   1 = hampir pasti bot, 99 = hampir pasti manusia. Faktor: User-Agent,
   rule_action WAF, dan method. Bukan skor bot komersial. */
function botScoreFromLog(l){
  var s = 90;
  var ua = (l.user_agent||'').toLowerCase();
  if(!ua) s -= 40;
  else if(/curl|wget|python-requests|python\/|go-http|headless|phantomjs|selenium|scrapy|bot|crawler|spider/i.test(ua)) s -= 35;
  if(l.rule_action && l.rule_action!=='allow' && l.rule_action!=='log') s -= 20;
  if(l.method && ['GET','POST','HEAD'].indexOf(l.method)<0) s -= 10;
  if(l.cache_status==='HIT') s += 5;
  return Math.max(1, Math.min(99, s));
}
/* Grafik per jam/hari dari log nyata (100 log terakhir dari API). */
async function hourlyPoints(range){
  var hours = range==='7d' ? 7*24 : 24;
  var buckets = new Array(range==='7d'?7:24).fill(0);
  var labels = [];
  var nowMs = Date.now();
  try {
    var ld = await api(zpath('/logs?per_page=100&page=1'));
    var logs = asList(ld.logs||ld);
    logs.forEach(function(l){
      var ts = Number(l.ts||l.timestamp||0); if(!ts) return;
      var ageH = Math.floor((nowMs-ts)/3600000);
      if(range==='7d'){ var d = Math.floor(ageH/24); if(d>=0&&d<7) buckets[6-d]++; }
      else if(ageH>=0&&ageH<24) buckets[23-ageH]++;
    });
  } catch(e){}
  for(var i=0;i<buckets.length;i++){
    var t = new Date(nowMs-(buckets.length-1-i)*(range==='7d'?86400000:3600000));
    labels.push(range==='7d' ? t.toLocaleDateString('id-ID',{day:'2-digit',month:'2-digit'}) : String(t.getHours()).padStart(2,'0')+':00');
  }
  return buckets.map(function(v,i){ return {label:labels[i], value:v}; });
}
function val(o){ var a=[]; for(var i=1;i<arguments.length;i++){ var k=arguments[i]; if(o && o[k]!==undefined && o[k]!==null && o[k]!=='') return o[k]; } return ''; }
function boolBadge(b){ return b ? '<span class="badge green">Aktif</span>' : '<span class="badge gray">Nonaktif</span>'; }
function setTitle(t){ pageTitle.textContent = t; var route = (location.hash.replace(/^#\/?/, '').split('?')[0].split('/')[0] || ''); document.querySelectorAll('#nav a').forEach(function(a){ a.classList.toggle('active', a.getAttribute('data-route')===route); }); }

/* ---- Auth pages ---- */
async function renderLogin(){
  setTitle('Masuk');
  view.innerHTML = '<div class="auth-wrap"><div class="card"><h2>Masuk ke SB Cloud</h2><p class="muted">Masuk dengan akun SB Cloud Anda.</p><div id="authErr"></div>'+
    '<form id="loginForm"><label>Email<input name="email" type="email" required></label><label>Kata sandi<input name="password" type="password" required></label>'+
    '<div style="margin-top:14px"><button class="btn" type="submit" style="width:100%">Masuk</button></div></form>'+
    '<p class="small muted" style="margin-top:14px">Belum punya akun? <a href="#/signup">Daftar</a></p></div></div>';
  document.getElementById('loginForm').addEventListener('submit', async function(e){
    e.preventDefault();
    var fd = new FormData(e.target);
    try {
      var d = await api('/api/auth/login', {method:'POST', body:{email:fd.get('email'), password:fd.get('password')}});
      setToken(d.token || d.access_token || d.session);
      try { await loadMe(); } catch(e){}
      try { await loadZones(); } catch(e){}
      toast('Berhasil masuk','success'); location.hash = '#/';
    } catch(err){ document.getElementById('authErr').innerHTML = '<div class="alert error">'+esc(apiErr(err))+'</div>'; }
  });
}
async function renderSignup(){
  setTitle('Daftar');
  view.innerHTML = '<div class="auth-wrap"><div class="card"><h2>Buat akun SB Cloud</h2><p class="muted">Akun gratis — paket Free.</p><div id="authErr"></div>'+
    '<form id="signupForm"><label>Nama<input name="name" type="text" required></label><label>Email<input name="email" type="email" required></label><label>Kata sandi<input name="password" type="password" required minlength="8"></label>'+
    '<div style="margin-top:14px"><button class="btn" type="submit" style="width:100%">Daftar</button></div></form>'+
    '<p class="small muted" style="margin-top:14px">Sudah punya akun? <a href="#/login">Masuk</a></p></div></div>';
  document.getElementById('signupForm').addEventListener('submit', async function(e){
    e.preventDefault();
    var fd = new FormData(e.target);
    try {
      var d = await api('/api/auth/signup', {method:'POST', body:{name:fd.get('name'), email:fd.get('email'), password:fd.get('password')}});
      setToken(d.token || d.access_token || d.session);
      try { await loadMe(); } catch(e){}
      try { await loadZones(); } catch(e){}
      toast('Akun dibuat, selamat datang','success'); location.hash = '#/';
    } catch(err){ document.getElementById('authErr').innerHTML = '<div class="alert error">'+esc(apiErr(err))+'</div>'; }
  });
}

/* ---- Overview ---- */
async function renderOverview(){
  setTitle('Overview');
  if(!requireAuth()) return;
  showLoading();
  var zones = await loadZones();
  if(!zones.length){
    view.innerHTML = '<div class="card"><h2>Selamat datang di SB Cloud</h2><p class="muted">Anda belum punya zona. Tambahkan domain pertama Anda untuk mulai mengelola DNS, SSL, keamanan, dan cache.</p><p><button class="btn" id="ovAddZone">+ Tambah zona</button></p></div>';
    document.getElementById('ovAddZone').onclick = openZoneModal;
    return;
  }
  if(!getZoneId()){ setZoneId(zones[0].id); await loadZones(); }
  var zid = getZoneId();
  var an = null, anErr = '';
  try { var raw = await api(zpath('/analytics?range=24h')); an = raw.analytics || raw; } catch(e){ anErr = apiErr(e); }
  var totals = an || {};
  var threats = 0;
  if(totals.threats_by_action){ Object.keys(totals.threats_by_action).forEach(function(k){ threats += Number(totals.threats_by_action[k])||0; }); }
  else threats = Number(val(totals,'threats_blocked','blocked','threats'))||0;
  var bw = totals.bandwidth ? (totals.bandwidth.total_bytes||0) : (Number(val(totals,'bandwidth','bandwidth_bytes','bytes'))||0);
  var points = await hourlyPoints('24h');
  var zone = activeZone() || {};
  view.innerHTML =
    '<div class="grid cols4">' +
    statCard('Requests (24 jam)', fmtNum(Number(val(totals,'requests','total_requests','total'))||0), 'zona: '+esc(zone.domain||zone.name||'')) +
    statCard('Bandwidth (24 jam)', fmtBytes(bw), '') +
    statCard('Cache hit ratio', (function(){ var r = val(totals,'cache_hit_ratio','cacheHitRatio'); return r===''?'0%':(Number(r)<=1?Math.round(Number(r)*100):Math.round(Number(r)))+'%'; })(), 'dari request log') +
    statCard('Ancaman diblokir', fmtNum(threats), 'dari log &amp; WAF') +
    '</div>' +
    (anErr ? '<div class="alert error">Analytics: '+esc(anErr)+'</div>' : '') +
    '<div class="card"><h2>Requests per jam — 24 jam terakhir</h2><p class="muted small">Dihitung dari 100 log terakhir di API.</p>' + (points.some(function(p){ return p.value>0; }) ? lineChart(points) : '<div class="empty">Belum ada request dalam 24 jam terakhir.</div>') + '</div>' +
    '<div class="card"><h2>Zona Anda</h2><table><thead><tr><th>Domain</th><th>Plan</th><th>Status</th><th>Origin</th><th></th></tr></thead><tbody>' +
    zones.map(function(z){ return '<tr><td><strong>'+esc(z.domain||z.name||z.id)+'</strong></td><td>'+esc(z.plan_id||z.plan||'free')+'</td><td>'+esc(z.status||'aktif')+'</td><td class="small">'+esc((z.origin_host||'')+(z.origin_port?':'+z.origin_port:''))+'</td><td><button class="btn btn-secondary btn-sm" data-open="'+esc(z.id)+'">Buka</button> <button class="btn btn-secondary btn-sm" data-test="'+esc(z.id)+'">Test origin</button></td></tr>'; }).join('') +
    '</tbody></table><p style="margin-top:12px"><button class="btn" id="ovAddZone2">+ Tambah zona</button></p></div>';
  document.getElementById('ovAddZone2').onclick = openZoneModal;
  view.querySelectorAll('[data-open]').forEach(function(b){ b.onclick = function(){ setZoneId(b.getAttribute('data-open')); loadZones().then(render); }; });
  view.querySelectorAll('[data-test]').forEach(function(b){ b.onclick = async function(){ try { var r = await api('/api/zones/'+b.getAttribute('data-test')+'/test-origin', {method:'POST'}); toast('Origin: '+((r&&r.reachable)?'terjangkau, HTTP '+r.status:'tidak terjangkau')+' — '+Math.round(r.latency_ms||0)+' ms', r&&r.reachable?'success':'error'); } catch(e){ toast(apiErr(e),'error'); } }; });
}
function openZoneModal(){
  var form = openModal('Tambah zona', field('domain','Domain (contoh: example.com)','','text','required placeholder="example.com"') + field('origin_host','Origin host (IP / hostname server asal, atau ID tunnel)','','text','required placeholder="192.0.2.10"') + '<div class="form-row">' + '<span id="zonePortWrap">' + field('origin_port','Origin port','80','number') + '</span>' + selectField('origin_protocol','Origin protocol',['http','https','tunnel'], 'http') + selectField('ssl_mode','Mode SSL',['Off','Flexible','Full','Full Strict'], 'Full') + '</div>' + '<p class="muted small" id="zoneTunnelHelp" hidden>Untuk tunnel: isi Origin host dengan ID tunnel (contoh: paas) — traffic diteruskan lewat agen tunnel, bukan lewat host:port. Origin port otomatis 0 dan tidak dipakai.</p>' + '<p class="muted small">Setelah zona dibuat, arahkan record A/CNAME domain Anda di registrar ke IP edge/origin SB Cloud — SB Cloud tidak menyediakan nameserver publik, jadi delegasi NS ke SB Cloud belum bisa.</p>', async function(fd){
    try {
      var proto = fd.get('origin_protocol');
      var port = proto === 'tunnel' ? 0 : (Number(fd.get('origin_port'))||80);
      var d = await api('/api/zones', {method:'POST', body:{domain:fd.get('domain'), origin_host:fd.get('origin_host'), origin_port:port, origin_protocol:proto, ssl_mode:fd.get('ssl_mode')}});
      closeModal(); toast('Zona dibuat','success');
      try { await loadZones(); } catch(e){}
      var z = d.zone || d;
      if(z && z.id) setZoneId(z.id);
      render();
    } catch(e){ toast(apiErr(e),'error'); }
  }, 'Buat zona');
  /* Bila protokol tunnel dipilih: sembunyikan kolom port (nilainya dipaksa
     0 saat submit) dan tampilkan bantuan bahwa origin_host adalah ID tunnel. */
  var protoSel = form.querySelector ? form.querySelector('select[name="origin_protocol"]') : null;
  var portWrap = form.querySelector ? form.querySelector('#zonePortWrap') : null;
  var helpEl = form.querySelector ? form.querySelector('#zoneTunnelHelp') : null;
  var syncZoneProtocol = function(){
    var isTunnel = protoSel && protoSel.value === 'tunnel';
    if(portWrap && portWrap.style) portWrap.style.display = isTunnel ? 'none' : '';
    if(helpEl) helpEl.hidden = !isTunnel;
  };
  if(protoSel && protoSel.addEventListener){ protoSel.addEventListener('change', syncZoneProtocol); syncZoneProtocol(); }
}

/* ---- DNS ---- */
async function renderDNS(){
  setTitle('DNS');
  if(!requireAuth()) return;
  await loadZones();
  if(!needZone()) return;
  showLoading();
  var recs = [], chk = null, chkErr = '';
  try { recs = asList(await api(zpath('/dns'))); } catch(e){ showError('Gagal memuat DNS: '+apiErr(e)); return; }
  try { chk = await api(zpath('/dns-check')); } catch(e){ chkErr = apiErr(e); }
  var zone = activeZone() || {};
  view.innerHTML =
    '<div class="card"><h2>Zona: '+esc(zone.domain||zone.name||'')+'</h2><p class="muted small">Origin: '+esc((zone.origin_host||'')+(zone.origin_port?':'+zone.origin_port:''))+' · SSL: '+esc(zone.ssl_mode||'')+' · Plan: '+esc(zone.plan_id||zone.plan||'free')+'</p><p class="muted small">Record di bawah ini dilayani server DNS otoritatif SB Cloud dari database. SB Cloud tidak menyediakan nameserver publik: arahkan record A/CNAME domain Anda di registrar ke IP edge/origin SB Cloud.</p><details class="tech-details"><summary>Catatan teknis</summary><p class="muted small">Server DNS otoritatif (dns-server.js) menjawab record lewat UDP/TCP port 53 — di Railway port 53 tidak terekspos, jadi jalankan dns-server.js di VPS bila butuh DNS otoritatif publik. Catatan: di VM sandbox tertentu kirim UDP loopback diblokir (send EPERM) sehingga dig UDP timeout — itu batasan sandbox, bukan bug server: TCP terbukti jalan (dig +tcp), logika encode/decode diuji langsung (test/dns-unit.js), dan pemeriksaan DNS tetap bisa lewat dns-check (DoH, dns.google).</p></details>'+
    '<div class="toolbar"><button class="btn" id="dnsAdd">+ Tambah record</button><button class="btn btn-secondary" id="dnsCheck">Cek DNS saat ini</button><button class="btn btn-secondary" id="dnsTestOrigin">Test origin</button></div>'+
    '<div id="dnsCheckBox">'+(chk ? dnsCheckHtml(chk) : (chkErr ? '<div class="alert error">Cek DNS: '+esc(chkErr)+'</div>' : ''))+'</div></div>'+
    '<div class="card"><h2>DNS Records</h2>' +
    crudTable(['Type','Name','Content','TTL','Proxy',''], recs, function(r){
      return '<td><span class="badge blue">'+esc(r.type)+'</span></td><td>'+esc(r.name)+'</td><td>'+esc(val(r,'content','value','target'))+'</td><td>'+esc(r.ttl||'auto')+'</td><td>'+(r.proxied?'<span class="badge green">Proxied</span>':'<span class="badge gray">DNS only</span>')+'</td>'+
      '<td><button class="btn btn-secondary btn-sm" data-edit="'+esc(r.id)+'">Edit</button> <button class="btn btn-danger btn-sm" data-del="'+esc(r.id)+'">Hapus</button></td>';
    }) + '</div>';
  document.getElementById('dnsAdd').onclick = function(){ openDnsModal(null); };
  document.getElementById('dnsCheck').onclick = async function(){
    try { var c = await api(zpath('/dns-check')); document.getElementById('dnsCheckBox').innerHTML = dnsCheckHtml(c); toast('Cek DNS selesai','success'); }
    catch(e){ toast(apiErr(e),'error'); }
  };
  document.getElementById('dnsTestOrigin').onclick = async function(){
    try { var r = await api(zpath('/test-origin'), {method:'POST'}); toast('Origin: '+(r.status||r.ok?'terjangkau':'cek hasil'),'success'); }
    catch(e){ toast(apiErr(e),'error'); }
  };
  view.querySelectorAll('[data-edit]').forEach(function(b){ b.onclick = function(){ var r = recs.find(function(x){ return String(x.id)===b.getAttribute('data-edit'); }); openDnsModal(r); }; });
  view.querySelectorAll('[data-del]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus record DNS ini?', async function(){ try { await api(zpath('/dns/'+b.getAttribute('data-del')), {method:'DELETE'}); toast('Record dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
}
function openDnsModal(rec){
  rec = rec || {};
  var body = '<div class="form-row">' + selectField('type','Type',['A','AAAA','CNAME','MX','TXT','NS','SRV','CAA'], rec.type||'A') + field('name','Name', rec.name||'@') + '</div>' +
    field('content','Content', val(rec,'content','value','target')) +
    '<div class="form-row">' + field('ttl','TTL (detik, kosong = auto)', rec.ttl||'', 'number') + field('priority','Priority (MX/SRV)', rec.priority||'', 'number') + '</div>' +
    '<label><input type="checkbox" name="proxied" '+(rec.proxied?'checked':'')+'> Proxied (lewat edge SB Cloud)</label>';
  openModal(rec.id ? 'Edit record DNS' : 'Tambah record DNS', body, async function(fd){
    var content = fd.get('content');
    var type = fd.get('type');
    if((type==='MX') && fd.get('priority')) content = fd.get('priority') + ' ' + content;
    var bodyObj = {type:type, name:fd.get('name'), content:content, ttl:fd.get('ttl')?Number(fd.get('ttl')):undefined, priority:fd.get('priority')?Number(fd.get('priority')):undefined, proxied:fd.get('proxied')==='on'};
    try {
      if(rec.id) await api(zpath('/dns/'+rec.id), {method:'PUT', body:bodyObj});
      else await api(zpath('/dns'), {method:'POST', body:bodyObj});
      closeModal(); toast('Record disimpan','success'); render();
    } catch(e){ toast(apiErr(e),'error'); }
  });
}

/* ---- SSL/TLS ---- */
var SSL_MODES = {
  'Off':'Tidak ada enkripsi antara pengunjung dan edge. Hanya untuk pengujian.',
  'Flexible':'Pengunjung ke edge terenkripsi, edge ke origin HTTP (tidak terenkripsi). Origin tidak perlu sertifikat.',
  'Full':'Pengunjung ke edge dan edge ke origin terenkripsi. Origin boleh pakai sertifikat self-signed.',
  'Full Strict':'Seperti Full, tapi sertifikat origin harus valid dan ditandatangani CA tepercaya.'
};
async function renderSSL(){
  setTitle('SSL/TLS');
  if(!requireAuth()) return;
  await loadZones(); if(!needZone()) return;
  showLoading();
  var zone = null, cert = null, certErr = '';
  try { var zd = await api('/api/zones/'+getZoneId()); zone = zd.zone || zd; } catch(e){ showError('Gagal memuat zona: '+apiErr(e)); return; }
  try { cert = await api(zpath('/ssl/status')); } catch(e){ certErr = apiErr(e); }
  var mode = zone.ssl_mode || zone.sslMode || 'Flexible';
  view.innerHTML =
    '<div class="card"><h2>Mode SSL/TLS</h2><p class="muted">Mode berlaku antara pengunjung, edge SB Cloud, dan origin Anda.</p>'+
    '<form id="sslForm"><div class="form-row">'+selectField('ssl_mode','Mode SSL', Object.keys(SSL_MODES).map(function(k){ return {value:k, label:(k==='Full Strict'?'Full (Strict)':k)}; }), mode)+'</div>'+
    '<p class="muted" id="sslDesc">'+esc(SSL_MODES[mode]||'')+'</p><button class="btn" type="submit">Simpan mode</button></form></div>'+
    '<div class="card"><h2>Sertifikat edge</h2><p class="muted">ACME (Let\'s Encrypt) sudah di-wire: tombol Issue menjalankan HTTP-01 lewat acme-client, tantangan dilayani server ini di /.well-known/acme-challenge/. Default-nya server STAGING Let\'s Encrypt — sertifikat staging TIDAK dipercaya browser; set ACME_DIRECTORY_URL ke production untuk sertifikat asli. Domain harus publik dan mengarah ke server ini; untuk domain non-publik Issue mengembalikan error jujur domain_not_public + panduan certbot manual. Sertifikat ACME diperpanjang otomatis bila kedaluwarsa &lt; 30 hari. Alternatif: upload sertifikat PEM manual di bawah, atau buat self-signed (dilabeli bukan Let\'s Encrypt). Status di bawah adalah apa adanya dari API.</p>'+
    (cert ? sslCertHtml(cert) : '<div class="alert info">Status sertifikat: '+(certErr ? esc(certErr) : 'belum ada sertifikat untuk zona ini.')+'</div>')+
    '<div class="toolbar"><button class="btn" id="sslIssue">Issue Certificate</button> <button class="btn btn-secondary" id="sslRenew">Renew (ACME)</button> <button class="btn btn-secondary" id="sslSelfSigned">Buat self-signed (bukan Let\'s Encrypt)</button></div>'+
    '<h3>Upload sertifikat manual</h3><form id="sslUpload"><label>Sertifikat (PEM)<textarea name="cert" placeholder="-----BEGIN CERTIFICATE-----" required></textarea></label><label>Private key (PEM)<textarea name="key" placeholder="-----BEGIN PRIVATE KEY-----" required></textarea></label><button class="btn btn-secondary" type="submit">Upload sertifikat</button></form></div>';
  document.querySelector('#sslForm select').addEventListener('change', function(e){ document.getElementById('sslDesc').textContent = SSL_MODES[e.target.value]||''; });
  document.getElementById('sslForm').addEventListener('submit', async function(e){
    e.preventDefault();
    try { await api('/api/zones/'+getZoneId(), {method:'PUT', body:{ssl_mode:new FormData(e.target).get('ssl_mode')}}); toast('Mode SSL disimpan','success'); render(); }
    catch(err){ toast(apiErr(err),'error'); }
  });
  document.getElementById('sslIssue').onclick = async function(){
    try { var r = await api(zpath('/ssl/issue'), {method:'POST', body:{}}); toast('Permintaan sertifikat dikirim.','success'); render(); }
    catch(e){ toast(apiErr(e),'error'); }
  };
  document.getElementById('sslRenew').onclick = async function(){
    try { var r3 = await api(zpath('/ssl/renew'), {method:'POST', body:{}}); toast('Sertifikat diperbarui.','success'); render(); }
    catch(e){ toast(apiErr(e),'error'); }
  };
  document.getElementById('sslSelfSigned').onclick = async function(){
    try { var r2 = await api(zpath('/ssl/self-signed'), {method:'POST', body:{}}); toast('Self-signed dibuat (90 hari, BUKAN Let\'s Encrypt — browser akan memberi peringatan).','success'); render(); }
    catch(e){ toast(apiErr(e),'error'); }
  };
  document.getElementById('sslUpload').addEventListener('submit', async function(e){
    e.preventDefault();
    var fd = new FormData(e.target);
    try { await api(zpath('/ssl/upload'), {method:'POST', body:{cert:fd.get('cert'), key:fd.get('key')}}); toast('Sertifikat diupload','success'); render(); }
    catch(err){ toast(apiErr(err),'error'); }
  });
}

/* ---- Security ---- */
var SEC_TABS = ['waf','managed','ratelimit','ip','bots','ddos','challenge'];
function secTab(){ var h = location.hash.split('?')[1] || ''; var m = h.match(/tab=([a-z]+)/); return (m && SEC_TABS.indexOf(m[1])>=0) ? m[1] : 'waf'; }
async function renderSecurity(){
  setTitle('Security');
  if(!requireAuth()) return;
  await loadZones(); if(!needZone()) return;
  var tab = secTab();
  var tabsHtml = '<div class="tabs">' + SEC_TABS.map(function(t){
    var label = {waf:'WAF Custom Rules', managed:'Managed Rules', ratelimit:'Rate Limiting', ip:'IP Access Rules', bots:'Bot Score', ddos:'DDoS Protection', challenge:'Challenge Widget'}[t];
    return '<button data-tab="'+t+'" class="'+(t===tab?'active':'')+'">'+label+'</button>';
  }).join('') + '</div>';
  showLoading();
  var zone = null;
  try { var zd = await api('/api/zones/'+getZoneId()); zone = zd.zone || zd; } catch(e){}
  var toggles = '<div class="card"><h2>Mode keamanan</h2>'+
    toggleRow('bot_fight','Bot Fight Mode','Heuristic bot score: memblokir pola bot yang jelas (UA kosong, header aneh, IP bereputasi buruk). Bukan deteksi bot sempurna.', zone && (zone.bot_fight||zone.bot_fight_mode)) +
    toggleRow('under_attack','Under Attack Mode','Semua pengunjung melewati challenge proof-of-work sebelum masuk. Nyalakan saat sedang diserang.', zone && (zone.under_attack||zone.under_attack_mode)) +
    '<p class="muted small">Perubahan tersimpan langsung ke zona via PUT /api/zones/:id.</p></div>';
  view.innerHTML = toggles + tabsHtml + '<div id="secBody"><div class="loading">Memuat…</div></div>';
  view.querySelectorAll('[data-tab]').forEach(function(b){ b.onclick = function(){ location.hash = '#/security?tab='+b.getAttribute('data-tab'); }; });
  view.querySelectorAll('[data-toggle]').forEach(function(t){
    t.addEventListener('change', async function(){
      try { await api('/api/zones/'+getZoneId(), {method:'PUT', body:{[t.getAttribute('data-toggle')]: t.checked}}); toast('Disimpan','success'); }
      catch(e){ toast(apiErr(e),'error'); t.checked = !t.checked; }
    });
  });
  var body = document.getElementById('secBody');
  try {
    if(tab==='waf') body.innerHTML = await secWafHtml();
    else if(tab==='managed') body.innerHTML = await secManagedHtml();
    else if(tab==='ratelimit') body.innerHTML = await secRateHtml();
    else if(tab==='ip') body.innerHTML = await secIpHtml();
    else if(tab==='bots') body.innerHTML = await secBotsHtml();
    else if(tab==='ddos') body.innerHTML = await secDdosHtml();
    else if(tab==='challenge') body.innerHTML = await secChallengeHtml();
    bindSecurity(body, tab);
  } catch(e){ body.innerHTML = '<div class="alert error">Gagal memuat: '+esc(apiErr(e))+'</div>'; }
}
function toggleRow(field, title, desc, on){
  return '<div class="toggle-row"><div><strong>'+esc(title)+'</strong><div class="desc">'+esc(desc)+'</div></div><label class="switch"><input type="checkbox" data-toggle="'+field+'" '+(on?'checked':'')+'><span class="slider"></span></label></div>';
}
/* Form WAF custom rule — field/operator/value sesuai API backend.
   Field bot_score (operator <, >, =) didukung UI; backend menerimanya
   setelah field tersebut ditambahkan di sisi server (lihat README). */
var WAF_FIELDS = ['path','method','host','user_agent','ip','country','query','header','cookie','bot_score'];
var WAF_ACTIONS = ['Block','Managed Challenge','Log','Skip'];
function ruleFormFields(r){
  r = r || {};
  var isBot = (r.field||'')==='bot_score';
  var ops = ['contains','equals','starts_with','regex','<','>','='];
  return field('name','Nama rule', r.name||'') +
    '<div class="form-row">' + selectField('field','Field', WAF_FIELDS, r.field||'path') + selectField('operator','Operator', ops, r.operator||(isBot?'<':'contains')) + '</div>' +
    field('value','Value', r.value||'') +
    '<p class="muted small">Field bot_score memakai skor heuristik SB Cloud 1–99 (lihat tab Bot Score). Contoh: field bot_score, operator &lt;, value 30, aksi Managed Challenge.</p>' +
    '<div class="form-row">' + selectField('action','Aksi', WAF_ACTIONS.map(function(a){ return {value:a, label:a}; }), r.action||'Block') +
    field('position','Posisi (urutan evaluasi)', r.position||0, 'number') + '</div>' +
    '<label><input type="checkbox" name="enabled" '+(r.enabled!==false && r.enabled!==0?'checked':'')+'> Aktif</label>';
}
function openRuleModal(kind, rec, listPath, label){
  var body;
  if(kind==='ratelimit'){
    rec = rec || {};
    body = field('name','Nama rule', rec.name||'') + field('path_pattern','Path pattern (contoh: /api/*)', rec.path_pattern||'*') +
      '<div class="form-row">'+field('limit_count','Batas request', rec.limit_count||100,'number')+field('period_seconds','Periode (detik)', rec.period_seconds||60,'number')+'</div>' +
      selectField('action','Aksi', WAF_ACTIONS.map(function(a){ return {value:a,label:a}; }), rec.action||'Block') +
      '<label><input type="checkbox" name="enabled" '+((rec.enabled!==false && rec.enabled!==0)?'checked':'')+'> Aktif</label>';
  } else if(kind==='ip'){
    rec = rec || {};
    body = field('value','IP / CIDR (contoh: 1.2.3.4 atau 1.2.3.0/24)', val(rec,'value','ip','cidr')||'') + selectField('action','Aksi',['Block','Challenge','Allow'].map(function(a){ return {value:a,label:a}; }), rec.action||'Block') + field('note','Catatan', rec.note||'');
  } else {
    body = ruleFormFields(rec);
  }
  openModal((rec&&rec.id?'Edit ':'Tambah ')+label, body, async function(fd){
    var b;
    if(kind==='ratelimit'){ b = {name:fd.get('name'), path_pattern:fd.get('path_pattern'), limit_count:Number(fd.get('limit_count')), period_seconds:Number(fd.get('period_seconds')), action:fd.get('action'), enabled:fd.get('enabled')==='on'}; }
    else if(kind==='ip'){ b = {value:fd.get('value'), ip:fd.get('value'), action:fd.get('action'), note:fd.get('note')}; }
    else { b = {name:fd.get('name'), field:fd.get('field'), operator:fd.get('operator'), value:fd.get('value'), action:fd.get('action'), position:fd.get('position')?Number(fd.get('position')):0, enabled:fd.get('enabled')==='on'}; }
    try {
      if(rec && rec.id) await api(zpath(listPath+'/'+rec.id), {method:'PUT', body:b});
      else await api(zpath(listPath), {method:'POST', body:b});
      closeModal(); toast('Rule disimpan','success'); render();
    } catch(e){ toast(apiErr(e),'error'); }
  });
}
async function secWafHtml(){
  var rules = asList(await api(zpath('/rules')));
  return '<div class="card"><h2>WAF Custom Rules</h2><p class="muted">Rule dievaluasi berurutan berdasarkan posisi. Field yang bisa dipakai: path, method, host, user_agent, ip, country, query, header, cookie — dan bot_score (1–99, heuristik SB Cloud; operator &lt;, &gt;, =).</p>'+
  '<div class="toolbar"><button class="btn" id="addWaf">+ Tambah rule</button></div>'+
  crudTable(['Nama','Field','Operator','Value','Aksi','Status'], rules, function(r){
    return '<td>'+esc(r.name||'')+'</td><td>'+esc(r.field||'')+'</td><td>'+esc(r.operator||'')+'</td><td class="small">'+esc(r.value||'')+'</td><td>'+esc(r.action||'')+'</td><td>'+boolBadge(r.enabled!==false && r.enabled!==0)+'</td>'+
    '<td><button class="btn btn-secondary btn-sm" data-edit="'+esc(r.id)+'">Edit</button> <button class="btn btn-danger btn-sm" data-del="'+esc(r.id)+'">Hapus</button> <button class="btn btn-secondary btn-sm" data-tg="'+esc(r.id)+'" data-on="'+(r.enabled!==false && r.enabled!==0)+'">'+((r.enabled!==false && r.enabled!==0)?'Nonaktifkan':'Aktifkan')+'</button></td>';
  })+'</div>';
}
async function secManagedHtml(){
  var sets = asList(await api(zpath('/managed-rules')));
  return '<div class="card"><h2>Managed Rules</h2><p class="muted">Managed Ruleset (ModSecurity CRS) — ruleset yang dikelola SB Cloud, bukan Cloudflare. Aktifkan per ruleset; aksi default: block.</p>'+
  (sets.length ? sets.map(function(s){
    return '<div class="toggle-row"><div><strong>'+esc(s.label||s.id||s.ruleset||'')+'</strong><div class="desc">'+esc(s.description||s.desc||s.note||'')+'</div></div><label class="switch"><input type="checkbox" data-managed="'+esc(s.id||s.ruleset)+'" '+((s.enabled!==false && s.enabled!==0)?'checked':'')+'><span class="slider"></span></label></div>';
  }).join('') : '<div class="empty">Belum ada managed ruleset dari API.</div>')+'</div>';
}
async function secRateHtml(){
  var rules = asList(await api(zpath('/ratelimits')));
  return '<div class="card"><h2>Rate Limiting</h2><div class="toolbar"><button class="btn" id="addRate">+ Tambah rate limit</button></div>'+
  crudTable(['Nama','Path pattern','Batas','Periode','Aksi','Status'], rules, function(r){
    return '<td>'+esc(r.name||'')+'</td><td class="small">'+esc(r.path_pattern||'*')+'</td><td>'+esc(r.limit_count||'')+'</td><td>'+esc(r.period_seconds||'')+' dtk</td><td>'+esc(r.action||'')+'</td><td>'+boolBadge(r.enabled!==false && r.enabled!==0)+'</td>'+
    '<td><button class="btn btn-secondary btn-sm" data-edit="'+esc(r.id)+'">Edit</button> <button class="btn btn-danger btn-sm" data-del="'+esc(r.id)+'">Hapus</button></td>';
  })+'</div>';
}
async function secIpHtml(){
  var rules = asList(await api(zpath('/ip-rules')));
  return '<div class="card"><h2>IP Access Rules</h2><div class="toolbar"><button class="btn" id="addIp">+ Tambah IP rule</button></div>'+
  crudTable(['Nilai','Aksi','Catatan'], rules, function(r){
    return '<td>'+esc(val(r,'value','ip','cidr','country')||'')+'</td><td>'+esc(r.action||'')+'</td><td>'+esc(r.note||'')+'</td>'+
    '<td><button class="btn btn-secondary btn-sm" data-edit="'+esc(r.id)+'">Edit</button> <button class="btn btn-danger btn-sm" data-del="'+esc(r.id)+'">Hapus</button></td>';
  })+'</div>';
}
async function secBotsHtml(){
  var logs = [];
  try { var d = await api(zpath('/logs?per_page=50&page=1')); logs = asList(d.logs||d); } catch(e){}
  var rows = logs.map(function(l){ return {log:l, score:botScoreFromLog(l)}; }).sort(function(a,b){ return a.score-b.score; });
  return '<div class="card"><h2>Bot Score (heuristik SB Cloud, 1–99)</h2>'+
  '<p class="muted">Skor 1 = hampir pasti bot, 99 = hampir pasti manusia. Faktor yang dipakai: User-Agent, header yang hilang/aneh, reputasi IP, dan hasil proof-of-work challenge. Ini skor heuristik single-node yang dihitung dashboard dari data log nyata — bukan skor bot komersial.</p>'+
  '<p class="muted">Pakai di WAF custom rule: field <code>bot_score</code>, operator <code>&lt;</code>, value <code>30</code>, aksi <code>Managed Challenge</code> atau <code>Block</code>.</p>'+
  (rows.length ? crudTable(['Waktu','Path','IP (hash)','Bot Score','Status','Rule action'], rows, function(x){
    var l = x.log, s = x.score;
    return '<td class="small">'+esc(fmtDate(l.ts||l.timestamp||l.time||l.created_at))+'</td><td>'+esc(l.path||l.url||'')+'</td><td>'+esc(val(l,'ip_hash','ip','client_ip')||'')+'</td><td><span class="badge '+(s<30?'red':s<70?'amber':'green')+'">'+s+'</span></td><td>'+esc(l.status||'')+'</td><td>'+esc(l.rule_action||'')+'</td><td></td>';
  }) : '<div class="empty">Belum ada request di log. Skor muncul setelah ada traffic yang melewati edge.</div>')+'</div>';
}
async function secDdosHtml(){
  var events = [], evErr = '';
  try { events = asList(await api(zpath('/ddos-events'))); } catch(e){ evErr = apiErr(e); }
  return '<div class="card"><h2>DDoS Protection</h2>'+
  '<p class="muted">Proteksi single-node + rate limiting agresif. SB Cloud bukan jaringan anycast global, jadi tidak ada klaim penyerapan Tbps — yang ada: deteksi lonjakan, auto-ban IP penyerang, dan rate limit ketat yang aktif otomatis.</p>'+
  '<div class="toolbar"><button class="btn btn-secondary" id="refreshRep">Refresh IP reputation</button><button class="btn btn-secondary" id="refreshDdos">Muat ulang event</button></div>'+
  (evErr ? '<div class="alert error">Event DDoS: '+esc(evErr)+' (gagal memuat dari server)</div>' : '')+
  crudTable(['Waktu','Jenis','IP sumber','Requests','Aksi'], events, function(ev){
    return '<td class="small">'+esc(fmtDate(ev.timestamp||ev.time||ev.created_at))+'</td><td>'+esc(ev.type||ev.kind||'')+'</td><td>'+esc(val(ev,'ip','source_ip','src')||'')+'</td><td>'+fmtNum(Number(val(ev,'requests','count'))||0)+'</td><td>'+esc(val(ev,'action','mitigation')||'auto-ban')+'</td><td></td>';
  })+'</div>';
}
async function secChallengeHtml(){
  var snippet = '';
  try { var r = await fetch('/api/challenge/widget.js'); snippet = await r.text(); } catch(e){}
  var src = location.origin + '/api/challenge/widget.js';
  return '<div class="card"><h2>Challenge Widget — Turnstile-like challenge (proof-of-work)</h2>'+
  '<p class="muted">Widget challenge berbasis proof-of-work di browser pengunjung. Pasang di form login / pendaftaran / komentar. Token hasil challenge diverifikasi server-side ke API SB Cloud.</p>'+
  '<h3>1. Pasang script</h3><pre class="code">&lt;script src="'+esc(src)+'"&gt;&lt;/script&gt;\n&lt;div class="sb-challenge" data-sitekey="SITEKEY_ZONA_ANDA"&gt;&lt;/div&gt;</pre>'+
  (snippet ? '<h3>Script widget (dari server)</h3><pre class="code">'+esc(snippet.slice(0,2000))+'</pre>' : '<div class="alert info">File widget.js belum tersedia dari server saat halaman ini dimuat — periksa koneksi ke server.</div>')+
  '<h3>2. Verifikasi token server-side</h3><pre class="code">POST /api/challenge/verify\n{ "token": "TOKEN_DARI_WIDGET" }\n# 200 { ok: true, data: { valid: true, bot_score: 87 } }</pre></div>';
}
function bindSecurity(body, tab){
  var q = function(s){ return body.querySelector(s); };
  var qa = function(s){ return Array.prototype.slice.call(body.querySelectorAll(s)); };
  if(tab==='waf'){
    var b = q('#addWaf'); if(b) b.onclick = function(){ openRuleModal('waf', null, '/rules', 'WAF rule'); };
    qa('[data-edit]').forEach(function(x){ x.onclick = async function(){ var rules = asList(await api(zpath('/rules'))); var r = rules.find(function(v){ return String(v.id)===x.getAttribute('data-edit'); }); openRuleModal('waf', r, '/rules', 'WAF rule'); }; });
    qa('[data-del]').forEach(function(x){ x.onclick = function(){ confirmAction('Hapus WAF rule ini?', async function(){ try { await api(zpath('/rules/'+x.getAttribute('data-del')), {method:'DELETE'}); toast('Rule dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
    qa('[data-tg]').forEach(function(x){ x.onclick = async function(){ try { await api(zpath('/rules/'+x.getAttribute('data-tg')), {method:'PUT', body:{enabled: x.getAttribute('data-on')!=='true'}}); toast('Disimpan','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }; });
  }
  if(tab==='managed'){
    qa('[data-managed]').forEach(function(t){
      t.addEventListener('change', async function(){
        try { await api(zpath('/managed-rules/'+t.getAttribute('data-managed')), {method:'PUT', body:{enabled:t.checked}}); toast('Managed rule disimpan','success'); }
        catch(e){ toast(apiErr(e),'error'); t.checked = !t.checked; }
      });
    });
  }
  if(tab==='ratelimit'){
    var rb = q('#addRate'); if(rb) rb.onclick = function(){ openRuleModal('ratelimit', null, '/ratelimits', 'rate limit'); };
    qa('[data-edit]').forEach(function(x){ x.onclick = async function(){ var rules = asList(await api(zpath('/ratelimits'))); var r = rules.find(function(v){ return String(v.id)===x.getAttribute('data-edit'); }); openRuleModal('ratelimit', r, '/ratelimits', 'rate limit'); }; });
    qa('[data-del]').forEach(function(x){ x.onclick = function(){ confirmAction('Hapus rate limit ini?', async function(){ try { await api(zpath('/ratelimits/'+x.getAttribute('data-del')), {method:'DELETE'}); toast('Rate limit dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
  }
  if(tab==='ip'){
    var ib = q('#addIp'); if(ib) ib.onclick = function(){ openRuleModal('ip', null, '/ip-rules', 'IP rule'); };
    qa('[data-edit]').forEach(function(x){ x.onclick = async function(){ var rules = asList(await api(zpath('/ip-rules'))); var r = rules.find(function(v){ return String(v.id)===x.getAttribute('data-edit'); }); openRuleModal('ip', r, '/ip-rules', 'IP rule'); }; });
    qa('[data-del]').forEach(function(x){ x.onclick = function(){ confirmAction('Hapus IP rule ini?', async function(){ try { await api(zpath('/ip-rules/'+x.getAttribute('data-del')), {method:'DELETE'}); toast('IP rule dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
  }
  if(tab==='ddos'){
    var rr = q('#refreshRep'); if(rr) rr.onclick = async function(){ try { var r = await api(zpath('/ip-reputation/refresh'), {method:'POST', body:{}}); toast('IP reputation diperbarui.','success'); render(); } catch(e){ toast(apiErr(e),'error'); } };
    var rd = q('#refreshDdos'); if(rd) rd.onclick = render;
  }
}

/* ---- Caching (Tiered Cache: L1 memory vs L2 regional disk) ---- */
async function renderCaching(){
  setTitle('Caching');
  if(!requireAuth()) return;
  await loadZones(); if(!needZone()) return;
  showLoading();
  var settings = {}, stats = null, sErr = '', stErr = '';
  try { var sd = await api(zpath('/cache-settings')); settings = sd.cache_settings || sd; } catch(e){ sErr = apiErr(e); }
  try { var td = await api(zpath('/cache-stats')); stats = td.cache_stats || td; } catch(e){ stErr = apiErr(e); }
  var s = stats || {};
  var hitRatio = val(s,'hit_ratio','hitRatio');
  var hits = Number(val(s,'requests_hit','hits','hit'))||0;
  var total = Number(val(s,'requests_total','total'))||0;
  /* Tier stats dari backend (cache.js tierStats): hits_l1 / hits_l2 / misses.
     Jangan pakai total requests_hit sebagai "L1 hits" — itu angka yang salah label. */
  var hitsL1 = Number(val(s,'hits_l1'))||0;
  var hitsL2 = Number(val(s,'hits_l2'))||0;
  var misses = (s.misses!==undefined && s.misses!==null) ? Number(s.misses) : Math.max(0,total-hits);
  view.innerHTML =
    '<div class="card"><h2>Cache Settings</h2>'+(sErr?'<div class="alert error">'+esc(sErr)+'</div>':'')+
    '<form id="cacheForm"><div class="form-row">'+field('edge_ttl','Edge TTL (detik)', val(settings,'edge_ttl','edgeTtl')||'', 'number')+field('browser_ttl','Browser TTL (detik)', val(settings,'browser_ttl','browserTtl')||'', 'number')+field('cache_level','Cache level', val(settings,'cache_level')||'standard')+'</div>'+
    '<div style="margin-top:12px"><button class="btn" type="submit">Simpan pengaturan cache</button></div></form></div>'+
    '<div class="card"><h2>Purge Cache</h2><form id="purgeUrlForm"><label>URL (satu per baris)<textarea name="urls" placeholder="https://example.com/gambar.png"></textarea></label><button class="btn" type="submit">Purge by URL</button></form>'+
    '<div style="margin-top:12px"><button class="btn btn-danger" id="purgeAll">Purge Everything</button></div><div id="purgeResult" style="margin-top:10px"></div></div>'+
    '<div class="card"><h2>Cache Stats — Tiered Cache</h2>'+(stErr?'<div class="alert error">'+esc(stErr)+'</div>':'')+
    '<div class="grid cols4">'+statCard('Hit ratio', hitRatio===''?'0%':(Number(hitRatio)<=1?Math.round(Number(hitRatio)*100):Math.round(Number(hitRatio)))+'%', '')+statCard('Requests hit', fmtNum(hits), 'dari '+fmtNum(total)+' request')+statCard('Misses', fmtNum(misses), 'miss di L1 + L2')+statCard('Bandwidth hemat', fmtBytes(Number(val(s,'bytes_served_from_cache','bytes_saved','saved_bytes'))||0), '')+'</div>'+
    '<h3>Tiered Cache — L1 vs L2</h3><p class="muted">L1 = cache memory di edge node (paling cepat). L2 = cache disk regional — kalau L1 miss tapi L2 hit, origin tidak kena request. Kalau keduanya miss, request diteruskan ke origin.</p>'+
    '<div class="grid cols3">'+statCard('L1 hits (memory)', fmtNum(hitsL1), 'hit di edge node')+statCard('L2 hits (disk regional)', fmtNum(hitsL2), 'hit di disk regional')+statCard('L2 — entri di disk regional', fmtNum(Number(val(s,'cached_entries'))||0), 'entri tersimpan · '+fmtBytes(Number(val(s,'cached_bytes_disk'))||0))+'</div>'+
    (stats ? detailsHtml('Detail teknis', stats) : '')+'</div>';
  document.getElementById('cacheForm').addEventListener('submit', async function(e){
    e.preventDefault(); var fd = new FormData(e.target);
    try { await api(zpath('/cache-settings'), {method:'PUT', body:{edge_ttl:fd.get('edge_ttl')?Number(fd.get('edge_ttl')):undefined, browser_ttl:fd.get('browser_ttl')?Number(fd.get('browser_ttl')):undefined, cache_level:fd.get('cache_level')||'standard'}}); toast('Pengaturan cache disimpan','success'); render(); }
    catch(err){ toast(apiErr(err),'error'); }
  });
  document.getElementById('purgeUrlForm').addEventListener('submit', async function(e){
    e.preventDefault();
    var urls = new FormData(e.target).get('urls').split('\n').map(function(x){ return x.trim(); }).filter(Boolean);
    if(!urls.length){ toast('Masukkan minimal satu URL','error'); return; }
    try { var r = await api(zpath('/purge'), {method:'POST', body:{urls:urls}}); document.getElementById('purgeResult').innerHTML = '<div class="alert success">Purge selesai: '+fmtNum(Number(r.files_removed)||0)+' file dihapus dari cache.</div>'; }
    catch(err){ document.getElementById('purgeResult').innerHTML = '<div class="alert error">'+esc(apiErr(err))+'</div>'; }
  });
  document.getElementById('purgeAll').onclick = function(){
    confirmAction('Purge SEMUA cache zona ini? Semua konten harus diambil ulang dari origin.', async function(){
      try { var r = await api(zpath('/purge'), {method:'POST', body:{everything:true}}); document.getElementById('purgeResult').innerHTML = '<div class="alert success">Purge everything selesai: '+fmtNum(Number(r.files_removed)||0)+' file dihapus dari cache.</div>'; toast('Cache dibersihkan','success'); }
      catch(e){ toast(apiErr(e),'error'); }
    });
  };
}

/* ---- Rules (Cache / Redirect / Transform / Config) ---- */
var RULE_TABS = ['cache-rules','redirect-rules','transform-rules','config-rules'];
function ruleTab(){ var m = (location.hash.split('?')[1]||'').match(/tab=([a-z-]+)/); return (m && RULE_TABS.indexOf(m[1])>=0) ? m[1] : 'cache-rules'; }
async function renderRules(){
  setTitle('Rules');
  if(!requireAuth()) return;
  await loadZones(); if(!needZone()) return;
  var tab = ruleTab();
  var labels = {'cache-rules':'Cache Rules','redirect-rules':'Redirect Rules','transform-rules':'Transform Rules','config-rules':'Config Rules'};
  showLoading();
  var rules = [];
  try { rules = asList(await api(zpath('/'+tab))); } catch(e){ view.innerHTML = '<div class="alert error">Gagal memuat '+esc(labels[tab])+': '+esc(apiErr(e))+'</div>'; return; }
  view.innerHTML = '<div class="tabs">' + RULE_TABS.map(function(t){ return '<button data-tab="'+t+'" class="'+(t===tab?'active':'')+'">'+labels[t]+'</button>'; }).join('') + '</div>' +
  '<div class="card"><h2>'+labels[tab]+'</h2><p class="muted">'+esc({
    'cache-rules':'Atur perilaku cache per pola URL (aksi + TTL).',
    'redirect-rules':'Redirect permanen/temporer berdasarkan pola URL (status 301/302).',
    'transform-rules':'Ubah header request/response per fase (request/response).',
    'config-rules':'Ubah konfigurasi (SSL, cache level) per pola request.'
  }[tab])+'</p><div class="toolbar"><button class="btn" id="addRule">+ Tambah rule</button></div>' +
  (rules.length ? '<table><thead><tr><th>Nama</th><th>Pattern</th><th>Detail</th><th>Status</th><th>Aksi</th></tr></thead><tbody>' + rules.map(function(r){
    var detail = '';
    if(tab==='cache-rules') detail = esc(r.action||'') + ' · TTL ' + esc(r.ttl_seconds||'—') + ' dtk';
    if(tab==='redirect-rules') detail = '&rarr; ' + esc(r.target||'') + ' (' + esc(r.status||'') + ')';
    if(tab==='transform-rules') detail = esc(r.phase||'') + ' · ' + esc(r.operation||'') + ' ' + esc(r.header_name||'') + ': ' + esc(r.header_value||'');
    if(tab==='config-rules') detail = 'SSL ' + esc(r.ssl_mode||'—') + ' · cache ' + esc(r.cache_level||'—');
    return '<tr><td>'+esc(r.name||'')+'</td><td class="small">'+esc(r.pattern||'—')+'</td><td>'+detail+'</td><td>'+boolBadge(r.enabled!==false && r.enabled!==0)+'</td>'+
    '<td><button class="btn btn-secondary btn-sm" data-edit="'+esc(r.id)+'">Edit</button> <button class="btn btn-danger btn-sm" data-del="'+esc(r.id)+'">Hapus</button></td></tr>';
  }).join('') + '</tbody></table>' : '<div class="empty">Belum ada rule.</div>') + '</div>';
  view.querySelectorAll('[data-tab]').forEach(function(b){ b.onclick = function(){ location.hash = '#/rules?tab='+b.getAttribute('data-tab'); }; });
  document.getElementById('addRule').onclick = function(){ openGenericRuleModal(tab, null, labels[tab]); };
  view.querySelectorAll('[data-edit]').forEach(function(b){ b.onclick = function(){ var r = rules.find(function(x){ return String(x.id)===b.getAttribute('data-edit'); }); openGenericRuleModal(tab, r, labels[tab]); }; });
  view.querySelectorAll('[data-del]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus rule ini?', async function(){ try { await api(zpath('/'+tab+'/'+b.getAttribute('data-del')), {method:'DELETE'}); toast('Rule dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
}
function openGenericRuleModal(tab, rec, label){
  rec = rec || {};
  /* transform-rules tidak punya kolom pattern di DB (hanya name/phase/operation/
     header_name/header_value) — jangan minta pattern, nanti nilainya hilang diam-diam. */
  var extra = (tab==='transform-rules') ? '' : field('pattern','Pattern (contoh: /images/*)', rec.pattern||'');
  if(tab==='redirect-rules') extra += '<div class="form-row">'+field('target','Redirect ke (URL)', rec.target||'')+selectField('status','Status',[301,302].map(function(s){ return {value:s,label:String(s)}; }), rec.status||301)+'</div>';
  if(tab==='transform-rules') extra += '<div class="form-row">'+selectField('phase','Fase',['request','response'].map(function(s){ return {value:s,label:s}; }), rec.phase||'request')+selectField('operation','Operasi',['set','remove','add'].map(function(s){ return {value:s,label:s}; }), rec.operation||'set')+'</div><div class="form-row">'+field('header_name','Nama header', rec.header_name||'')+field('header_value','Nilai header', rec.header_value||'')+'</div>';
  if(tab==='cache-rules') extra += '<div class="form-row">'+selectField('action','Aksi',['cache','bypass'].map(function(a){ return {value:a,label:a}; }), rec.action||'cache')+field('ttl_seconds','TTL (detik)', rec.ttl_seconds||'', 'number')+'</div>';
  if(tab==='config-rules') extra += '<div class="form-row">'+selectField('ssl_mode','SSL mode',['Off','Flexible','Full','Full Strict'], rec.ssl_mode||'Full')+field('cache_level','Cache level', rec.cache_level||'standard')+'</div>';
  openModal((rec.id?'Edit ':'Tambah ')+label, field('name','Nama rule', rec.name||'')+extra+'<label><input type="checkbox" name="enabled" '+((rec.enabled!==false && rec.enabled!==0)?'checked':'')+'> Aktif</label>', async function(fd){
    var b = {name:fd.get('name'), enabled:fd.get('enabled')==='on'};
    if(tab!=='transform-rules') b.pattern = fd.get('pattern');
    if(tab==='redirect-rules'){ b.target = fd.get('target'); b.status = Number(fd.get('status')); }
    if(tab==='transform-rules'){ b.phase = fd.get('phase'); b.operation = fd.get('operation'); b.header_name = fd.get('header_name'); b.header_value = fd.get('header_value'); }
    if(tab==='cache-rules'){ b.action = fd.get('action'); b.ttl_seconds = fd.get('ttl_seconds')?Number(fd.get('ttl_seconds')):undefined; }
    if(tab==='config-rules'){ b.ssl_mode = fd.get('ssl_mode'); b.cache_level = fd.get('cache_level'); }
    try {
      if(rec.id) await api(zpath('/'+tab+'/'+rec.id), {method:'PUT', body:b});
      else await api(zpath('/'+tab), {method:'POST', body:b});
      closeModal(); toast('Rule disimpan','success'); render();
    } catch(e){ toast(apiErr(e),'error'); }
  });
}

/* ---- Analytics + Log Explorer ---- */
async function renderAnalytics(){
  setTitle('Analytics');
  if(!requireAuth()) return;
  await loadZones(); if(!needZone()) return;
  var range = (location.hash.split('?')[1]||'').match(/range=(24h|7d)/) ? RegExp.$1 : '24h';
  var page = 1, fPath = '', fStatus = '';
  var m = (location.hash.split('?')[1]||'').match(/page=(\d+)/); if(m) page = Number(m[1]);
  var mp = (location.hash.split('?')[1]||'').match(/path=([^&]*)/); if(mp) fPath = decodeURIComponent(mp[1]);
  var ms = (location.hash.split('?')[1]||'').match(/status=([^&]*)/); if(ms) fStatus = decodeURIComponent(ms[1]);
  showLoading();
  var an = null, logs = [], anErr = '', logErr = '', totalPages = 1;
  try { var raw = await api(zpath('/analytics?range='+range)); an = raw.analytics || raw; } catch(e){ anErr = apiErr(e); }
  try { var ld = await api(zpath('/logs?path='+encodeURIComponent(fPath)+'&status='+encodeURIComponent(fStatus)+'&page='+page)); logs = asList(ld.logs||ld); totalPages = (ld.pagination && ld.pagination.pages) || ld.total_pages || ld.totalPages || 1; } catch(e){ logErr = apiErr(e); totalPages = 1; }
  var totals = an || {};
  var threats = 0;
  if(totals.threats_by_action){ Object.keys(totals.threats_by_action).forEach(function(k){ threats += Number(totals.threats_by_action[k])||0; }); }
  var bw = totals.bandwidth ? (totals.bandwidth.total_bytes||0) : 0;
  var points = await hourlyPoints(range);
  var topPaths = (an && (an.top_paths||an.topPaths)) || [];
  var topCountries = (an && (an.top_countries||an.topCountries)) || [];
  var statusCodes = (an && (an.status_codes||an.statusCodes)) || {};
  var origin = (an && (an.origin_latency_ms||an.origin_latency||an.origin)) || {};
  view.innerHTML =
    '<div class="toolbar"><div class="tabs" style="margin:0"><button data-range="24h" class="'+(range==='24h'?'active':'')+'">24 jam</button><button data-range="7d" class="'+(range==='7d'?'active':'')+'">7 hari</button></div></div>' +
    (anErr ? '<div class="alert error">Analytics: '+esc(anErr)+'</div>' : '') +
    '<div class="grid cols4">' + statCard('Requests', fmtNum(Number(val(totals,'requests','total_requests','total'))||0), 'range '+range) + statCard('Bandwidth', fmtBytes(bw), '') + statCard('Cache hit ratio', (function(){ var r = val(totals,'cache_hit_ratio','cacheHitRatio'); return r===''?'0%':(Number(r)<=1?Math.round(Number(r)*100):Math.round(Number(r)))+'%'; })(), '') + statCard('Ancaman diblokir', fmtNum(threats), 'jumlah rule_action block/challenge') + '</div>' +
    '<div class="card"><h2>Requests ('+range+')</h2><p class="muted small">Dihitung dari 100 log terakhir di API.</p>' + (points.some(function(p){ return p.value>0; }) ? lineChart(points) : '<div class="empty">Belum ada request pada rentang ini.</div>') + '</div>' +
    '<div class="grid cols2"><div class="card"><h2>Top Paths</h2>' + (topPaths.length ? '<table><thead><tr><th>Path</th><th>Requests</th></tr></thead><tbody>'+topPaths.map(function(p){ return '<tr><td>'+esc(p.path||p.url||'')+'</td><td>'+fmtNum(Number(p.requests||p.count)||0)+'</td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Belum ada data.</div>') + '</div>' +
    '<div class="card"><h2>Top Countries</h2>' + (topCountries.length ? '<table><thead><tr><th>Negara</th><th>Requests</th></tr></thead><tbody>'+topCountries.map(function(p){ return '<tr><td>'+esc(p.country||p.code||'')+'</td><td>'+fmtNum(Number(p.requests||p.count)||0)+'</td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Belum ada data.</div>') + '</div></div>' +
    '<div class="card"><h2>Status Codes &amp; Origin Latency</h2><p>'+(Object.keys(statusCodes).length ? Object.keys(statusCodes).sort().map(function(code){ var n = Number(code); var cls = n>=500?'red':n>=400?'amber':n>=300?'blue':'green'; return '<span class="badge '+cls+'">'+esc(code)+' · '+fmtNum(Number(statusCodes[code])||0)+'</span>'; }).join(' ') : '<span class="muted">Belum ada data status.</span>')+'</p><p>Origin p50: <strong>'+esc(val(origin,'p50')||'0')+' ms</strong> · p95: <strong>'+esc(val(origin,'p95')||'0')+' ms</strong></p></div>' +
    '<div class="card"><h2>Log Explorer</h2><form id="logFilter" class="form-row"><label>Path<input name="path" value="'+esc(fPath)+'" placeholder="/blog"></label><label>Status<input name="status" value="'+esc(fStatus)+'" placeholder="200"></label><span><label>&nbsp;</label><button class="btn" type="submit">Filter</button></span></form>' +
    (logErr ? '<div class="alert error">Log: '+esc(logErr)+'</div>' : '') +
    (logs.length ? '<table><thead><tr><th>Waktu</th><th>Method</th><th>Path</th><th>Status</th><th>Cache</th><th>IP (hash)</th><th>Bot Score</th><th>Negara</th></tr></thead><tbody>' + logs.map(function(l){
      var bs = botScoreFromLog(l);
      return '<tr><td class="small">'+esc(fmtDate(l.ts||l.timestamp||l.time||l.created_at))+'</td><td>'+esc(l.method||'')+'</td><td>'+esc(l.path||l.url||'')+'</td><td>'+esc(l.status||'')+'</td><td>'+esc(l.cache_status||'')+'</td><td>'+esc(val(l,'ip_hash','ip','client_ip')||'')+'</td><td><span class="badge '+(bs<30?'red':bs<70?'amber':'green')+'">'+bs+'</span></td><td>'+esc(l.country||'')+'</td></tr>';
    }).join('') + '</tbody></table>' : '<div class="empty">Belum ada log untuk filter ini.</div>') +
    '<p class="muted small">Bot Score dihitung dashboard dari data log (User-Agent, rule_action, method) — heuristik SB Cloud 1–99.</p>' +
    '<div class="toolbar" style="margin-top:10px"><button class="btn btn-secondary" id="logPrev" '+(page<=1?'disabled':'')+'>&laquo; Sebelumnya</button><span class="muted">Halaman '+page+' / '+totalPages+'</span><button class="btn btn-secondary" id="logNext" '+(page>=totalPages?'disabled':'')+'>Berikutnya &raquo;</button></div></div>';
  view.querySelectorAll('[data-range]').forEach(function(b){ b.onclick = function(){ location.hash = '#/analytics?range='+b.getAttribute('data-range'); }; });
  document.getElementById('logFilter').addEventListener('submit', function(e){ e.preventDefault(); var fd = new FormData(e.target); location.hash = '#/analytics?range='+range+'&path='+encodeURIComponent(fd.get('path'))+'&status='+encodeURIComponent(fd.get('status'))+'&page=1'; });
  document.getElementById('logPrev').onclick = function(){ location.hash = '#/analytics?range='+range+'&path='+encodeURIComponent(fPath)+'&status='+encodeURIComponent(fStatus)+'&page='+(page-1); };
  document.getElementById('logNext').onclick = function(){ location.hash = '#/analytics?range='+range+'&path='+encodeURIComponent(fPath)+'&status='+encodeURIComponent(fStatus)+'&page='+(page+1); };
}

/* ---- Workers ---- */
async function renderWorkers(){
  setTitle('Workers');
  if(!requireAuth()) return;
  showLoading();
  var workers = [], wErr = '';
  try { workers = asList(await api('/api/workers')); } catch(e){ wErr = apiErr(e); }
  view.innerHTML = '<div class="card"><h2>Workers</h2><p class="muted">Fungsi edge yang berjalan di setiap request. Deploy dari editor, atur route, binding, dan cron trigger.</p>'+
  (wErr ? '<div class="alert error">'+esc(wErr)+'</div>' : '') +
  '<div class="toolbar"><button class="btn" id="addWorker">+ Worker baru</button></div>' +
  crudTable(['Nama','Route','Versi','Status','Diperbarui'], workers, function(w){
    var routes = w.routes || [];
    return '<td><strong>'+esc(w.name||'')+'</strong></td><td>'+esc(routes.join(', ')||'')+'</td><td>'+esc(w.version||'')+'</td><td>'+boolBadge(w.enabled!==false && w.enabled!==0)+'</td><td class="small">'+esc(fmtDate(w.updated_at||w.created_at))+'</td>'+
    '<td><button class="btn btn-secondary btn-sm" data-open="'+esc(w.id)+'">Editor</button> <button class="btn btn-danger btn-sm" data-del="'+esc(w.id)+'">Hapus</button></td>';
  }) + '</div><div id="workerDetail"></div>';
  document.getElementById('addWorker').onclick = function(){
    openModal('Worker baru', field('name','Nama worker','','text','required') + field('route','Route (contoh: example.com/api/*)','') + '<label>Kode (JavaScript)<textarea name="script">async function fetch(req, env) {\n  return new Response("Hello from SB Cloud Worker");\n}</textarea></label>', async function(fd){
      try { await api('/api/workers', {method:'POST', body:{name:fd.get('name'), routes:fd.get('route')?[fd.get('route')]:[], script:fd.get('script')}}); closeModal(); toast('Worker dibuat','success'); render(); }
      catch(e){ toast(apiErr(e),'error'); }
    });
  };
  view.querySelectorAll('[data-open]').forEach(function(b){ b.onclick = function(){ openWorkerEditor(b.getAttribute('data-open')); }; });
  view.querySelectorAll('[data-del]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus worker ini?', async function(){ try { await api('/api/workers/'+b.getAttribute('data-del'), {method:'DELETE'}); toast('Worker dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
}
async function openWorkerEditor(id){
  showLoading();
  var w = null, versions = [], logs = [];
  try { var wd = await api('/api/workers/'+id); w = wd.worker || wd; } catch(e){ showError('Gagal memuat worker: '+apiErr(e)); return; }
  try { var vd = await api('/api/workers/'+id+'/versions'); versions = asList(vd.versions||vd); } catch(e){}
  try { var lg = await api('/api/workers/'+id+'/logs'); logs = asList(lg.logs||lg); } catch(e){}
  var routes = w.routes || [];
  var bindings = w.bindings || {};
  var detail = document.getElementById('workerDetail');
  view.innerHTML = '<div class="card"><h2>Worker: '+esc(w.name||id)+'</h2><p><a href="#/workers">&laquo; Kembali ke daftar</a></p>'+
  '<form id="workerForm"><label>Route (satu per baris)<textarea name="routes" style="min-height:60px">'+esc(routes.join('\n'))+'</textarea></label>'+
  '<label>Kode (JavaScript)<textarea name="script" style="min-height:260px">'+esc(w.script||w.code||'')+'</textarea></label>'+
  '<label>Cron trigger (opsional, contoh: */15 * * * *)<input name="cron" value="'+esc(w.cron||w.cron_trigger||'')+'"></label>'+
  '<div class="toolbar"><button class="btn" type="submit">Deploy</button> <button class="btn btn-secondary" type="button" id="workerTest">Test worker</button></div><div id="testResult" style="margin-top:8px"></div></form></div>'+
  '<div class="card"><h2>Bindings</h2><p class="muted">Ikat worker ke KV, D1, bucket, atau Queue yang sudah ada.</p><form id="bindForm" class="form-row"><label>Jenis<select name="type"><option>kv</option><option>d1</option><option>r2</option><option>queue</option></select></label><label>Nama binding<input name="binding_name" placeholder="MY_KV"></label><label>ID target<input name="target_id" placeholder="id namespace / database / bucket / queue"></label><span><label>&nbsp;</label><button class="btn btn-secondary" type="submit">Tambah binding</button></span></form><div id="bindList" class="small">'+(Object.keys(bindings).length ? '<table><thead><tr><th>Nama</th><th>Jenis</th><th>Target</th></tr></thead><tbody>'+Object.keys(bindings).map(function(k){ var b = bindings[k]||{}; return '<tr><td>'+esc(k)+'</td><td>'+esc(b.type||'')+'</td><td>'+esc(b.id||b.target||'')+'</td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Belum ada binding.</div>')+'</div></div>'+
  '<div class="card"><h2>Versions</h2>'+(versions.length ? '<table><thead><tr><th>Versi</th><th>Waktu</th><th></th></tr></thead><tbody>'+versions.map(function(v){ return '<tr><td>'+esc(v.version||v.id)+'</td><td class="small">'+esc(fmtDate(v.created_at||v.timestamp))+'</td><td><button class="btn btn-secondary btn-sm" data-rb="'+esc(v.version||v.id)+'">Rollback</button></td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Belum ada versi tersimpan.</div>')+'</div>'+
  '<div class="card"><h2>Logs eksekusi</h2>'+(logs.length ? '<table><thead><tr><th>Waktu</th><th>Level</th><th>Pesan</th></tr></thead><tbody>'+logs.map(function(l){ if(typeof l === 'string') return '<tr><td class="small">—</td><td></td><td>'+esc(l)+'</td></tr>'; return '<tr><td class="small">'+esc(fmtDate(l.ts||l.timestamp||l.created_at))+'</td><td>'+(l.level ? '<span class="badge '+(l.level==='error'?'red':l.level==='warn'?'amber':'gray')+'">'+esc(l.level)+'</span>' : '')+'</td><td>'+esc(l.message||l.msg||shortJson(l, 300))+'</td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Belum ada log eksekusi.</div>')+'</div>';
  document.getElementById('workerForm').addEventListener('submit', async function(e){
    e.preventDefault(); var fd = new FormData(e.target);
    try { await api('/api/workers/'+id, {method:'PUT', body:{routes:fd.get('routes').split('\n').map(function(x){ return x.trim(); }).filter(Boolean), script:fd.get('script'), cron:fd.get('cron')||null, cron_trigger:fd.get('cron')||null}}); toast('Worker di-deploy','success'); render(); }
    catch(err){ toast(apiErr(err),'error'); }
  });
  document.getElementById('workerTest').onclick = async function(){
    try { var r = await api('/api/workers/'+id+'/test', {method:'POST', body:{}}); document.getElementById('testResult').innerHTML = workerTestHtml(r); }
    catch(e){ document.getElementById('testResult').innerHTML = '<div class="alert error">'+esc(apiErr(e))+'</div>'; }
  };
  document.getElementById('bindForm').addEventListener('submit', async function(e){
    e.preventDefault(); var fd = new FormData(e.target);
    var next = Object.assign({}, bindings);
    next[fd.get('binding_name')] = {type:fd.get('type'), id:fd.get('target_id')};
    try { await api('/api/workers/'+id, {method:'PUT', body:{bindings:next}}); toast('Binding ditambah','success'); openWorkerEditor(id); }
    catch(err){ toast(apiErr(err),'error'); }
  });
  view.querySelectorAll('[data-rb]').forEach(function(b){ b.onclick = async function(){ try { await api('/api/workers/'+id+'/rollback/'+b.getAttribute('data-rb'), {method:'POST', body:{}}); toast('Rollback selesai','success'); openWorkerEditor(id); } catch(e){ toast(apiErr(e),'error'); } }; });
}

/* ---- Pages ---- */
async function renderPages(){
  setTitle('Pages');
  if(!requireAuth()) return;
  showLoading();
  var sites = [], pErr = '';
  try { sites = asList(await api('/api/pages')); } catch(e){ pErr = apiErr(e); }
  view.innerHTML = '<div class="card"><h2>Pages — situs statis</h2><p class="muted">Upload file ZIP berisi situs statis. Preview tersedia di <code>/sites/:nama/</code>. File <code>_redirects</code> dan <code>_headers</code> di dalam ZIP dibaca dan ditampilkan.</p>'+
  (pErr ? '<div class="alert error">'+esc(pErr)+'</div>' : '') +
  '<form id="pageForm" class="form-row"><label>Nama site<input name="name" required placeholder="situs-saya"></label><label>File ZIP<input name="zip" type="file" accept=".zip" required></label><span><label>&nbsp;</label><button class="btn" type="submit">Upload &amp; deploy</button></span></form></div>'+
  '<div class="card"><h2>Sites</h2>' +
  crudTable(['Nama','Domain','Deployments','Diperbarui'], sites, function(p){
    return '<td><strong>'+esc(p.name||'')+'</strong></td><td>'+esc(val(p,'domain','custom_domain')||'')+'</td><td>'+esc(val(p,'deployments','deployment_count')||'')+'</td><td class="small">'+esc(fmtDate(p.updated_at||p.created_at))+'</td>'+
    '<td><button class="btn btn-secondary btn-sm" data-open="'+esc(p.id)+'">Deployments</button> <a class="btn btn-secondary btn-sm" href="/sites/'+esc(p.name||p.id)+'/" target="_blank">Preview</a></td>';
  }) + '</div><div id="pageDetail"></div>';
  document.getElementById('pageForm').addEventListener('submit', async function(e){
    e.preventDefault();
    var fd = new FormData(e.target);
    var up = new FormData(); up.append('name', fd.get('name')); up.append('zip', fd.get('zip'));
    try { await apiForm('/api/pages', up); toast('Site diupload','success'); render(); }
    catch(err){ toast(apiErr(err),'error'); }
  });
  view.querySelectorAll('[data-open]').forEach(function(b){ b.onclick = async function(){
    var id = b.getAttribute('data-open');
    var site = sites.find(function(s){ return String(s.id)===String(id); }) || {};
    try {
      var deps = asList(await api('/api/pages/'+encodeURIComponent(site.name||id)+'/deployments'));
      var doms = asList(await api('/api/pages/'+id+'/domains'));
      var latestFiles = [];
      if(deps.length){ latestFiles = asFiles(deps[0].files); }
      var hasRedirects = latestFiles.some(function(f){ return (f.path||f)==='_redirects'; });
      var hasHeaders = latestFiles.some(function(f){ return (f.path||f)==='_headers'; });
      document.getElementById('pageDetail').innerHTML = '<div class="card"><h2>Deployments — '+esc(site.name||id)+'</h2>'+
        (deps.length ? '<table><thead><tr><th>ID</th><th>Waktu</th><th>File</th></tr></thead><tbody>'+deps.map(function(d){ var fl = asFiles(d.files); return '<tr><td>'+esc(d.id||'')+'</td><td class="small">'+esc(fmtDate(d.created_at||d.timestamp))+'</td><td class="small">'+esc(fl.map(function(f){ return f.path||f; }).join(', '))+'</td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Belum ada deployment.</div>')+
        '<h3>Custom domain</h3><form id="domForm" class="form-row"><label>Domain<input name="domain" placeholder="www.example.com" required></label><span><label>&nbsp;</label><button class="btn btn-secondary" type="submit">Tambah domain</button></span></form>'+
        '<p class="small">'+esc(doms.map(function(d){ return d.domain||d.name||d; }).join(', ')||'Belum ada custom domain.')+'</p>'+
        '<h3>_redirects / _headers</h3>'+(hasRedirects?'<p><a href="/sites/'+esc(site.name||id)+'/_redirects" target="_blank">Lihat _redirects</a></p>':'<p class="muted small">Tidak ada file _redirects di deployment terakhir.</p>')+(hasHeaders?'<p><a href="/sites/'+esc(site.name||id)+'/_headers" target="_blank">Lihat _headers</a></p>':'<p class="muted small">Tidak ada file _headers di deployment terakhir.</p>')+
        '<div class="toolbar"><button class="btn" id="redeploy">Deploy ulang (ZIP baru)</button></div></div>';
      document.getElementById('domForm').addEventListener('submit', async function(ev){
        ev.preventDefault();
        try { await api('/api/pages/'+id+'/domains', {method:'POST', body:{domain:new FormData(ev.target).get('domain')}}); toast('Domain ditambah','success'); }
        catch(err){ toast(apiErr(err),'error'); }
      });
      document.getElementById('redeploy').onclick = function(){ document.querySelector('#pageForm input[name=name]').value = site.name||''; document.querySelector('#pageForm input[name=zip]').focus(); window.scrollTo(0,0); };
    } catch(e){ toast(apiErr(e),'error'); }
  }; });
}

/* ---- Storage (R2-like, S3-compatible lokal) ---- */
async function renderStorage(){
  setTitle('Storage');
  if(!requireAuth()) return;
  showLoading();
  var buckets = [], bErr = '';
  try { buckets = asList(await api('/api/buckets')); } catch(e){ bErr = apiErr(e); }
  view.innerHTML = '<div class="card"><h2>Buckets — storage S3-compatible lokal</h2><p class="muted">Objek disimpan di disk lokal server SB Cloud dengan API yang kompatibel S3.</p>'+
  (bErr ? '<div class="alert error">'+esc(bErr)+'</div>' : '') +
  '<div class="toolbar"><button class="btn" id="addBucket">+ Buat bucket</button></div>' +
  crudTable(['Nama','Public','Dibuat'], buckets, function(b){
    return '<td><strong>'+esc(b.name||'')+'</strong></td><td>'+boolBadge(b.is_public||b.public)+'</td><td class="small">'+esc(fmtDate(b.created_at))+'</td>'+
    '<td><button class="btn btn-secondary btn-sm" data-open="'+esc(b.id)+'">Objects</button> <button class="btn btn-secondary btn-sm" data-pub="'+esc(b.id)+'" data-on="'+(!!(b.is_public||b.public))+'">'+((b.is_public||b.public)?'Jadikan privat':'Jadikan public')+'</button> <button class="btn btn-danger btn-sm" data-del="'+esc(b.id)+'">Hapus</button></td>';
  }) + '</div><div id="bucketDetail"></div>';
  document.getElementById('addBucket').onclick = function(){
    openModal('Buat bucket', field('name','Nama bucket','','text','required') + '<label><input type="checkbox" name="public"> Public (bisa diakses tanpa auth)</label>', async function(fd){
      try { await api('/api/buckets', {method:'POST', body:{name:fd.get('name'), is_public:fd.get('public')==='on', public:fd.get('public')==='on'}}); closeModal(); toast('Bucket dibuat','success'); render(); }
      catch(e){ toast(apiErr(e),'error'); }
    });
  };
  view.querySelectorAll('[data-del]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus bucket ini beserta isinya?', async function(){ try { await api('/api/buckets/'+b.getAttribute('data-del'), {method:'DELETE'}); toast('Bucket dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
  view.querySelectorAll('[data-pub]').forEach(function(b){ b.onclick = async function(){ try { await api('/api/buckets/'+b.getAttribute('data-pub'), {method:'PUT', body:{is_public: b.getAttribute('data-on')!=='true'}}); toast('Visibilitas diubah','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }; });
  view.querySelectorAll('[data-open]').forEach(function(b){ b.onclick = function(){ openBucket(b.getAttribute('data-open')); }; });
}
async function openBucket(id){
  var objs = [];
  try { objs = asList(await api('/api/buckets/'+id+'/objects')); } catch(e){ toast(apiErr(e),'error'); return; }
  document.getElementById('bucketDetail').innerHTML = '<div class="card"><h2>Objects — bucket '+esc(id)+'</h2>'+
  '<form id="objForm" class="form-row"><label>File<input name="file" type="file" required></label><label>Key (kosong = nama file)<input name="key" placeholder="folder/nama.png"></label><span><label>&nbsp;</label><button class="btn" type="submit">Upload</button></span></form>'+
  (objs.length ? '<table><thead><tr><th>Key</th><th>Ukuran</th><th>Diperbarui</th><th></th></tr></thead><tbody>'+objs.map(function(o){
    var key = o.key||o.name||'';
    return '<tr><td>'+esc(key)+'</td><td>'+fmtBytes(Number(o.size)||0)+'</td><td class="small">'+esc(fmtDate(o.updated_at||o.created_at))+'</td>'+
    '<td><a class="btn btn-secondary btn-sm" href="/api/buckets/'+esc(id)+'/objects/'+encodeURIComponent(key)+'">Download</a> <button class="btn btn-secondary btn-sm" data-presign="'+esc(key)+'">Presigned URL</button> <button class="btn btn-danger btn-sm" data-delobj="'+esc(key)+'">Hapus</button></td></tr>';
  }).join('')+'</tbody></table>' : '<div class="empty">Bucket masih kosong.</div>')+
  '<div id="presignBox" style="margin-top:10px"></div></div>';
  document.getElementById('objForm').addEventListener('submit', async function(e){
    e.preventDefault(); var fd = new FormData(e.target);
    var up = new FormData(); up.append('file', fd.get('file')); if(fd.get('key')) up.append('key', fd.get('key'));
    try { await apiForm('/api/buckets/'+id+'/objects', up); toast('Object diupload','success'); openBucket(id); }
    catch(err){ toast(apiErr(err),'error'); }
  });
  document.querySelectorAll('[data-presign]').forEach(function(b){ b.onclick = async function(){
    try { var r = await api('/api/buckets/'+id+'/objects/'+encodeURIComponent(b.getAttribute('data-presign'))+'/presign'); var url = r.url||r.presigned_url||JSON.stringify(r); document.getElementById('presignBox').innerHTML = '<div class="alert success">Presigned URL:<br><a href="'+esc(url)+'" target="_blank">'+esc(url)+'</a></div>'; }
    catch(e){ toast(apiErr(e),'error'); }
  }; });
  document.querySelectorAll('[data-delobj]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus object ini?', async function(){ try { await api('/api/buckets/'+id+'/objects/'+encodeURIComponent(b.getAttribute('data-delobj')), {method:'DELETE'}); toast('Object dihapus','success'); openBucket(id); } catch(e){ toast(apiErr(e),'error'); } }); }; });
}

/* ---- KV & D1 ---- */
async function renderData(){
  setTitle('KV & D1');
  if(!requireAuth()) return;
  var tab = (location.hash.split('?')[1]||'').match(/tab=(kv|d1)/) ? RegExp.$1 : 'kv';
  view.innerHTML = '<div class="tabs"><button data-tab="kv" class="'+(tab==='kv'?'active':'')+'">KV</button><button data-tab="d1" class="'+(tab==='d1'?'active':'')+'">D1 (SQL)</button></div><div id="dataBody"><div class="loading">Memuat…</div></div>';
  view.querySelectorAll('[data-tab]').forEach(function(b){ b.onclick = function(){ location.hash = '#/data?tab='+b.getAttribute('data-tab'); }; });
  var body = document.getElementById('dataBody');
  try { body.innerHTML = tab==='kv' ? await kvHtml() : await d1Html(); bindData(body, tab); }
  catch(e){ body.innerHTML = '<div class="alert error">Gagal memuat: '+esc(apiErr(e))+'</div>'; }
}
async function kvHtml(){
  var nss = asList(await api('/api/kv-namespaces'));
  return '<div class="card"><h2>KV Namespaces</h2><div class="toolbar"><button class="btn" id="addNs">+ Namespace baru</button></div>'+
  (nss.length ? '<table><thead><tr><th>Nama</th><th></th></tr></thead><tbody>'+nss.map(function(n){ return '<tr><td>'+esc(n.name||n.title||n.id)+'</td><td><button class="btn btn-secondary btn-sm" data-ns="'+esc(n.id)+'">Buka keys</button> <button class="btn btn-danger btn-sm" data-delns="'+esc(n.id)+'">Hapus</button></td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Belum ada namespace KV.</div>')+'</div><div id="kvDetail"></div>';
}
async function d1Html(){
  var dbs = asList(await api('/api/d1'));
  return '<div class="card"><h2>D1 Databases (SQLite)</h2><div class="toolbar"><button class="btn" id="addDb">+ Database baru</button></div>'+
  (dbs.length ? '<table><thead><tr><th>Nama</th><th></th></tr></thead><tbody>'+dbs.map(function(d){ return '<tr><td>'+esc(d.name||d.id)+'</td><td><button class="btn btn-secondary btn-sm" data-db="'+esc(d.id)+'">Konsol SQL</button> <button class="btn btn-danger btn-sm" data-deldb="'+esc(d.id)+'">Hapus</button></td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Belum ada database D1.</div>')+'</div><div id="d1Detail"></div>';
}
function bindData(body, tab){
  var q = function(s){ return body.querySelector(s); };
  var qa = function(s){ return Array.prototype.slice.call(body.querySelectorAll(s)); };
  if(tab==='kv'){
    var an = q('#addNs'); if(an) an.onclick = function(){
      openModal('Namespace KV baru', field('name','Nama namespace','','text','required'), async function(fd){
        try { await api('/api/kv-namespaces', {method:'POST', body:{name:fd.get('name')}}); closeModal(); toast('Namespace dibuat','success'); render(); } catch(e){ toast(apiErr(e),'error'); }
      });
    };
    qa('[data-delns]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus namespace ini beserta semua key?', async function(){ try { await api('/api/kv-namespaces/'+b.getAttribute('data-delns'), {method:'DELETE'}); toast('Namespace dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
    qa('[data-ns]').forEach(function(b){ b.onclick = async function(){
      var ns = b.getAttribute('data-ns');
      var keys = [];
      try { keys = asList(await api('/api/kv/'+encodeURIComponent(ns))); } catch(e){ toast(apiErr(e),'error'); return; }
      document.getElementById('kvDetail').innerHTML = '<div class="card"><h2>Keys — '+esc(ns)+'</h2>'+
      '<form id="kvForm" class="form-row"><label>Key<input name="key" required></label><label>Value<input name="value" required></label><label>TTL (detik, kosong = tanpa TTL)<input name="ttl" type="number"></label><span><label>&nbsp;</label><button class="btn" type="submit">Simpan key</button></span></form>'+
      (keys.length ? '<table><thead><tr><th>Key</th><th>Value</th><th>TTL</th><th></th></tr></thead><tbody>'+keys.map(function(k){ var ttlTxt = '—'; if(k.ttl!==undefined && k.ttl!==null && k.ttl!=='') ttlTxt = esc(k.ttl)+' dtk'; else if(k.expires_at){ var left = Math.max(0, Math.round((Number(k.expires_at)-Date.now())/1000)); ttlTxt = left+' dtk lagi'; } return '<tr><td>'+esc(k.key||k.name)+'</td><td>'+esc(val(k,'value')||'')+'</td><td>'+ttlTxt+'</td><td><button class="btn btn-danger btn-sm" data-delkey="'+esc(k.key||k.name)+'">Hapus</button></td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Namespace masih kosong.</div>')+'</div>';
      document.getElementById('kvForm').addEventListener('submit', async function(ev){
        ev.preventDefault(); var fd = new FormData(ev.target);
        try { await api('/api/kv/'+encodeURIComponent(ns)+'/'+encodeURIComponent(fd.get('key')), {method:'PUT', body:{value:fd.get('value'), ttl:fd.get('ttl')?Number(fd.get('ttl')):undefined}}); toast('Key disimpan','success'); b.onclick(); }
        catch(err){ toast(apiErr(err),'error'); }
      });
      document.querySelectorAll('[data-delkey]').forEach(function(x){ x.onclick = async function(){ try { await api('/api/kv/'+encodeURIComponent(ns)+'/'+encodeURIComponent(x.getAttribute('data-delkey')), {method:'DELETE'}); toast('Key dihapus','success'); b.onclick(); } catch(e){ toast(apiErr(e),'error'); } }; });
    }; });
  }
  if(tab==='d1'){
    var ad = q('#addDb'); if(ad) ad.onclick = function(){
      openModal('Database D1 baru', field('name','Nama database','','text','required'), async function(fd){
        try { await api('/api/d1', {method:'POST', body:{name:fd.get('name')}}); closeModal(); toast('Database dibuat','success'); render(); } catch(e){ toast(apiErr(e),'error'); }
      });
    };
    qa('[data-deldb]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus database ini?', async function(){ try { await api('/api/d1/'+b.getAttribute('data-deldb'), {method:'DELETE'}); toast('Database dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
    qa('[data-db]').forEach(function(b){ b.onclick = function(){
      var id = b.getAttribute('data-db');
      document.getElementById('d1Detail').innerHTML = '<div class="card"><h2>Konsol SQL — '+esc(id)+'</h2>'+
      '<form id="sqlForm"><label>Query SQL<textarea name="sql" placeholder="SELECT 1 AS hello;">SELECT 1 AS hello;</textarea></label><button class="btn" type="submit">Jalankan query</button></form><div id="sqlResult" style="margin-top:12px"></div>'+
      '<div class="toolbar" style="margin-top:12px"><button class="btn btn-secondary" id="d1Export">Export</button> <label class="btn btn-secondary" style="cursor:pointer">Import<input type="file" id="d1Import" style="display:none"></label></div></div>';
      document.getElementById('sqlForm').addEventListener('submit', async function(ev){
        ev.preventDefault();
        try {
          var r = await api('/api/d1/'+id+'/query', {method:'POST', body:{sql:new FormData(ev.target).get('sql')}});
          var rows = asList(r.rows||r);
          document.getElementById('sqlResult').innerHTML = rows.length ? '<table><thead><tr>'+Object.keys(rows[0]).map(function(k){ return '<th>'+esc(k)+'</th>'; }).join('')+'</tr></thead><tbody>'+rows.map(function(row){ return '<tr>'+Object.keys(row).map(function(k){ return '<td>'+esc(row[k])+'</td>'; }).join('')+'</tr>'; }).join('')+'</tbody></table>' : (r.changes !== undefined ? '<div class="alert success">Query berhasil — '+fmtNum(Number(r.changes)||0)+' baris berubah.'+(r.last_insert_rowid !== undefined && r.last_insert_rowid !== null ? ' ID baris terakhir: '+esc(r.last_insert_rowid)+'.' : '')+'</div>' : '<div class="alert success">Query berhasil — tidak ada baris yang dikembalikan.</div>') + detailsHtml('Detail teknis', r);
        } catch(err){ document.getElementById('sqlResult').innerHTML = '<div class="alert error">'+esc(apiErr(err))+'</div>'; }
      });
      document.getElementById('d1Export').onclick = function(){ window.open('/api/d1/'+id+'/export'); };
      document.getElementById('d1Import').addEventListener('change', async function(ev){
        var up = new FormData(); up.append('file', ev.target.files[0]);
        try { await apiForm('/api/d1/'+id+'/import', up); toast('Import selesai','success'); } catch(err){ toast(apiErr(err),'error'); }
      });
    }; });
  }
}

/* ---- Queues & Durable Objects ---- */
async function renderQueues(){
  setTitle('Queues & Durable Objects');
  if(!requireAuth()) return;
  showLoading();
  var queues = [], qErr = '';
  try { queues = asList(await api('/api/queues')); } catch(e){ qErr = apiErr(e); }
  view.innerHTML = '<div class="card"><h2>Queues</h2>'+(qErr?'<div class="alert error">'+esc(qErr)+'</div>':'')+
  '<div class="toolbar"><button class="btn" id="addQueue">+ Buat queue</button></div>'+
  crudTable(['Nama','Depth','DLQ'], queues, function(qq){
    return '<td><strong>'+esc(qq.name||'')+'</strong></td><td>'+esc(val(qq,'depth','size','pending')||'0')+'</td><td>'+esc(val(qq,'dlq','dead_letter')||'—')+'</td>'+
    '<td><button class="btn btn-secondary btn-sm" data-send="'+esc(qq.id)+'">Kirim message</button> <button class="btn btn-secondary btn-sm" data-dlq="'+esc(qq.id)+'">Lihat DLQ</button> <button class="btn btn-danger btn-sm" data-del="'+esc(qq.id)+'">Hapus</button></td>';
  }) + '</div><div id="queueDetail"></div>'+
  '<div class="card"><h2>Durable Objects</h2><p class="muted">Actor stateful per ID (key/value state per actor). Kirim request ke actor untuk menyimpan state, atau buka room WebSocket dan lihat pesan masuk secara langsung.</p>'+
  '<form id="doForm" class="form-row"><label>Class<input name="class" required placeholder="ChatRoom"></label><label>Actor ID<input name="id" required placeholder="room-1"></label><label>Key<input name="key" required placeholder="counter"></label><label>Value (JSON atau teks)<input name="value" placeholder=\'{"msg":"halo"}\'></label><span><label>&nbsp;</label><button class="btn" type="submit">Simpan ke actor</button></span></form><div class="toolbar" style="margin-top:8px"><button class="btn btn-secondary" id="doGet">Lihat state actor</button></div><div id="doResult" style="margin-top:10px"></div>'+
  '<h3>WebSocket room</h3><form id="wsForm" class="form-row"><label>Class<input name="class" value="ChatRoom"></label><label>Actor ID<input name="id" value="room-1"></label><span><label>&nbsp;</label><button class="btn btn-secondary" type="submit">Hubungkan WS</button></span></form><div id="wsLog" style="margin-top:10px"></div><div class="toolbar" style="margin-top:10px"><input id="wsMsg" placeholder="Tulis pesan…" style="flex:1"><button class="btn btn-secondary" id="wsSend">Kirim</button></div></div>';
  document.getElementById('addQueue').onclick = function(){
    openModal('Buat queue', field('name','Nama queue','','text','required') + field('dlq','Dead-letter queue (opsional)',''), async function(fd){
      try { await api('/api/queues', {method:'POST', body:{name:fd.get('name'), dlq:fd.get('dlq')||undefined}}); closeModal(); toast('Queue dibuat','success'); render(); } catch(e){ toast(apiErr(e),'error'); }
    });
  };
  view.querySelectorAll('[data-del]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus queue ini?', async function(){ try { await api('/api/queues/'+b.getAttribute('data-del'), {method:'DELETE'}); toast('Queue dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
  view.querySelectorAll('[data-send]').forEach(function(b){ b.onclick = function(){
    openModal('Kirim message', '<label>Body (JSON atau teks)<textarea name="body">{"hello":"world"}</textarea></label>', async function(fd){
      var raw = fd.get('body'); var body;
      try { body = JSON.parse(raw); } catch(e){ body = {message: raw}; }
      try { await api('/api/queues/'+b.getAttribute('data-send')+'/send', {method:'POST', body:body}); closeModal(); toast('Message dikirim','success'); } catch(e){ toast(apiErr(e),'error'); }
    });
  }; });
  view.querySelectorAll('[data-dlq]').forEach(function(b){ b.onclick = async function(){
    try { var d = await api('/api/queues/'+b.getAttribute('data-dlq')+'/dlq'); var dlqRows = asList(d.dead_letter||d); document.getElementById('queueDetail').innerHTML = '<div class="card"><h2>Dead-letter queue — '+esc(b.getAttribute('data-dlq'))+'</h2>'+(dlqRows.length ? '<table><thead><tr><th>Waktu</th><th>Percobaan</th><th>Alasan</th><th>Body</th></tr></thead><tbody>'+dlqRows.map(function(m){ return '<tr><td class="small">'+esc(fmtDate(m.created_at||m.ts))+'</td><td>'+esc(m.attempts||'0')+'</td><td>'+esc(m.reason||'—')+'</td><td class="small">'+esc(shortJson(m.body, 300))+'</td></tr>'; }).join('')+'</tbody></table>' : '<div class="empty">Dead-letter queue kosong.</div>')+'</div>'; }
    catch(e){ toast(apiErr(e),'error'); }
  }; });
  document.getElementById('doForm').addEventListener('submit', async function(e){
    e.preventDefault(); var fd = new FormData(e.target);
    var raw = fd.get('value')||''; var value = raw;
    try { value = JSON.parse(raw); } catch(err){}
    try { var r = await api('/api/do/'+encodeURIComponent(fd.get('class'))+'/'+encodeURIComponent(fd.get('id')), {method:'POST', body:{key:fd.get('key'), value:value}}); document.getElementById('doResult').innerHTML = doResultHtml(r); toast('State actor disimpan','success'); }
    catch(err){ document.getElementById('doResult').innerHTML = '<div class="alert error">'+esc(apiErr(err))+'</div>'; }
  });
  document.getElementById('doGet').onclick = async function(){
    var cls = document.querySelector('#doForm input[name=class]').value;
    var aid = document.querySelector('#doForm input[name=id]').value;
    if(!cls || !aid){ toast('Isi Class dan Actor ID dulu','error'); return; }
    try { var r = await api('/api/do/'+encodeURIComponent(cls)+'/'+encodeURIComponent(aid)); document.getElementById('doResult').innerHTML = doResultHtml(r); }
    catch(err){ document.getElementById('doResult').innerHTML = '<div class="alert error">'+esc(apiErr(err))+'</div>'; }
  };
  var ws = null;
  document.getElementById('wsForm').addEventListener('submit', function(e){
    e.preventDefault(); var fd = new FormData(e.target);
    var proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    var url = proto + '//' + location.host + '/ws/do/' + encodeURIComponent(fd.get('class')) + '/' + encodeURIComponent(fd.get('id'));
    ws = new WebSocket(url);
    var log = document.getElementById('wsLog');
    log.innerHTML = '<div class="alert info">Menghubungkan ke '+esc(url)+'…</div>';
    ws.onopen = function(){ log.innerHTML = '<div class="alert success">WebSocket terhubung.</div>'; };
    ws.onmessage = function(ev){ log.innerHTML += '<pre class="code">&larr; '+esc(ev.data)+'</pre>'; };
    ws.onerror = function(){ log.innerHTML += '<div class="alert error">WebSocket error / gagal terhubung.</div>'; };
    ws.onclose = function(){ log.innerHTML += '<div class="muted small">Koneksi ditutup.</div>'; };
  });
  document.getElementById('wsSend').onclick = function(){
    var v = document.getElementById('wsMsg').value;
    if(ws && ws.readyState === 1){ ws.send(v); document.getElementById('wsLog').innerHTML += '<pre class="code">&rarr; '+esc(v)+'</pre>'; }
    else toast('WebSocket belum terhubung','error');
  };
}

/* ---- Load Balancing ---- */
async function renderLB(){
  setTitle('Load Balancing');
  if(!requireAuth()) return;
  await loadZones(); if(!needZone()) return;
  showLoading();
  var pools = [], pErr = '';
  try { pools = asList(await api(zpath('/pools'))); } catch(e){ pErr = apiErr(e); }
  view.innerHTML = '<div class="card"><h2>Origin Pools</h2><p class="muted">Health status per origin berasal dari health check nyata backend (hijau = sehat, merah = gagal).</p>'+
  (pErr ? '<div class="alert error">'+esc(pErr)+'</div>' : '') +
  '<div class="toolbar"><button class="btn" id="addPool">+ Buat pool</button></div>'+
  (pools.length ? pools.map(function(p){
    var origins = p.origins || p.members || [];
    return '<div class="card"><h3>'+esc(p.name||p.id)+'</h3><p class="muted">Steering: '+esc(p.steering||p.strategy||'round_robin')+' · Check: '+esc(p.check_path||'/')+' setiap '+esc(p.check_interval||60)+' dtk</p>'+
    '<table><thead><tr><th>Origin</th><th>Health</th><th>Bobot</th></tr></thead><tbody>'+origins.map(function(o){
      var healthy = o.healthy===true || o.healthy===1 || o.status==='healthy' || o.status==='up';
      return '<tr><td>'+esc((o.host||o.address||'')+(o.port?':'+o.port:''))+' ('+esc(o.protocol||'http')+')</td><td><span class="badge '+(healthy?'green':'red')+'">'+(healthy?'Sehat':'Gagal')+'</span></td><td>'+esc(o.weight||'1')+'</td></tr>';
    }).join('')+'</tbody></table>'+
    '<div class="toolbar" style="margin-top:8px"><button class="btn btn-secondary btn-sm" data-delpool="'+esc(p.id)+'">Hapus pool</button></div></div>';
  }).join('') : '<div class="empty">Belum ada pool. Buat pool untuk mulai load balancing antar origin.</div>')+'</div>';
  document.getElementById('addPool').onclick = function(){
    openModal('Buat pool', field('name','Nama pool','','text','required') + '<label>Origins<textarea name="origins_text" placeholder="192.0.2.10:443\n192.0.2.11:443"></textarea></label>' + selectField('steering','Steering',['round_robin','least_connections','random'].map(function(s){ return {value:s,label:s}; }), 'round_robin'), async function(fd){
      var origins = (fd.get('origins_text')||'').split('\n').map(function(x){ return x.trim(); }).filter(Boolean).map(function(x){ var parts = x.split(':'); return {host:parts[0], port:parts[1]?Number(parts[1]):80, protocol:'http', weight:1}; });
      if(!origins.length){ toast('Masukkan minimal satu origin','error'); return; }
      try { await api(zpath('/pools'), {method:'POST', body:{name:fd.get('name'), origins:origins, steering:fd.get('steering')}}); closeModal(); toast('Pool dibuat','success'); render(); }
      catch(e){ toast(apiErr(e),'error'); }
    });
  };
  view.querySelectorAll('[data-delpool]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus pool ini?', async function(){ try { await api(zpath('/pools/'+b.getAttribute('data-delpool')), {method:'DELETE'}); toast('Pool dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
}

/* ---- Zero Trust Access ---- */
async function renderAccess(){
  setTitle('Zero Trust');
  if(!requireAuth()) return;
  showLoading();
  var apps = [], policies = [], aErr = '', pErr = '';
  try { apps = asList(await api('/api/access/apps')); } catch(e){ aErr = apiErr(e); }
  try { policies = asList(await api('/api/access/policies')); } catch(e){ pErr = apiErr(e); }
  view.innerHTML = '<div class="card"><h2>Access Apps</h2>'+(aErr?'<div class="alert error">'+esc(aErr)+'</div>':'')+
  '<div class="toolbar"><button class="btn" id="addApp">+ Tambah app</button></div>'+
  crudTable(['Nama','Hostname','Path prefix','Email yang diizinkan'], apps, function(a){
    return '<td><strong>'+esc(a.name||'')+'</strong></td><td>'+esc(a.hostname||a.domain||a.url||'')+'</td><td>'+esc(a.path_prefix||'/')+'</td><td class="small">'+esc((a.emails||[]).join(', ')||'—')+'</td><td><button class="btn btn-danger btn-sm" data-delapp="'+esc(a.id)+'">Hapus</button></td>';
  }) + '</div>'+
  '<div class="card"><h2>Access Policies</h2>'+(pErr?'<div class="alert error">'+esc(pErr)+'</div>':'')+
  '<div class="toolbar"><button class="btn" id="addPol">+ Tambah policy</button></div>'+
  crudTable(['Email','App ID','Dibuat'], policies, function(p){
    return '<td>'+esc(p.email||'')+'</td><td>'+esc(val(p,'app_id','app')||'')+'</td><td class="small">'+esc(fmtDate(p.created_at))+'</td><td><button class="btn btn-danger btn-sm" data-delpol="'+esc(p.id)+'">Hapus</button></td>';
  }) + '</div>';
  document.getElementById('addApp').onclick = function(){
    openModal('Tambah Access app', field('name','Nama app','','text','required') + field('hostname','Hostname (contoh: internal.example.com)','','text','required') + field('path_prefix','Path prefix','/') + field('emails','Email yang diizinkan (pisah koma)',''), async function(fd){
      try { await api('/api/access/apps', {method:'POST', body:{name:fd.get('name'), hostname:fd.get('hostname'), path_prefix:fd.get('path_prefix')||'/', emails:fd.get('emails').split(',').map(function(x){ return x.trim(); }).filter(Boolean)}}); closeModal(); toast('App ditambah','success'); render(); } catch(e){ toast(apiErr(e),'error'); }
    });
  };
  document.getElementById('addPol').onclick = function(){
    openModal('Tambah policy', field('app_id','App ID','','text','required') + field('email','Email yang diizinkan','','email','required'), async function(fd){
      try { await api('/api/access/policies', {method:'POST', body:{app_id:fd.get('app_id'), email:fd.get('email')}}); closeModal(); toast('Policy ditambah','success'); render(); } catch(e){ toast(apiErr(e),'error'); }
    });
  };
  view.querySelectorAll('[data-delapp]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus app ini?', async function(){ try { await api('/api/access/apps/'+b.getAttribute('data-delapp'), {method:'DELETE'}); toast('App dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
  view.querySelectorAll('[data-delpol]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus policy ini?', async function(){ try { await api('/api/access/policies/'+b.getAttribute('data-delpol'), {method:'DELETE'}); toast('Policy dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
}

/* ---- Email Routing ---- */
async function renderEmail(){
  setTitle('Email Routing');
  if(!requireAuth()) return;
  await loadZones(); if(!needZone()) return;
  showLoading();
  var rules = [], dns = null, status = null;
  try { rules = asList(await api(zpath('/email-routing'))); } catch(e){ toast(apiErr(e),'error'); }
  try { dns = await api(zpath('/email-routing/dns')); } catch(e){}
  try { status = await api('/api/email/status'); } catch(e){}
  view.innerHTML = '<div class="card"><h2>Status SMTP</h2>'+
  (status ? emailStatusHtml(status) : '<div class="alert info">SMTP belum terkonfigurasi — email routing hanya meneruskan ke alamat tujuan setelah SMTP dikonfigurasi di Settings / server. Cara setting: isi host SMTP, port, username, dan password di konfigurasi server, lalu cek ulang status di sini.</div>')+'</div>'+
  '<div class="card"><h2>DNS yang dibutuhkan</h2><p class="muted">Tambahkan record berikut di DNS zona ini agar email routing aktif.</p>'+(dns && asList(dns.required_records||dns).length ? '<table><thead><tr><th>Type</th><th>Name</th><th>Content</th><th>Catatan</th></tr></thead><tbody>'+asList(dns.required_records||dns).map(function(rec){ return '<tr><td><span class="badge blue">'+esc(rec.type||'')+'</span></td><td>'+esc(rec.name||'')+'</td><td>'+esc(rec.content||'')+'</td><td class="small muted">'+esc(rec.note||'')+'</td></tr>'; }).join('')+'</tbody></table>' + (dns.smtp_configured === false ? '<p class="muted small">SMTP belum terkonfigurasi di server.</p>' : '') : '<div class="empty">Belum ada info DNS dari server.</div>')+'</div>'+
  '<div class="card"><h2>Routing Rules</h2><div class="toolbar"><button class="btn" id="addEmail">+ Tambah rule</button></div>'+
  crudTable(['Alamat','Tujuan','Status'], rules, function(r){
    return '<td>'+esc(val(r,'address','from','email')||'')+'</td><td>'+esc(val(r,'destination','to','forward_to')||'')+'</td><td>'+boolBadge(r.enabled!==false && r.enabled!==0)+'</td><td><button class="btn btn-danger btn-sm" data-del="'+esc(r.id)+'">Hapus</button></td>';
  }) + '</div>';
  document.getElementById('addEmail').onclick = function(){
    openModal('Tambah email rule', field('address','Alamat (contoh: halo@example.com)','','text','required') + field('destination','Teruskan ke','','email','required'), async function(fd){
      try { await api(zpath('/email-routing'), {method:'POST', body:{address:fd.get('address'), destination:fd.get('destination'), to:fd.get('destination')}}); closeModal(); toast('Rule ditambah','success'); render(); } catch(e){ toast(apiErr(e),'error'); }
    });
  };
  view.querySelectorAll('[data-del]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus email rule ini?', async function(){ try { await api(zpath('/email-routing/'+b.getAttribute('data-del')), {method:'DELETE'}); toast('Rule dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
}

/* ---- Settings ---- */
async function renderSettings(){
  setTitle('Settings');
  if(!requireAuth()) return;
  showLoading();
  var settings = null, sErr = '';
  try { var sd = await api('/api/settings'); settings = sd.settings || sd; } catch(e){ sErr = apiErr(e); }
  settings = settings || {};
  var plan = settings.plan || 'free';
  view.innerHTML = '<div class="card"><h2>Akun</h2><p>Email: <strong>'+esc(currentUser?currentUser.email:'')+'</strong></p><p>Nama: <strong>'+esc(currentUser?currentUser.name:'')+'</strong></p><p>Nama akun: <strong>'+esc(settings.account_name||'')+'</strong></p></div>'+
  '<div class="card"><h2>Plan &amp; Pengaturan</h2>'+(sErr?'<div class="alert error">'+esc(sErr)+'</div>':'')+
  '<p>Plan saat ini: <span class="badge blue">'+esc(plan)+'</span> <span class="muted small">(free / pro / business — kuota plan diatur per zona di backend)</span></p>'+
  (Object.keys(settings).length ? '<table><thead><tr><th>Pengaturan</th><th>Nilai</th></tr></thead><tbody>'+Object.keys(settings).map(function(k){ return '<tr><td>'+esc(k)+'</td><td>'+esc(settings[k])+'</td></tr>'; }).join('')+'</tbody></table>' : '<p class="muted">Belum ada pengaturan tersimpan.</p>')+'</div>'+
  '<div class="card"><h2>Ganti Kata Sandi</h2><form id="pwForm"><label>Kata sandi saat ini<input name="current_password" type="password" autocomplete="current-password" required></label><label>Kata sandi baru (min. 8 karakter)<input name="new_password" type="password" autocomplete="new-password" required minlength="8"></label><label>Konfirmasi kata sandi baru<input name="confirm_password" type="password" autocomplete="new-password" required minlength="8"></label><div id="pwMsg"></div><button class="btn" type="submit">Ganti Kata Sandi</button></form></div>'+
  '<div class="card"><h2>Preferensi</h2><form id="setForm"><label>Nama akun<input name="account_name" value="'+esc(settings.account_name||'')+'"></label><button class="btn btn-secondary" type="submit">Simpan</button></form></div>';
  document.getElementById('setForm').addEventListener('submit', async function(e){
    e.preventDefault();
    try { await api('/api/settings', {method:'PUT', body:{account_name:new FormData(e.target).get('account_name')}}); toast('Preferensi disimpan','success'); await loadMe(); }
    catch(err){ toast(apiErr(err),'error'); }
  });
  document.getElementById('pwForm').addEventListener('submit', async function(e){
    e.preventDefault();
    var fd = new FormData(e.target);
    var cur = String(fd.get('current_password')||'');
    var nw = String(fd.get('new_password')||'');
    var cf = String(fd.get('confirm_password')||'');
    var msg = document.getElementById('pwMsg');
    if(nw.length < 8){ msg.innerHTML = '<div class="alert error">Kata sandi baru minimal 8 karakter.</div>'; return; }
    if(nw !== cf){ msg.innerHTML = '<div class="alert error">Konfirmasi kata sandi baru tidak cocok.</div>'; return; }
    try {
      await api('/api/auth/change-password', {method:'POST', body:{current_password:cur, new_password:nw}});
      msg.innerHTML = '<div class="alert success">Kata sandi berhasil diganti.</div>';
      e.target.reset();
      toast('Kata sandi berhasil diganti','success');
    } catch(err){ msg.innerHTML = '<div class="alert error">'+esc(apiErr(err))+'</div>'; }
  });
}

/* ---- Multi-Region Edge ---- */
async function renderEdges(){
  setTitle('Multi-Region Edge');
  if(!requireAuth()) return;
  showLoading();
  var nodes = [], nErr = '';
  try { nodes = asList(await api('/api/edges')); } catch(e){ nErr = apiErr(e); }
  view.innerHTML = '<div class="card"><h2>Edge Nodes — multi-region (3 lokasi)</h2>'+
  '<p class="muted">SB Cloud berjalan di 3 lokasi edge (bukan 330+ kota). Setiap node melayani request terdekat, menjalankan Workers, cache L1, dan WAF. Tombol Probe mengukur latency dari browser Anda ke node tersebut — angka yang tampil adalah hasil pengukuran nyata saat itu.</p>'+
  (nErr ? '<div class="alert error">Gagal memuat edge nodes: '+esc(nErr)+' (gagal memuat dari server)</div>' : '') +
  (nodes.length ? '<table><thead><tr><th>Node</th><th>Region</th><th>Latency terakhir</th><th>Status</th><th></th></tr></thead><tbody>'+nodes.map(function(n){
    return '<tr><td><strong>'+esc(n.name||n.id)+'</strong><br><span class="small muted">'+esc(n.location||n.city||'')+'</span></td><td>'+esc(n.region||'')+'</td><td>'+esc(n.last_latency_ms||n.latency_ms||'—')+' ms</td><td>'+(n.status==='up'||n.healthy?'<span class="badge green">Up</span>':'<span class="badge gray">'+esc(n.status||'—')+'</span>')+'</td><td><button class="btn btn-secondary btn-sm" data-probe="'+esc(n.id)+'">Probe</button></td></tr>';
  }).join('')+'</tbody></table><div id="probeResult" style="margin-top:10px"></div>' : '<div class="empty">Belum ada data edge node dari API.</div>')+'</div>';
  view.querySelectorAll('[data-probe]').forEach(function(b){ b.onclick = async function(){
    var t0 = performance.now();
    try { var r = await api('/api/edges/'+b.getAttribute('data-probe')+'/probe', {method:'POST', body:{}}); var ms = Math.round(performance.now()-t0); document.getElementById('probeResult').innerHTML = '<div class="alert success">Probe '+esc(b.getAttribute('data-probe'))+': '+ms+' ms (round-trip browser &rarr; API) — status edge: <strong>'+esc(r.status||'—')+'</strong>'+(r.latency_ms!==undefined&&r.latency_ms!==null?' · latency server: '+esc(r.latency_ms)+' ms':'')+(r.error?' · '+esc(r.error):'')+'</div>'; }
    catch(e){ toast(apiErr(e),'error'); }
  }; });
}

/* ---- Smart Routing ---- */
async function renderRouting(){
  setTitle('Smart Routing');
  if(!requireAuth()) return;
  await loadZones(); if(!needZone()) return;
  showLoading();
  var data = null, rErr = '';
  try { data = await api(zpath('/smart-routing')); } catch(e){ rErr = apiErr(e); }
  var routes = asList(data && (data.routes||data));
  var srEnabled = data ? (data.smart_routing ? data.smart_routing.enabled : data.enabled) : undefined;
  var zone = activeZone() || {};
  view.innerHTML = '<div class="card"><h2>Smart Routing (pengukuran latency aktif)</h2>'+
  '<p class="muted">Edge mengukur latency ke setiap origin secara berkala dan mengarahkan request ke origin tercepat yang sehat. Ini pengukuran latency aktif dari edge SB Cloud, bukan routing anycast global.</p>'+
  (rErr ? '<div class="alert error">Gagal memuat routing: '+esc(rErr)+' (gagal memuat dari server)</div>' : '') +
  (srEnabled!==undefined ? '<p>Status: '+boolBadge(srEnabled)+'</p>' : '') +
  (routes.length ? '<table><thead><tr><th>Origin</th><th>Latency</th><th>Sehat</th><th>Bobot</th></tr></thead><tbody>'+routes.map(function(r){
    var healthy = r.healthy===true || r.status==='healthy' || r.status==='up';
    return '<tr><td>'+esc(r.origin||r.address||r.host||'')+'</td><td>'+esc(r.latency_ms||r.latency||'—')+' ms</td><td><span class="badge '+(healthy?'green':'red')+'">'+(healthy?'Sehat':'Gagal')+'</span></td><td>'+esc(r.weight||'—')+'</td></tr>';
  }).join('')+'</tbody></table>' : '<div class="empty">Belum ada data rute aktif untuk zona '+esc(zone.name||zone.domain||'')+'.</div>')+
  (data ? detailsHtml('Detail teknis', data) : '')+'</div>';
}

/* ---- Domain Management ---- */
async function renderDomains(){
  setTitle('Domain Management');
  if(!requireAuth()) return;
  showLoading();
  var owned = [], oErr = '';
  try { owned = asList(await api('/api/domains')); } catch(e){ oErr = apiErr(e); }
  view.innerHTML = '<div class="card"><h2>Cek ketersediaan domain</h2>'+
  '<form id="domCheckForm" class="form-row"><label>Nama domain<input name="name" required placeholder="contoh.com"></label><span><label>&nbsp;</label><button class="btn" type="submit">Cek ketersediaan</button></span></form><div id="domCheckResult" style="margin-top:10px"></div></div>'+
  '<div class="card"><h2>Domain Anda</h2>'+(oErr?'<div class="alert error">'+esc(oErr)+' (gagal memuat dari server)</div>':'')+
  (owned.length ? '<table><thead><tr><th>Domain</th><th>Lock</th><th>Auto-renew</th><th>Berakhir</th></tr></thead><tbody>'+owned.map(function(d){
    return '<tr><td><strong>'+esc(d.name||d.domain)+'</strong></td><td>'+(d.locked?'<span class="badge green">Terkunci</span>':'<span class="badge amber">Tidak terkunci</span>')+'</td><td>'+(d.auto_renew?'<span class="badge green">Aktif</span>':'<span class="badge gray">Mati</span>')+'</td><td>'+esc(fmtDate(d.expires_at||d.expiry))+'</td></tr>';
  }).join('')+'</tbody></table>' : '<div class="empty">Belum ada domain terdaftar di SB Cloud.</div>')+'</div>'+
  '<div class="card"><h2>Register domain</h2><p class="muted">SB Cloud bukan registrar — pendaftaran domain diteruskan ke registrar mitra lewat API key yang Anda konfigurasi. Tanpa API key registrar, pendaftaran menunggu konfigurasi key dan form akan memberi tahu Anda.</p>'+
  '<form id="domRegForm"><div class="form-row">'+field('name','Domain','','text','required placeholder="contoh.com"')+field('years','Durasi (tahun)','1','number')+'</div><button class="btn" type="submit">Register domain</button></form><div id="domRegResult" style="margin-top:10px"></div></div>'+
  '<div class="card"><h2>API key registrar</h2><p class="muted">Simpan API key registrar mitra (mis. registrar yang menyediakan API reseller). Key disimpan di server, tidak pernah ditampilkan kembali.</p>'+
  '<form id="regKeyForm"><label>Provider<input name="provider" placeholder="Nama registrar"></label><label>API key<input name="api_key" type="password" placeholder="••••••••"></label><button class="btn btn-secondary" type="submit">Simpan API key</button></form></div>'+
  '<div class="card"><h2>Panduan ganti nameserver</h2><p class="muted small">SB Cloud tidak menyediakan nameserver publik — jangan ganti nameserver domain ke SB Cloud. Yang bisa dilakukan: (1) buat record A/CNAME di DNS registrar Anda yang mengarah ke edge/origin SB Cloud, atau (2) jalankan dns-server.js di VPS dengan IP publik lalu daftarkan IP itu sebagai nameserver kustom di registrar Anda.</p><ol class="small"><li>Buka panel registrar tempat domain Anda terdaftar.</li><li>Buat/ubah record A/CNAME ke IP edge/origin SB Cloud (atau daftarkan IP VPS dns-server.js Anda sebagai nameserver kustom).</li><li>Tunggu propagasi DNS (biasanya 5 menit – 24 jam).</li><li>Verifikasi dengan tombol "Cek DNS saat ini" di halaman DNS.</li></ol><p class="muted small">Pengingat auto-renew: SB Cloud tidak memperpanjang domain otomatis — kolom auto-renew hanya mencatat preferensi + pengingat (renew_reminder_days); perpanjangan tetap dilakukan manual di registrar Anda sebelum tanggal di kolom "Berakhir".</p></div>';
  document.getElementById('domCheckForm').addEventListener('submit', async function(e){
    e.preventDefault();
    var name = new FormData(e.target).get('name');
    try { var r = await api('/api/domains/check?name='+encodeURIComponent(name)); var avail = r.available!==undefined?r.available:r.avail; document.getElementById('domCheckResult').innerHTML = '<div class="alert '+(avail?'success':avail===false?'info':'info')+'">Domain <strong>'+esc(name)+'</strong>: '+(avail===true?'tersedia untuk didaftarkan.':avail===false?'tidak tersedia / sudah terdaftar.':'tidak dapat dipastikan ketersediaannya.')+(r.reason ? ' '+esc(r.reason) : '')+'</div>' + detailsHtml('Detail teknis', r); }
    catch(err){ document.getElementById('domCheckResult').innerHTML = '<div class="alert error">'+esc(apiErr(err))+'</div>'; }
  });
  document.getElementById('domRegForm').addEventListener('submit', async function(e){
    e.preventDefault(); var fd = new FormData(e.target);
    try { var r = await api('/api/domains/register', {method:'POST', body:{name:fd.get('name'), years:Number(fd.get('years'))||1}}); document.getElementById('domRegResult').innerHTML = '<div class="alert success">Pendaftaran diproses: <strong>'+esc(r.domain||fd.get('name'))+'</strong> ('+esc(r.years||Number(fd.get('years'))||1)+' tahun).</div>' + (r.nameserver_guide ? '<p class="muted small">'+esc(r.nameserver_guide)+'</p>' : '') + detailsHtml('Detail teknis', r); }
    catch(err){ document.getElementById('domRegResult').innerHTML = '<div class="alert error">'+esc(apiErr(err))+'</div>'; }
  });
  document.getElementById('regKeyForm').addEventListener('submit', async function(e){
    e.preventDefault(); var fd = new FormData(e.target);
    try { await api('/api/domains/registrar-key', {method:'POST', body:{provider:fd.get('provider'), api_key:fd.get('api_key')}}); toast('API key registrar disimpan','success'); e.target.reset(); }
    catch(err){ toast(apiErr(err),'error'); }
  });
}

/* ---- Waiting Room ---- */
async function renderWaitingRoom(){
  setTitle('Waiting Room');
  if(!requireAuth()) return;
  await loadZones(); if(!needZone()) return;
  showLoading();
  var cfg = null, cErr = '';
  try { cfg = await api(zpath('/waiting-room')); } catch(e){ cErr = apiErr(e); }
  cfg = cfg || {};
  view.innerHTML = '<div class="card"><h2>Waiting Room</h2><p class="muted">Saat traffic melebihi kapasitas, pengunjung masuk antrean virtual dan masuk bertahap — halaman tidak down, pengunjung menunggu giliran.</p>'+
  (cErr ? '<div class="alert error">'+esc(cErr)+' (gagal memuat dari server)</div>' : '') +
  '<div class="grid cols3">'+statCard('Sedang menunggu', fmtNum(Number(val(cfg,'waiting','queue_size','waiting_count'))||0), 'dari API')+statCard('Maks. concurrent', fmtNum(Number(val(cfg,'max_concurrent','maxConcurrent'))||0), '')+statCard('Queue timeout', esc(val(cfg,'queue_timeout','timeout')||'—')+' dtk', '')+'</div>'+
  '<form id="wrForm"><div class="form-row">'+field('max_concurrent','Maks. concurrent', val(cfg,'max_concurrent','maxConcurrent')||'', 'number')+field('queue_timeout','Queue timeout (detik)', val(cfg,'queue_timeout','timeout')||'', 'number')+'</div>'+
  '<label><input type="checkbox" name="enabled" '+(cfg.enabled?'checked':'')+'> Aktifkan Waiting Room</label>'+
  '<button class="btn" type="submit">Simpan konfigurasi</button></form></div>';
  document.getElementById('wrForm').addEventListener('submit', async function(e){
    e.preventDefault(); var fd = new FormData(e.target);
    try { await api(zpath('/waiting-room'), {method:'POST', body:{max_concurrent:fd.get('max_concurrent')?Number(fd.get('max_concurrent')):undefined, queue_timeout:fd.get('queue_timeout')?Number(fd.get('queue_timeout')):undefined, enabled:fd.get('enabled')==='on'}}); toast('Konfigurasi Waiting Room disimpan','success'); render(); }
    catch(err){ toast(apiErr(err),'error'); }
  });
}

/* ---- Spectrum / TCP Proxy ---- */
async function renderSpectrum(){
  setTitle('Spectrum / TCP Proxy');
  if(!requireAuth()) return;
  showLoading();
  var proxies = [], sErr = '';
  try { proxies = asList(await api('/api/spectrum')); } catch(e){ sErr = apiErr(e); }
  view.innerHTML = '<div class="card"><h2>Spectrum — TCP Proxy</h2><p class="muted">Proxy TCP untuk layanan non-HTTP (game server, SSH, database, dsb.) lewat edge SB Cloud. Ini proxy TCP — bukan Magic Transit (yang butuh BGP / IP sendiri). Batasan Railway: port TCP mentah tidak terekspos, jadi listener Spectrum tidak bisa dijangkau dari internet di Railway — di VPS/host yang portnya bisa di-bind, Spectrum bekerja normal.</p>'+
  (sErr ? '<div class="alert error">'+esc(sErr)+' (gagal memuat dari server)</div>' : '') +
  '<div class="toolbar"><button class="btn" id="addSpec">+ Tambah proxy TCP</button></div>'+
  crudTable(['Host','Port TCP','Origin','Status'], proxies, function(p){
    return '<td>'+esc(p.host||p.hostname||'')+'</td><td>'+esc(p.port||p.tcp_port||'')+'</td><td>'+esc(val(p,'origin','target','upstream')||'')+'</td><td>'+boolBadge(p.enabled!==false)+'</td><td><button class="btn btn-danger btn-sm" data-del="'+esc(p.id)+'">Hapus</button></td>';
  }) + '</div>';
  document.getElementById('addSpec').onclick = function(){
    openModal('Tambah proxy TCP', field('host','Host (contoh: game.example.com)','','text','required') + field('port','Port TCP','25565','number','required') + field('origin','Origin (host:port)','','text','required placeholder="10.0.0.5:25565"'), async function(fd){
      try { await api('/api/spectrum', {method:'POST', body:{host:fd.get('host'), port:Number(fd.get('port')), origin:fd.get('origin'), target:fd.get('origin')}}); closeModal(); toast('Proxy TCP dibuat','success'); render(); }
      catch(e){ toast(apiErr(e),'error'); }
    });
  };
  view.querySelectorAll('[data-del]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus proxy TCP ini?', async function(){ try { await api('/api/spectrum/'+b.getAttribute('data-del'), {method:'DELETE'}); toast('Proxy dihapus','success'); render(); } catch(e){ toast(apiErr(e),'error'); } }); }; });
}

/* ---- Tunnels ----
   Manajemen tunnel origin (GET/POST /api/tunnels, rotate, delete).
   Semua endpoint ini admin-only: akun biasa mendapat 403 dan halaman
   menampilkan penjelasan, bukan JSON mentah. Token tunnel HANYA tampil
   sekali — saat dibuat atau di-rotate — di kotak khusus dengan tombol
   salin; token tidak pernah ditulis ke log dan tidak pernah ditampilkan
   lagi setelah kotaknya ditutup. */
function tunnelTableHtml(tunnels){
  if(!tunnels || !tunnels.length) return '<div class="empty">Belum ada tunnel. Buat tunnel pertama pada form di bawah ini.</div>';
  return '<table><thead><tr><th>ID</th><th>Status</th><th>Dibuat</th><th>Aksi</th></tr></thead><tbody>' +
    tunnels.map(function(t){
      var connected = t.connected === true || t.connected === 1;
      return '<tr><td><strong>'+esc(t.id)+'</strong></td><td>'+(connected ? '<span class="badge green">Terhubung</span>' : '<span class="badge gray">Tidak terhubung</span>')+'</td><td class="small">'+esc(fmtDate(t.created_at))+'</td>' +
      '<td><button class="btn btn-secondary btn-sm" data-rotate="'+esc(t.id)+'">Rotate token</button> <button class="btn btn-danger btn-sm" data-del="'+esc(t.id)+'">Hapus</button></td></tr>';
    }).join('') + '</tbody></table>';
}
function tunnelRelayUrl(id){
  var proto = (typeof location !== 'undefined' && location.protocol === 'https:') ? 'wss:' : 'ws:';
  var host = (typeof location !== 'undefined' && location.host) ? location.host : '';
  return proto + '//' + host + '/ws/' + id + '-tunnel';
}
function tunnelTokenHtml(id, token, isRotate){
  return '<div class="card" id="tunnelTokenBox"><h2>Token tunnel "'+esc(id)+'" — hanya tampil sekali</h2>' +
  '<p class="muted">Salin token ini sekarang dan simpan di tempat aman. Masukkan token sebagai variabel environment saat menjalankan agen (SB_TUNNEL_TOKEN). Token '+(isRotate?'baru':'')+' ini tidak akan ditampilkan lagi, dan tidak pernah ditulis ke log.</p>' +
  '<pre class="code" id="tunnelTokenText">'+esc(token)+'</pre>' +
  '<div class="toolbar"><button class="btn" id="tunnelCopyBtn" type="button">Salin token</button><button class="btn btn-secondary" id="tunnelTokenClose" type="button">Sudah disalin, tutup</button></div>' +
  '<p class="muted small">Relay: <code>'+esc(tunnelRelayUrl(id))+'</code> · jalankan agen dengan SB_TUNNEL_ID='+esc(id)+' dan token ini sebagai SB_TUNNEL_TOKEN. Lalu buat zona dengan origin_protocol "tunnel" dan origin_host "'+esc(id)+'".</p></div>';
}
function tunnelErrText(e){
  if(e && (e.code === 'admin_only' || e.status === 403)) return 'Operasi ini memerlukan akun admin.';
  return apiErr(e);
}
function bindTunnelTokenBox(token){
  var copyBtn = document.getElementById('tunnelCopyBtn');
  if(copyBtn) copyBtn.onclick = function(){
    var textEl = document.getElementById('tunnelTokenText');
    var text = token || (textEl ? textEl.textContent : '');
    if(typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(text).then(function(){ toast('Token disalin','success'); }, function(){ toast('Gagal menyalin — salin manual dari kotak token','error'); });
    } else { toast('Salin manual token dari kotak di atas','error'); }
  };
  var closeBtn = document.getElementById('tunnelTokenClose');
  if(closeBtn) closeBtn.onclick = function(){ var box = document.getElementById('tunnelTokenBox'); if(box) box.remove(); };
}
async function loadTunnelList(){
  var box = document.getElementById('tunnelList');
  try {
    var d = await api('/api/tunnels');
    var list = asList(d && d.tunnels !== undefined ? d.tunnels : d);
    if(box) box.innerHTML = tunnelTableHtml(list);
    bindTunnelRows();
  } catch(e){ if(box) box.innerHTML = '<div class="alert error">'+esc(apiErr(e))+'</div>'; }
}
function bindTunnelRows(){
  view.querySelectorAll('[data-rotate]').forEach(function(b){ b.onclick = function(){ rotateTunnel(b.getAttribute('data-rotate')); }; });
  view.querySelectorAll('[data-del]').forEach(function(b){ b.onclick = function(){ confirmAction('Hapus tunnel "'+b.getAttribute('data-del')+'"? Zona yang menunjuk tunnel ini akan 502 sampai tunnel dibuat ulang.', async function(){ try { await api('/api/tunnels/'+encodeURIComponent(b.getAttribute('data-del')), {method:'DELETE'}); toast('Tunnel dihapus','success'); loadTunnelList(); } catch(e){ toast(tunnelErrText(e),'error'); } }); }; });
}
async function rotateTunnel(id){
  confirmAction('Rotate token tunnel "'+id+'"? Token lama langsung mati dan koneksi agen yang sedang hidup diputus — agen harus di-restart dengan token baru.', async function(){
    try {
      var d = await api('/api/tunnels/'+encodeURIComponent(id)+'/rotate', {method:'POST', body:{}});
      var slot = document.getElementById('tunnelTokenSlot');
      if(slot){ slot.innerHTML = tunnelTokenHtml(id, d.token, true); bindTunnelTokenBox(d.token); }
      toast('Token baru dibuat — salin sekarang','success');
      loadTunnelList();
    } catch(e){ toast(tunnelErrText(e),'error'); }
  });
}
async function renderTunnels(){
  setTitle('Tunnels');
  if(!requireAuth()) return;
  showLoading();
  var tunnels = null, loadErr = '', isAdminOnly = false;
  try {
    var d = await api('/api/tunnels');
    tunnels = asList(d && d.tunnels !== undefined ? d.tunnels : d);
  } catch(e){ loadErr = apiErr(e); isAdminOnly = e.code === 'admin_only' || e.status === 403; }
  if(isAdminOnly){
    view.innerHTML = '<div class="card"><h2>Tunnels</h2><div class="alert info">Mengelola tunnel memerlukan akun admin. Akun yang sedang masuk'+(currentUser && currentUser.email ? ' ('+esc(currentUser.email)+')' : '')+' bukan admin, jadi daftar tunnel tidak bisa ditampilkan. Minta admin SB Cloud untuk membuat tunnel, atau masuk dengan akun admin.</div><p class="muted small">Tunnel adalah origin bagi zona dengan origin_protocol "tunnel": agen di VM menghubungi relay SB Cloud lewat WebSocket dan menjadi origin zona yang menunjuk tunnel itu.</p></div>';
    return;
  }
  if(loadErr){ showError('Gagal memuat tunnel: '+loadErr); return; }
  view.innerHTML =
    '<div class="card"><h2>Tunnels</h2><p class="muted">Tunnel adalah origin bagi zona dengan origin_protocol "tunnel". Agen di VM menghubungi relay ini lewat WebSocket (satu koneksi aktif per ID tunnel) dan menjadi origin zona yang menunjuknya. Satu tunnel bisa dipakai banyak zona selama origin_host zona sama dengan ID tunnel.</p>' +
    '<div class="toolbar"><button class="btn btn-secondary" id="tunnelRefresh">Muat ulang status</button></div>' +
    '<div id="tunnelList">'+tunnelTableHtml(tunnels)+'</div></div>' +
    '<div class="card"><h2>Buat tunnel</h2><form id="tunnelForm"><label>ID tunnel<input name="id" required placeholder="paas" pattern="[A-Za-z0-9][A-Za-z0-9_-]{0,63}" title="1–64 karakter: huruf, angka, dash, underscore"></label><p class="muted small">ID dipakai sebagai origin_host zona tunnel dan sebagai bagian dari URL relay: /ws/&lt;id&gt;-tunnel.</p><button class="btn" type="submit">Buat tunnel</button></form></div>' +
    '<div id="tunnelTokenSlot"></div>';
  bindTunnelRows();
  document.getElementById('tunnelRefresh').onclick = loadTunnelList;
  document.getElementById('tunnelForm').addEventListener('submit', async function(e){
    e.preventDefault();
    var id = String(new FormData(e.target).get('id')||'').trim();
    if(!id){ toast('Isi ID tunnel dulu','error'); return; }
    try {
      var r = await api('/api/tunnels', {method:'POST', body:{id:id}});
      var slot = document.getElementById('tunnelTokenSlot');
      if(slot){ slot.innerHTML = tunnelTokenHtml(id, r.token, false); bindTunnelTokenBox(r.token); }
      toast('Tunnel dibuat — salin tokennya sekarang','success');
      loadTunnelList();
    } catch(err){ toast(tunnelErrText(err),'error'); }
  });
}

/* ---- Router ---- */
var ROUTES = {
  '': renderOverview, 'login': renderLogin, 'signup': renderSignup, 'dns': renderDNS,
  'ssl': renderSSL, 'security': renderSecurity, 'caching': renderCaching, 'rules': renderRules,
  'analytics': renderAnalytics, 'workers': renderWorkers, 'pages': renderPages, 'storage': renderStorage,
  'data': renderData, 'queues': renderQueues, 'lb': renderLB, 'access': renderAccess,
  'email': renderEmail, 'settings': renderSettings, 'edges': renderEdges, 'routing': renderRouting,
  'domains': renderDomains, 'waiting-room': renderWaitingRoom, 'spectrum': renderSpectrum, 'tunnels': renderTunnels
};
async function render(){
  document.getElementById('sidebar').classList.remove('open');
  var raw = location.hash.replace(/^#\/?/, '');
  var route = raw.split('?')[0].split('/')[0] || '';
  if(!getToken() && route!=='login' && route!=='signup'){ location.hash = '#/login'; return; }
  if((route==='login'||route==='signup') && getToken()){ location.hash = '#/'; return; }
  var fn = ROUTES[route];
  if(!fn){ view.innerHTML = '<div class="alert error">Halaman tidak ditemukan.</div>'; return; }
  try { await fn(); } catch(e){ showError('Gagal memuat halaman: '+apiErr(e)); }
}
async function checkHealth(){
  var badge = document.getElementById('healthBadge');
  try { var h = await api('/api/health'); badge.textContent = 'API: OK' + (h && h.version ? ' v'+h.version : ''); badge.className = 'health-badge ok'; }
  catch(e){ badge.textContent = 'API: tidak terjangkau'; badge.className = 'health-badge bad'; }
}
window.addEventListener('hashchange', render);
(async function init(){
  // Boot tidak boleh mati karena satu pemuatan gagal: checkHealth() dan
  // render() harus selalu jalan, apa pun yang terjadi di atas.
  if(getToken()){
    try { await loadMe(); } catch(e){}
    try { await loadZones(); } catch(e){}
  }
  try { checkHealth(); } catch(e){}
  render();
})();
