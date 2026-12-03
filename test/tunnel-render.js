'use strict';
/* Test render UI tunnel (dashboard/app.js) tanpa server:
   - halaman #/tunnels: tabel tunnel, form buat tunnel, token tampil sekali
     + tombol salin, rotate menampilkan token baru sekali, hapus memanggil DELETE
   - akun non-admin (403 admin_only): pesan jelas, tanpa JSON mentah / kode error
   - form Tambah zona: opsi protokol "tunnel"; bila tunnel dipilih, kolom port
     disembunyikan dan submit mengirim origin_port 0; bila http, port tetap dipakai.
   Jalankan: node test/tunnel-render.js
   Env opsional: TUNNEL_RENDER_APP_JS=<path ke dashboard/app.js lain> untuk menguji
   salinan staged (mis. ~/workspace/sb-cloud-tunnel-ui/dashboard/app.js). */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const APP_JS = process.env.TUNNEL_RENDER_APP_JS || path.join(__dirname, '..', 'dashboard', 'app.js');
const appSrc = fs.readFileSync(APP_JS, 'utf8');

const TOKEN1 = 'aa'.repeat(32); // 64 hex
const TOKEN2 = 'bb'.repeat(32);
const ZONES = [{id:'z1', domain:'sbmedia.my.id', origin_host:'192.0.2.10', origin_port:80, origin_protocol:'http', ssl_mode:'Full', created_at:'2026-12-03T00:00:00Z'}];

let passed = 0, failed = 0;
function check(name, ok, extra){
  if(ok){ passed++; console.log('ok -', name); }
  else { failed++; console.log('FAIL -', name, extra ? String(extra).slice(0, 400) : ''); }
}
const sleep = (ms)=>new Promise(r=>setTimeout(r, ms));

function makeClassList(){ const s = new Set(); return { add:(c)=>s.add(c), remove:(c)=>s.delete(c), toggle:(c)=>s.has(c)?s.delete(c):s.add(c), contains:(c)=>s.has(c) }; }
function makeEl(){
  return {
    innerHTML:'', textContent:'', value:'', className:'', hidden:false, style:{},
    classList: makeClassList(), _handlers:{}, _qa:{}, _qs:{}, _formData:{}, _removed:false,
    addEventListener(ev, fn){ (this._handlers[ev] = this._handlers[ev] || []).push(fn); },
    _fire(ev, arg){ (this._handlers[ev] || []).forEach(f=>f.call(this, arg)); },
    appendChild(){}, remove(){ this._removed = true; },
    querySelector(){ return null; },
    querySelectorAll(){ return []; },
    getAttribute(){ return null; }, setAttribute(){}, focus(){},
    closest(){ return null; }, onclick:null
  };
}

function boot(mode){
  const calls = [];
  let clipboard = null;
  const els = {};
  function getEl(id){
    if(!els[id]){
      els[id] = makeEl();
      if(id === 'view'){
        els[id].querySelectorAll = (sel)=> els[id]._qa[sel] || [];
        els[id]._qa['[data-rotate]'] = [Object.assign(makeEl(), {getAttribute:(k)=> k==='data-rotate' ? 'paas' : null})];
        els[id]._qa['[data-del]'] = [Object.assign(makeEl(), {getAttribute:(k)=> k==='data-del' ? 'demo' : null})];
      }
      if(id === 'modalRoot'){
        els[id].querySelector = ()=> makeEl();
      }
      if(id === 'modalForm'){
        els[id]._qs['select[name="origin_protocol"]'] = Object.assign(makeEl(), {value:'http'});
        els[id]._qs['#zonePortWrap'] = makeEl();
        els[id]._qs['#zoneTunnelHelp'] = makeEl();
        els[id].querySelector = (sel)=> els[id]._qs[sel] || (sel === 'input, select, textarea' ? els[id]._qs['select[name="origin_protocol"]'] : null);
      }
    }
    return els[id];
  }
  const location = {hash:'#/tunnels', protocol:'https:', host:'cloud.sbmedia.my.id'};
  const localStorage = {
    getItem: (k)=> k === 'sbcloud_token' ? 'tok-test' : null,
    setItem(){}, removeItem(){}
  };
  async function fetchStub(url, opts){
    const method = (opts && opts.method) || 'GET';
    let body = null;
    try { body = opts && opts.body ? JSON.parse(opts.body) : null; } catch(e){ body = null; }
    calls.push({method, url, body});
    const ok = (status, data)=>({status, json: async()=>({ok: status < 300, data})});
    const fail = (status, code, message)=>({status, json: async()=>({ok:false, error:{code, message}})});
    if(url === '/api/auth/me') return ok(200, {user:{email:'admin@example.com', name:'Admin', role:'admin'}});
    if(url === '/api/health') return ok(200, {ok:true, service:'sb-cloud', version:'0.1.0'});
    if(url === '/api/zones'){
      if(method === 'GET') return ok(200, {zones: ZONES});
      if(method === 'POST') return ok(201, {zone:Object.assign({id:'z-tunnel'}, body)});
    }
    if(url === '/api/tunnels'){
      if(mode === 'forbidden') return fail(403, 'admin_only', 'This operation requires an admin account.');
      if(method === 'GET'){
        if(mode === 'empty') return ok(200, {tunnels:[]});
        return ok(200, {tunnels:[
          {id:'paas', connected:true, created_at:'2026-12-03T02:00:00Z', updated_at:'2026-12-03T02:00:00Z'},
          {id:'demo', connected:false, created_at:'2026-12-02T02:00:00Z', updated_at:'2026-12-02T02:00:00Z'}
        ]});
      }
      if(method === 'POST') return ok(201, {tunnel:{id:body.id, connected:false, created_at:'2026-12-03T02:00:00Z', updated_at:'2026-12-03T02:00:00Z'}, token:TOKEN1});
    }
    if(url === '/api/tunnels/paas/rotate' && method === 'POST') return ok(200, {tunnel:{id:'paas', connected:false, created_at:'2026-12-03T02:00:00Z', updated_at:'2026-12-03T02:00:00Z'}, token:TOKEN2});
    if(url === '/api/tunnels/demo' && method === 'DELETE') return ok(200, {deleted:true});
    return ok(200, {});
  }
  class FormDataStub {
    constructor(form){ this._map = (form && form._formData) || {}; }
    get(k){ const v = this._map[k]; return v === undefined ? null : v; }
  }
  const sandbox = {
    console, setTimeout, clearTimeout, setInterval, clearInterval,
    location, localStorage,
    window: {location, localStorage, addEventListener(){}},
    document: {
      getElementById: getEl,
      querySelector: ()=>null,
      querySelectorAll: ()=>[],
      createElement: ()=>makeEl()
    },
    fetch: fetchStub,
    FormData: FormDataStub,
    navigator: {clipboard: {writeText: async (t)=>{ clipboard = t; }}},
    AbortController: class { constructor(){ this.signal = {}; } abort(){} },
    URLSearchParams: class { constructor(){ } }
  };
  sandbox.window.document = sandbox.document;
  vm.createContext(sandbox);
  vm.runInContext(appSrc, sandbox, {filename: APP_JS});
  return {sandbox, els, calls, getClipboard: ()=>clipboard};
}

(async function(){
  // 1) Admin: halaman tunnels
  const t1 = boot('admin');
  await sleep(600);
  await t1.sandbox.render();
  await sleep(200);
  const view1 = t1.els.view.innerHTML;
  check('route #/tunnels terdaftar di ROUTES', typeof t1.sandbox.ROUTES === 'object' && t1.sandbox.ROUTES.tunnels === t1.sandbox.renderTunnels);
  check('tabel tunnel menampilkan id + status Terhubung/Tidak terhubung', view1.includes('paas') && view1.includes('Terhubung') && view1.includes('Tidak terhubung'));
  check('tabel tunnel tidak menampilkan token', !view1.includes(TOKEN1) && !view1.includes(TOKEN2));
  check('form buat tunnel ada (id tunnelForm + input name id)', view1.includes('id="tunnelForm"') && view1.includes('name="id"'));
  check('tombol rotate + hapus ada di tabel', view1.includes('Rotate token') && view1.includes('Hapus'));

  // 2) Buat tunnel: token tampil sekali di slot, ada peringatan + tombol salin
  t1.els.tunnelForm._formData = {id:'paas'};
  t1.els.tunnelForm._fire('submit', {preventDefault(){}, target: t1.els.tunnelForm});
  await sleep(200);
  const slot = t1.els.tunnelTokenSlot.innerHTML;
  check('create tunnel memanggil POST /api/tunnels {id:"paas"}', t1.calls.some(c=>c.method==='POST' && c.url==='/api/tunnels' && c.body && c.body.id==='paas'));
  check('token tampil sekali di kotak token (slot)', slot.includes(TOKEN1));
  check('kotak token berisi peringatan hanya tampil sekali', slot.toLowerCase().includes('hanya tampil sekali'));
  check('kotak token berisi relay URL /ws/paas-tunnel', slot.includes('/ws/paas-tunnel'));
  check('kotak token punya tombol salin', slot.includes('tunnelCopyBtn'));
  check('tabel tidak menampilkan token setelah create', !t1.els.view.innerHTML.includes(TOKEN1));
  t1.els.tunnelCopyBtn.onclick();
  await sleep(100);
  check('tombol salin menyalin token persis', t1.getClipboard() === TOKEN1, 'clipboard=' + t1.getClipboard());

  // 3) Rotate: token baru tampil sekali, token lama tidak muncul lagi di slot
  t1.els.view._qa['[data-rotate]'][0].onclick();
  await sleep(50);
  t1.els.cfOk.onclick();
  await sleep(200);
  const slot2 = t1.els.tunnelTokenSlot.innerHTML;
  check('rotate memanggil POST /api/tunnels/paas/rotate', t1.calls.some(c=>c.method==='POST' && c.url==='/api/tunnels/paas/rotate'));
  check('rotate menampilkan token baru sekali', slot2.includes(TOKEN2) && !slot2.includes(TOKEN1));

  // 4) Hapus: DELETE dipanggil
  t1.els.view._qa['[data-del]'][0].onclick();
  await sleep(50);
  t1.els.cfOk.onclick();
  await sleep(200);
  check('hapus memanggil DELETE /api/tunnels/demo', t1.calls.some(c=>c.method==='DELETE' && c.url==='/api/tunnels/demo'));

  // 5) Refresh: memuat ulang daftar
  const before = t1.calls.filter(c=>c.method==='GET' && c.url==='/api/tunnels').length;
  t1.els.tunnelRefresh.onclick();
  await sleep(200);
  check('tombol muat ulang memanggil GET /api/tunnels lagi', t1.calls.filter(c=>c.method==='GET' && c.url==='/api/tunnels').length > before);

  // 6) Daftar kosong: pesan kosong, bukan tabel kosong tanpa penjelasan
  const t2 = boot('empty');
  await sleep(600);
  await t2.sandbox.render();
  await sleep(200);
  check('daftar kosong menampilkan pesan "Belum ada tunnel"', t2.els.view.innerHTML.includes('Belum ada tunnel'));
  check('daftar kosong tetap menampilkan form buat tunnel', t2.els.view.innerHTML.includes('id="tunnelForm"'));

  // 7) Non-admin: 403 admin_only -> pesan jelas, tanpa JSON mentah
  const t3 = boot('forbidden');
  await sleep(600);
  await t3.sandbox.render();
  await sleep(200);
  const view3 = t3.els.view.innerHTML;
  check('non-admin melihat pesan memerlukan akun admin', view3.includes('memerlukan akun admin'));
  check('non-admin tidak melihat kode admin_only / JSON mentah', !view3.includes('admin_only') && !view3.includes('"ok"') && !view3.includes('{"ok"'));
  check('non-admin tidak melihat form buat tunnel', !view3.includes('id="tunnelForm"'));

  // 8) Form zona: opsi tunnel + port dipaksa 0
  const t4 = boot('admin');
  await sleep(600);
  t4.sandbox.openZoneModal();
  const modalHtml = t4.els.modalRoot.innerHTML;
  check('form Tambah zona menawarkan protokol tunnel', modalHtml.includes('<option value="tunnel">tunnel</option>'));
  check('form zona punya teks bantuan tunnel', modalHtml.includes('zoneTunnelHelp'));
  const sel = t4.els.modalForm._qs['select[name="origin_protocol"]'];
  const portWrap = t4.els.modalForm._qs['#zonePortWrap'];
  const help = t4.els.modalForm._qs['#zoneTunnelHelp'];
  check('awal: port terlihat, bantuan tunnel tersembunyi', portWrap.style.display !== 'none' && help.hidden === true);
  sel.value = 'tunnel';
  sel._fire('change');
  check('pilih tunnel: kolom port disembunyikan', portWrap.style.display === 'none');
  check('pilih tunnel: bantuan tunnel ditampilkan', help.hidden === false);
  t4.els.modalForm._formData = {domain:'paas.sbmedia.my.id', origin_host:'paas', origin_port:'8080', origin_protocol:'tunnel', ssl_mode:'Full'};
  t4.els.modalForm._fire('submit', {preventDefault(){}});
  await sleep(200);
  const zoneCall = t4.calls.filter(c=>c.method==='POST' && c.url==='/api/zones').pop();
  check('submit zona tunnel mengirim origin_port 0', zoneCall && zoneCall.body && zoneCall.body.origin_port === 0, JSON.stringify(zoneCall && zoneCall.body));
  check('submit zona tunnel mengirim origin_protocol tunnel + origin_host paas', zoneCall && zoneCall.body && zoneCall.body.origin_protocol === 'tunnel' && zoneCall.body.origin_host === 'paas');
  sel.value = 'http';
  sel._fire('change');
  check('pilih http lagi: kolom port muncul kembali', portWrap.style.display !== 'none');
  check('pilih http lagi: bantuan tunnel disembunyikan', help.hidden === true);
  t4.sandbox.openZoneModal();
  t4.els.modalForm._formData = {domain:'example.com', origin_host:'192.0.2.10', origin_port:'8443', origin_protocol:'http', ssl_mode:'Full'};
  t4.els.modalForm._fire('submit', {preventDefault(){}});
  await sleep(200);
  const zoneCall2 = t4.calls.filter(c=>c.method==='POST' && c.url==='/api/zones').pop();
  check('submit zona http tetap memakai port yang diisi', zoneCall2 && zoneCall2.body && zoneCall2.body.origin_port === 8443, JSON.stringify(zoneCall2 && zoneCall2.body));

  console.log('tunnel-render: ' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
})().catch(function(e){ console.error('tunnel-render crash:', e && e.stack || e); process.exit(1); });
