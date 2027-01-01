#!/usr/bin/env python3
"""
Mobius Resource Browser
-----------------------
A lightweight, cross-platform (macOS / Linux / Windows) web UI for viewing the
oneM2M resource tree of a Mobius CSE -- an alternative to the Windows-only
oneM2M Browser.

Usage:
    python3 mobius_browser.py
    python3 mobius_browser.py --cse http://192.168.1.50:7579/Mobius --origin SBrowser
Then open http://localhost:8088 in Safari/Chrome (it opens automatically).

Requires only Python 3.8+ (standard library, nothing to pip install).
Read-only: it only sends oneM2M RETRIEVE / DISCOVERY requests (HTTP GET).
"""
import argparse
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Resource types we label in the tree (oneM2M TS-0004 resourceType values)
LABEL_TYPES = [1, 2, 3, 4, 9, 13, 14, 16, 23, 28, 29, 30]
ARGS = None


def build_ssl_context(cafile, certfile, keyfile):
    """Build an SSL context that can complete Mobius's mTLS handshake.

    Mirrors bridge.py: trust the project's own CA (not just the system
    store), and present a client cert/key so the server's requestCert /
    rejectUnauthorized check succeeds.
    """
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    if certfile:
        ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx


CTX = None  # set in main() once ARGS (and thus cert paths) are known


def m2m_get(url, origin, timeout=15):
    req = urllib.request.Request(url, headers={
        "Accept": "application/json",
        "X-M2M-RI": "mb-" + uuid.uuid4().hex[:10],
        "X-M2M-Origin": origin,
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)
    except Exception as e:  # connection refused, timeout, DNS ...
        return 599, json.dumps({"error": str(e)}).encode(), {}


def split_cse(cse):
    p = urllib.parse.urlparse(cse.strip())
    host = f"{p.scheme or 'http'}://{p.netloc}"
    return host, p.path.strip("/") or "Mobius"


def res_url(host, path, query=None):
    url = f"{host}/{urllib.parse.quote(path.strip('/'), safe='/~-_.')}"
    if query:
        url += "?" + urllib.parse.urlencode(query)
    return url


def norm(uri):
    return uri.strip().lstrip("/")


def discover(host, path, origin, lim, ty=None):
    q = {"fu": "1", "lim": str(lim)}
    if ty:
        q["ty"] = str(ty)
    code, body, _ = m2m_get(res_url(host, path, q), origin)
    if code >= 300:
        return code, body, None
    try:
        uril = json.loads(body or b"{}").get("m2m:uril", [])
    except ValueError:
        return 598, body, None
    if isinstance(uril, str):
        uril = uril.split()
    return code, body, [norm(u) for u in uril if u and u.strip()]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        pass

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj).encode(), "application/json")

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        cse = q.get("cse", ARGS.cse)
        origin = q.get("origin", ARGS.origin)

        if u.path in ("/", "/index.html"):
            return self._send(200, PAGE.encode(), "text/html; charset=utf-8")

        if u.path == "/api/config":
            return self._json({"cse": ARGS.cse, "origin": ARGS.origin, "lim": ARGS.lim})

        if u.path == "/api/tree":
            t0 = time.time()
            host, root = split_cse(cse)
            start = q.get("path", root)
            lim = int(q.get("lim", ARGS.lim))
            code, body, allp = discover(host, start, origin, lim)
            if allp is None:
                return self._json({"error": f"Discovery failed (HTTP {code})",
                                   "status": code,
                                   "body": body.decode("utf-8", "replace")[:2000]})
            types = {}
            with ThreadPoolExecutor(max_workers=6) as ex:
                futs = {ty: ex.submit(discover, host, start, origin, lim, ty) for ty in LABEL_TYPES}
                for ty, f in futs.items():
                    _, _, paths = f.result()
                    for p in paths or []:
                        types[p] = ty
            nodes = [{"path": p, "ty": types.get(p)} for p in dict.fromkeys(allp)]
            return self._json({"root": root, "start": start, "nodes": nodes,
                               "count": len(nodes), "truncated": len(allp) >= lim,
                               "ms": int((time.time() - t0) * 1000)})

        if u.path == "/api/res":
            host, _ = split_cse(cse)
            path = q.get("path", "")
            url = res_url(host, path)
            code, body, hdr = m2m_get(url, origin)
            text = body.decode("utf-8", "replace")
            try:
                data = json.loads(text) if text else None
            except ValueError:
                data = None
            rsc = hdr.get("X-M2M-RSC") or hdr.get("x-m2m-rsc")
            return self._json({"status": code, "rsc": rsc, "url": url,
                               "data": data, "raw": None if data is not None else text[:5000]})

        if u.path == "/api/many":
            # Retrieve several resources (e.g. the latest contentInstances) in parallel
            host, _ = split_cse(cse)
            try:
                paths = json.loads(q.get("paths", "[]"))[:100]
            except ValueError:
                paths = []

            def one(p):
                code, body, _ = m2m_get(res_url(host, p), origin)
                try:
                    d = json.loads(body or b"{}")
                    obj = next(iter(d.values())) if isinstance(d, dict) and d else {}
                except (ValueError, StopIteration):
                    obj = {}
                if not isinstance(obj, dict):
                    obj = {}
                return {"path": p, "status": code, "rn": obj.get("rn"), "ct": obj.get("ct"),
                        "con": obj.get("con"), "cnf": obj.get("cnf")}

            with ThreadPoolExecutor(max_workers=8) as ex:
                items = list(ex.map(one, paths))
            return self._json({"items": items})

        self._send(404, b"not found", "text/plain")


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mobius Resource Browser</title>
<style>
:root{--bg:#f6f7f9;--panel:#fff;--fg:#1d232b;--mut:#66707c;--line:#e2e5ea;--sel:#e7efff;--acc:#2f6fdb;--err:#c4322b;
--ae:#2f6fdb;--cnt:#1d8a5b;--cin:#8a8f98;--sub:#b5650f;--acp:#8b3fc4;--cb:#1d232b;--grp:#c2368a;--csr:#0d8a9a;--other:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--panel:#1b1f26;--fg:#e6e9ee;--mut:#9aa3ae;--line:#2b313b;--sel:#22314d;--acc:#6aa0ff;
--ae:#6aa0ff;--cnt:#4cc28d;--cin:#9aa0a8;--sub:#e39a4a;--acp:#b98af0;--cb:#e6e9ee;--grp:#ec74b8;--csr:#43c3d3}}
*{box-sizing:border-box}html,body{margin:0;height:100%}
body{background:var(--bg);color:var(--fg);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:flex;flex-direction:column}
header{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 14px;background:var(--panel);border-bottom:1px solid var(--line)}
header h1{font-size:15px;margin:0 10px 0 0;white-space:nowrap}
input,select,button{font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:5px 8px}
input#cse{width:300px}input#origin{width:120px}input#lim{width:70px}input#filter{width:170px}
button{cursor:pointer}button.primary{background:var(--acc);border-color:var(--acc);color:#fff}
label.chk{display:flex;gap:4px;align-items:center;color:var(--mut)}
main{flex:1;display:flex;min-height:0}
#tree{width:42%;min-width:280px;overflow:auto;padding:8px 6px;border-right:1px solid var(--line);background:var(--panel)}
#detail{flex:1;overflow:auto;padding:14px 18px}
ul{list-style:none;margin:0;padding-left:16px}#tree>ul{padding-left:2px}
.row{display:flex;align-items:center;gap:6px;padding:2px 6px;border-radius:5px;cursor:pointer;white-space:nowrap}
.row:hover{background:var(--bg)}.row.sel{background:var(--sel)}
.caret{width:12px;color:var(--mut);font-size:10px;flex:none;text-align:center}
.badge{font-size:10px;font-weight:600;padding:1px 5px;border-radius:4px;color:#fff;flex:none;min-width:34px;text-align:center}
.cnt-n{color:var(--mut);font-size:12px}.more{color:var(--mut);font-size:12px;padding:2px 24px}
footer{padding:5px 14px;font-size:12px;color:var(--mut);background:var(--panel);border-top:1px solid var(--line);display:flex;gap:16px;flex-wrap:wrap}
h2{font-size:16px;margin:0 0 4px;word-break:break-all}.path{color:var(--mut);font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}
table{border-collapse:collapse;margin:12px 0;width:100%}td{border-bottom:1px solid var(--line);padding:5px 8px;vertical-align:top}
td.k{color:var(--mut);width:190px;white-space:nowrap}td.v{font-family:ui-monospace,Menlo,monospace;font-size:12.5px;word-break:break-all}
pre{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;font-size:12px}
h3{font-size:13px;margin:18px 0 6px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.latest{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--cnt);border-radius:8px;padding:10px 14px;margin:12px 0}
.latest .lbl{color:var(--mut);font-size:12px}.latest .val{font:600 22px/1.3 ui-monospace,Menlo,monospace;word-break:break-all}
table.tele th{text-align:left;font-size:12px;color:var(--mut);font-weight:600;padding:5px 8px;border-bottom:1px solid var(--line)}
td.strong{font-weight:600}td.link{color:var(--acc);cursor:pointer}
.chartbox{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px;margin:8px 0}
svg.chart{width:100%;height:auto;display:block}svg .grid{stroke:var(--line)}svg .ax{fill:var(--mut);font-size:11px}
.legend{display:flex;gap:14px;font-size:12px;font-weight:600;padding:2px 8px}
.btns{display:flex;gap:6px;flex-wrap:wrap;margin:10px 0}.err{color:var(--err)}.empty{color:var(--mut);padding:40px 10px;text-align:center}
@media (max-width:760px){main{flex-direction:column}#tree{width:100%;max-height:45vh;border-right:0;border-bottom:1px solid var(--line)}input#cse{width:100%}}
</style></head><body>
<header>
  <h1>Mobius Resource Browser</h1>
  <input id="cse" title="CSEBase URL" placeholder="http://localhost:7579/Mobius">
  <input id="origin" title="X-M2M-Origin" placeholder="Origin">
  <input id="lim" type="number" min="10" title="Discovery limit (lim)">
  <button class="primary" id="go">Load</button>
  <input id="filter" placeholder="Filter by name…">
  <label class="chk"><input type="checkbox" id="showcin"> Show CIN</label>
  <select id="auto" title="Auto-refresh"><option value="0">Auto-refresh: off</option><option value="5">every 5 s</option><option value="10">every 10 s</option><option value="30">every 30 s</option></select>
  <button id="expand">Expand all</button><button id="collapse">Collapse</button>
</header>
<main><div id="tree"><div class="empty">Loading…</div></div>
<div id="detail"><div class="empty">Select a resource to view its attributes.</div></div></main>
<footer><span id="stat">–</span><span id="counts"></span><span id="when"></span></footer>
<script>
const TY={1:['ACP','acp'],2:['AE','ae'],3:['CNT','cnt'],4:['CIN','cin'],5:['CSE','cb'],9:['GRP','grp'],13:['MGO','other'],14:['NOD','other'],
16:['CSR','csr'],23:['SUB','sub'],28:['FCNT','cnt'],29:['TS','cnt'],30:['TSI','cin']};
const ATTR={rn:'resourceName',ri:'resourceID',pi:'parentID',ty:'resourceType',ct:'creationTime',lt:'lastModifiedTime',et:'expirationTime',
lbl:'labels',acpi:'accessControlPolicyIDs',api:'App-ID',aei:'AE-ID',rr:'requestReachability',poa:'pointOfAccess',srv:'supportedReleaseVersions',
csi:'CSE-ID',cst:'cseType',cni:'currentNrOfInstances',cbs:'currentByteSize',mni:'maxNrOfInstances',mbs:'maxByteSize',mia:'maxInstanceAge',
st:'stateTag',cnf:'contentInfo',cs:'contentSize',con:'content',nu:'notificationURI',enc:'eventNotificationCriteria',nct:'notificationContentType',
pv:'privileges',pvs:'selfPrivileges',mid:'memberIDs',mt:'memberType',cnm:'currentNrOfMembers',mnm:'maxNrOfMembers',cr:'creator'};
const $=id=>document.getElementById(id);
const S={nodes:new Map(),roots:[],exp:new Set(),sel:null,timer:null,cfg:{}};
const CIN_CAP=200;

function q(o){return new URLSearchParams(o).toString()}
function params(){return {cse:$('cse').value.trim(),origin:$('origin').value.trim()||'SBrowser',lim:$('lim').value||2000}}
function fmtTime(t){const m=/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)/.exec(t||'');return m?`${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}:${m[6]}`:t}
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
function badge(ty){const t=TY[ty]||['RES','other'];const b=el('span','badge',t[0]);b.style.background=`var(--${t[1]})`;return b}

function getNode(path){
  if(S.nodes.has(path))return S.nodes.get(path);
  const parts=path.split('/');const n={path,name:parts[parts.length-1],ty:null,kids:[]};
  S.nodes.set(path,n);
  if(parts.length>1){getNode(parts.slice(0,-1).join('/')).kids.push(n)}else S.roots.push(n);
  return n;
}
function build(j){
  S.nodes=new Map();S.roots=[];
  const root=getNode(j.root);root.ty=5;
  for(const x of j.nodes){const n=getNode(x.path);if(x.ty)n.ty=x.ty}
  const order={5:0,16:1,1:2,2:3,9:4,3:5,28:5,29:5,23:6,4:9,30:9};
  for(const n of S.nodes.values())n.kids.sort((a,b)=>((order[a.ty]??7)-(order[b.ty]??7))||a.name.localeCompare(b.name,undefined,{numeric:true}));
  if(!S.exp.size){S.exp.add(j.root);for(const k of root.kids)S.exp.add(k.path)}
  const c={};for(const n of S.nodes.values()){const t=(TY[n.ty]||['other'])[0];c[t]=(c[t]||0)+1}
  $('counts').textContent=Object.entries(c).map(([k,v])=>`${k}: ${v}`).join('  ·  ');
  $('stat').textContent=`${j.count} resources discovered in ${j.ms} ms`+(j.truncated?' — limit reached, increase lim':'');
  $('stat').className=j.truncated?'err':'';
  $('when').textContent='Updated '+new Date().toLocaleTimeString();
}

function visibleSet(){
  const f=$('filter').value.trim().toLowerCase();if(!f)return null;
  const vis=new Set();
  for(const n of S.nodes.values())if(n.name.toLowerCase().includes(f)){
    const p=n.path.split('/');for(let i=1;i<=p.length;i++)vis.add(p.slice(0,i).join('/'));
  }
  return vis;
}
function render(){
  const box=$('tree');const top=box.scrollTop;box.innerHTML='';
  const vis=visibleSet();const showCin=$('showcin').checked;
  const ul=el('ul');for(const r of S.roots)renderNode(r,ul,vis,showCin);
  box.appendChild(ul);box.scrollTop=top;
  if(!S.roots.length)box.innerHTML='<div class="empty">No resources found.</div>';
}
function renderNode(n,parent,vis,showCin){
  if(vis&&!vis.has(n.path))return;
  const li=el('li');const row=el('div','row'+(S.sel===n.path?' sel':''));
  const cins=n.kids.filter(k=>k.ty===4||k.ty===30);
  const kids=showCin?n.kids:n.kids.filter(k=>k.ty!==4&&k.ty!==30);
  const open=vis?true:S.exp.has(n.path);
  row.appendChild(el('span','caret',kids.length?(open?'▾':'▸'):''));
  row.appendChild(badge(n.ty));row.appendChild(el('span','',n.name));
  if(cins.length)row.appendChild(el('span','cnt-n',`(${cins.length} cin)`));
  else if(kids.length&&!open)row.appendChild(el('span','cnt-n',`(${kids.length})`));
  row.onclick=e=>{
    if(e.target.classList.contains('caret')){toggle(n.path);return}
    if(S.sel===n.path){toggle(n.path);return}
    S.exp.add(n.path);select(n.path)};
  li.appendChild(row);
  if(open&&kids.length){
    const ul=el('ul');let shown=kids,extra=0;
    if(showCin&&cins.length>CIN_CAP){const non=kids.filter(k=>k.ty!==4&&k.ty!==30);shown=non.concat(cins.slice(-CIN_CAP));extra=cins.length-CIN_CAP}
    if(extra)ul.appendChild(el('li','more',`… ${extra} older contentInstances hidden`));
    for(const k of shown)renderNode(k,ul,vis,showCin);
    li.appendChild(ul);
  }
  parent.appendChild(li);
}
function toggle(p){S.exp.has(p)?S.exp.delete(p):S.exp.add(p);render()}

async function loadTree(silent){
  const p=params();
  if(!silent)$('stat').textContent='Discovering…';
  try{
    const j=await (await fetch('/api/tree?'+q(p))).json();
    if(j.error){showTreeError(j);return}
    build(j);render();
  }catch(e){showTreeError({error:String(e)})}
}
function showTreeError(j){
  const box=$('tree');box.innerHTML='';const d=el('div','empty');
  d.appendChild(el('div','err',j.error||'Error'));
  if(j.body)d.appendChild(el('pre','',j.body));
  d.appendChild(el('div','',j.status===599?'Is Mobius running and is the CSEBase URL correct?':'Check the CSEBase URL and the Origin (ACP may deny this originator).'));
  box.appendChild(d);$('stat').textContent='Error';
}

async function select(path,sub,silent){
  S.sel=path;S.sub=sub;render();
  const target=sub?path+'/'+sub:path;
  const d=$('detail');if(!sub&&!silent)d.innerHTML='<div class="empty">Loading…</div>';
  let r;try{r=await (await fetch('/api/res?'+q({...params(),path:target}))).json()}catch(e){d.innerHTML='';d.appendChild(el('div','err',String(e)));return}
  if(S.sel!==path)return;
  showDetail(path,target,r);
}
function showDetail(path,target,r){
  const d=$('detail');d.innerHTML='';
  const n=S.nodes.get(path)||{name:path,ty:null};
  let key=null,obj=null;
  if(r.data&&typeof r.data==='object'){key=Object.keys(r.data)[0];obj=r.data[key]}
  const ty=obj&&obj.ty!=null?obj.ty:n.ty;
  const h=el('h2');h.appendChild(badge(ty));h.appendChild(document.createTextNode(' '+(obj&&obj.rn||n.name)));d.appendChild(h);
  d.appendChild(el('div','path',target));
  const st=el('div',r.status>=300?'err':'',`HTTP ${r.status}${r.rsc?'  ·  RSC '+r.rsc:''}${key?'  ·  '+key:''}`);st.style.marginTop='6px';d.appendChild(st);
  const b=el('div','btns');
  const add=(t,f)=>{const x=el('button','',t);x.onclick=f;b.appendChild(x)};
  add('Refresh',()=>select(path,target!==path?target.slice(path.length+1):undefined));
  if(ty===3||ty===28||ty===29){add('Latest (/la)',()=>select(path,'la'));add('Oldest (/ol)',()=>select(path,'ol'))}
  if(target!==path)add('Back to resource',()=>select(path));
  add('Copy URL',()=>navigator.clipboard&&navigator.clipboard.writeText(r.url));
  add('Copy curl',()=>navigator.clipboard&&navigator.clipboard.writeText(curl(r.url)));
  d.appendChild(b);
  if((ty===3||ty===28||ty===29)&&target===path){
    const wrap=el('div');wrap.id='telemetry';d.appendChild(wrap);loadTelemetry(path,wrap);
  }
  if(obj&&typeof obj==='object'){
    if(obj.con!==undefined){
      const v=el('div','latest');v.appendChild(el('div','lbl','Value (con)'));
      v.appendChild(el('div','val',typeof obj.con==='object'?JSON.stringify(obj.con):String(obj.con)));
      if(obj.ct)v.appendChild(el('div','lbl','sent at '+fmtTime(obj.ct)));d.appendChild(v);
    }
    d.appendChild(el('h3','','Attributes'));
    const t=el('table');
    for(const [k,v] of Object.entries(obj)){
      const tr=el('tr');const kd=el('td','k');kd.textContent=ATTR[k]?`${k}  (${ATTR[k]})`:k;
      let val=v;if(['ct','lt','et'].includes(k))val=fmtTime(v);
      else if(k==='ty')val=`${v}  (${(TY[v]||['?'])[0]})`;
      else if(typeof v==='object')val=JSON.stringify(v,null,1);
      tr.appendChild(kd);tr.appendChild(el('td','v',String(val)));t.appendChild(tr);
    }
    d.appendChild(t);
  }
  const det=el('details');det.appendChild(el('summary','','Raw response'));
  det.appendChild(el('pre','',r.data?JSON.stringify(r.data,null,2):(r.raw||'')));d.appendChild(det);
  const c=el('details');c.appendChild(el('summary','','Equivalent curl request'));c.appendChild(el('pre','',curl(r.url)));d.appendChild(c);
}
const TELE_N=20;
function numOf(c){
  if(typeof c==='number')return c;
  if(typeof c==='string'&&c.trim()!==''&&!isNaN(+c))return +c;
  return null;
}
function numericFields(items){
  // For JSON content like {"temp":25.3,"hum":60}, find keys that are numeric in every item
  const objs=items.map(i=>{let c=i.con;if(typeof c==='string'){try{c=JSON.parse(c)}catch(e){}}return c});
  if(!objs.length||objs.some(o=>!o||typeof o!=='object'||Array.isArray(o)))return null;
  const keys=Object.keys(objs[0]).filter(k=>objs.every(o=>numOf(o[k])!==null));
  return keys.length?{objs,keys}:null;
}
async function loadTelemetry(path,wrap){
  const n=S.nodes.get(path);if(!n)return;
  const cins=n.kids.filter(k=>k.ty===4||k.ty===30);
  wrap.appendChild(el('h3','',`Sensor values (latest ${Math.min(TELE_N,cins.length)} of ${cins.length} contentInstances)`));
  if(!cins.length){wrap.appendChild(el('div','cnt-n','No contentInstances yet — the AE has not sent any data to this container.'));return}
  const paths=cins.slice(-TELE_N).map(c=>c.path);
  let j;try{j=await (await fetch('/api/many?'+q({...params(),paths:JSON.stringify(paths)}))).json()}catch(e){wrap.appendChild(el('div','err',String(e)));return}
  if(S.sel!==path||!document.body.contains(wrap))return;
  const items=j.items.filter(i=>i.status<300).sort((a,b)=>String(a.ct).localeCompare(String(b.ct)));
  // chart
  let series=null;
  if(items.length>1&&items.every(i=>numOf(i.con)!==null))series=[{name:'con',vals:items.map(i=>numOf(i.con))}];
  else{const nf=numericFields(items);if(nf)series=nf.keys.slice(0,4).map(k=>({name:k,vals:nf.objs.map(o=>numOf(o[k]))}))}
  if(series&&items.length>1)wrap.appendChild(chart(series,items.map(i=>fmtTime(i.ct))));
  // table (newest first)
  const t=el('table','tele');const hr=el('tr');['Time (ct)','Value (con)','CIN name'].forEach(h=>hr.appendChild(el('th','',h)));t.appendChild(hr);
  for(const i of items.slice().reverse()){
    const tr=el('tr');tr.appendChild(el('td','v',fmtTime(i.ct)||'–'));
    tr.appendChild(el('td','v strong',typeof i.con==='object'?JSON.stringify(i.con):String(i.con)));
    const a=el('td','v link',i.rn||i.path.split('/').pop());a.onclick=()=>{S.exp.add(path);$('showcin').checked=true;select(i.path)};tr.appendChild(a);
    t.appendChild(tr);
  }
  wrap.appendChild(t);
}
function chart(series,labels){
  const W=640,H=180,P={l:44,r:12,t:12,b:26};const ns='http://www.w3.org/2000/svg';
  const all=series.flatMap(s=>s.vals);let lo=Math.min(...all),hi=Math.max(...all);if(lo===hi){lo-=1;hi+=1}
  const pad=(hi-lo)*0.08;lo-=pad;hi+=pad;const N=labels.length;
  const x=i=>P.l+(W-P.l-P.r)*(N===1?0.5:i/(N-1)),y=v=>P.t+(H-P.t-P.b)*(1-(v-lo)/(hi-lo));
  const svg=document.createElementNS(ns,'svg');svg.setAttribute('viewBox',`0 0 ${W} ${H}`);svg.setAttribute('class','chart');
  const mk=(tag,attrs,txt)=>{const e=document.createElementNS(ns,tag);for(const k in attrs)e.setAttribute(k,attrs[k]);if(txt!=null)e.textContent=txt;svg.appendChild(e);return e};
  for(let g=0;g<=4;g++){const v=lo+(hi-lo)*g/4,yy=y(v);mk('line',{x1:P.l,x2:W-P.r,y1:yy,y2:yy,class:'grid'});mk('text',{x:P.l-6,y:yy+4,'text-anchor':'end',class:'ax'},+v.toFixed(2))}
  mk('text',{x:P.l,y:H-6,class:'ax'},labels[0].slice(11));mk('text',{x:W-P.r,y:H-6,'text-anchor':'end',class:'ax'},labels[N-1].slice(11));
  const cols=['var(--ae)','var(--cnt)','var(--sub)','var(--grp)'];
  series.forEach((s,si)=>{
    mk('polyline',{points:s.vals.map((v,i)=>`${x(i)},${y(v)}`).join(' '),fill:'none',stroke:cols[si],'stroke-width':2,'stroke-linejoin':'round'});
    s.vals.forEach((v,i)=>{const c=mk('circle',{cx:x(i),cy:y(v),r:3,fill:cols[si]});const t=document.createElementNS(ns,'title');t.textContent=`${s.name}: ${v}  @ ${labels[i]}`;c.appendChild(t)});
  });
  const box=el('div','chartbox');box.appendChild(svg);
  if(series.length>1||series[0].name!=='con'){const lg=el('div','legend');series.forEach((s,si)=>{const sp=el('span','',s.name);sp.style.color=cols[si];lg.appendChild(sp)});box.appendChild(lg)}
  return box;
}
function curl(url){const o=params().origin;return `curl -s '${url}' \\\n  -H 'Accept: application/json' \\\n  -H 'X-M2M-RI: req-001' \\\n  -H 'X-M2M-Origin: ${o}'`}

function setAuto(){clearInterval(S.timer);const s=+$('auto').value;
  if(s)S.timer=setInterval(async()=>{await loadTree(true);if(S.sel)select(S.sel,S.sub,true)},s*1000)}
$('go').onclick=()=>{S.exp.clear();loadTree()};
$('cse').onkeydown=$('origin').onkeydown=e=>{if(e.key==='Enter'){S.exp.clear();loadTree()}};
$('filter').oninput=render;$('showcin').onchange=render;$('auto').onchange=setAuto;
$('expand').onclick=()=>{for(const n of S.nodes.values())S.exp.add(n.path);render()};
$('collapse').onclick=()=>{S.exp.clear();for(const r of S.roots)S.exp.add(r.path);render()};
(async()=>{const c=await (await fetch('/api/config')).json();$('cse').value=c.cse;$('origin').value=c.origin;$('lim').value=c.lim;loadTree()})();
</script></body></html>
"""


def main():
    global ARGS, CTX
    ap = argparse.ArgumentParser(description="Web UI to browse a Mobius (oneM2M) resource tree")
    ap.add_argument("--cse", default="https://10.32.212.186:7579/Mobius",
                     help="CSEBase URL (default %(default)s) -- must be https:// and the real IP, "
                          "since mTLS is enforced and 'localhost' is not in the server cert's SAN")
    ap.add_argument("--origin", default="SBrowser", help="X-M2M-Origin to use (default %(default)s)")
    ap.add_argument("--lim", type=int, default=2000, help="discovery result limit (default %(default)s)")
    ap.add_argument("--port", type=int, default=8088, help="local UI port (default %(default)s)")
    ap.add_argument("--no-open", action="store_true", help="do not open the browser automatically")
    ap.add_argument("--cafile", default="/home/kali/wifi-defense-certs/ca.crt",
                     help="CA cert to trust for Mobius's server cert (default %(default)s)")
    ap.add_argument("--certfile", default="/home/kali/wifi-defense-certs/esp32-node-01.crt",
                     help="client cert to present for mTLS (default %(default)s)")
    ap.add_argument("--keyfile", default="/home/kali/wifi-defense-certs/esp32-node-01.key",
                     help="client key matching --certfile (default: same basename as --certfile with .key)")
    ARGS = ap.parse_args()
    CTX = build_ssl_context(ARGS.cafile, ARGS.certfile, ARGS.keyfile)
    srv = ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler)  # local only
    url = f"http://localhost:{ARGS.port}"
    print(f"Mobius Resource Browser running at {url}  (CSE: {ARGS.cse})  -- Ctrl+C to stop")
    if not ARGS.no_open:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
