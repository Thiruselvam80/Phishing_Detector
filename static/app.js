'use strict';
const $ = s => document.querySelector(s);
const all = s => [...document.querySelectorAll(s)];
const token = $('meta[name="mailwatch"]').content;
const icon = name => '<svg class="icon" aria-hidden="true"><use href="#' + name + '"/></svg>';
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
const date = iso => new Date(iso).toLocaleString([], {month:'short', day:'numeric', hour:'2-digit', minute:'2-digit'});
const list = items => '<ul>' + items.map(i => '<li>'+esc(i)+'</li>').join('') + '</ul>';
const dialog = $('#dialog');
let state, tab, kind, shown=[], lastID, toastTimer, busy=false;
let alerts = localStorage.getItem('alerts') === 'yes';
$('#notify').classList.toggle('on', alerts);
function toast(message) {
  const el = $('#toast');
  (dialog.open ? dialog : document.body).append(el);
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.hidden = true, 4800);
}
function modal(title, html) {
  $('#dialogTitle').textContent = title;
  $('#body').innerHTML = html;
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}
$('#closeDialog').onclick = () => dialog.close();
dialog.addEventListener('close', () => { $('#toast').hidden=true; document.body.append($('#toast')); });
async function api(path, body, download=false) {
  const options = {headers:{'X-Mailwatch':token}};
  if (body !== undefined) {
    options.method='POST';
    if (body instanceof FormData) options.body=body;
    else { options.headers['Content-Type']='application/json'; options.body=JSON.stringify(body); }
  }
  const res = await fetch(path, options);
  if (!res.ok) {
    const problem = await res.json().catch(()=>({}));
    throw Error(res.status===403 ? 'Session changed. Refresh this page.' : problem.error || 'Request failed.');
  }
  return download ? res.blob() : res.json();
}
const fail = e => toast(e.message);
function choose(value) {
  kind=value;
  all('[data-kind]').forEach(b=>{
    b.classList.toggle('active',b.dataset.kind===kind);
    b.setAttribute('aria-pressed', b.dataset.kind===kind);
  });
  $('#message').hidden=kind!=='email';
  $('#urlInput').hidden=kind!=='url';
  $('#upload').hidden=kind!=='file';
  $('#example').hidden=kind==='file';
  $('#submit span').textContent=({email:'Scan email', url:'Scan URL', file:'Scan file'})[kind];
}
all('[data-kind]').forEach(b=>b.onclick=()=>choose(b.dataset.kind));
choose('email');
$('#example').onclick=()=>{
  if (kind==='email') $('#message').value='From: Example Support <support@example.org>\nReply-To: alerts@other.test\nSubject: Account verification required\n\nUrgent! Your account will be suspended. Click here to verify your identity now.\nhttps://secure-login-verify.example.test/update';
  else $('#urlInput').value='https://secure-login-verify.example.test/update';
};
$('#fileInput').onchange=e=>$('#filename').textContent=e.target.files[0]?.name||'Choose a message';
$('#external').onchange=e=>{
  $('#disclose').hidden=!e.target.checked;
  $('#privacy').textContent=e.target.checked?'URL sharing enabled':'Local analysis';
};
$('#scanForm').onsubmit=async e=>{
  e.preventDefault();
  const data = new FormData();
  data.set('type',kind);
  data.set('external',$('#external').checked);
  if(kind==='file'){
    const file=$('#fileInput').files[0];
    if (!file || file.size>8388608) return toast('Select an .eml up to 8 MiB.');
    data.set('file',file);
  } else data.set('value',$(kind==='email'?'#message':'#urlInput').value);
  $('#submit').disabled=true;
  $('#submit span').textContent='Scanning…';
  try{
    const item=await api('/scan',data);
    $('#external').checked=false;
    $('#external').dispatchEvent(new Event('change'));
    report(item);
    await refresh();
  }catch(err){fail(err);}
  finally{$('#submit').disabled=false;choose(kind);}
};
function report(r) {
  const path='/api/report/'+r.id;
  let html='<div class="card"><div class="row"><span class="pill '+esc(r.risk)+'">'+esc(r.risk)+' risk</span><span class="score">'+r.score+' / 100</span></div><h3>'+esc(r.title)+'</h3><small>'+esc([r.source,r.sender,date(r.created)].filter(Boolean).join(' · '))+'</small><p>'+esc(r.advice)+'</p></div>';
  html+='<h3>Evidence</h3>'+(r.details.length?list(r.details):'<p>No explicit rule matched. Review the model scores below.</p>');
  if(r.auth){
    html+='<p>Email NLP score · '+(r.ml===null?'No matching vocabulary':r.ml+'/100')+'</p>';
    if(r.terms.length) html+='<small>Influential terms · '+esc(r.terms.join(', '))+'</small>';
    html+='<h3>Sender authentication</h3><p>'+esc(Object.entries(r.auth).map(([k,v])=>k+' '+v).join(' · '))+'</p><small>'+esc(r.auth_source)+' · Reported results only. Headers can be forged.</small>';
    if(r.attachments.length) html+='<h3>Attachments</h3>'+list(r.attachments.map(a=>a.extension+' · '+a.mime+' · '+a.size+' bytes · '+a.flag))+'<small>File type and signature checks only. Contents may still be harmful.</small>';
  }
  if(r.links?.length) html+='<h3>Link analysis</h3>'+r.links.map(l=>'<div class="card"><b>'+esc(l.host)+'</b> · '+l.score+'/100<p>Random Forest score · '+l.ml+'/100</p><small>'+esc(l.explanation.join(' · '))+'</small>'+(l.indicators.length?list(l.indicators):'')+'<small>'+esc(Object.entries(l.reputation).map(([name,v])=>name+' — '+v).join(' · ')||'No external check')+'</small></div>').join('');
  html+='<p>'+esc(r.model_source)+'</p><small>Scores are risk signals, not calibrated probabilities.</small>';
  html+='<div class="row"><label for="review">Review status</label><select id="review">'+['Open','Investigating','Confirmed','False positive','Resolved'].map(s=>'<option '+(s===r.review?'selected':'')+'>'+s+'</option>').join('')+'</select></div><div class="row"><button id="save" class="plain">Download JSON</button><button class="primary" id="reviewBtn">Save review</button></div>';
  modal('Scan report #'+r.id,html);
  $('#reviewBtn').onclick=async()=>{
    try{await api(path+'/review',{status:$('#review').value});dialog.close();toast('Review saved.');await refresh(true);}catch(e){fail(e);}
  };
  $('#save').onclick=async()=>{
    try{
      const link=document.createElement('a');
      link.href=URL.createObjectURL(await api(path+'?download=1',undefined,true));
      link.download='mailwatch-'+r.id+'.json';
      link.click(); setTimeout(()=>URL.revokeObjectURL(link.href),3000);
    }catch(e){fail(e);}
  };
}
function records(rows) {
  $('#rows').innerHTML=rows.length?'<div class="tablehead"><span>Message or domain</span><span>Source</span><span>Risk</span><span>Scanned</span></div>'+rows.map(r=>'<button class="record" data-id="'+r.id+'"><span class="item">'+icon(r.type==='url'?'link':'mail')+'<span>'+esc(r.title)+'</span></span><span>'+esc(r.source)+(r.review==='Open'?'':' · '+esc(r.review))+'</span><span class="pill '+esc(r.risk)+'">'+esc(r.risk)+' · '+r.score+'</span><time>'+date(r.created)+'</time>'+icon('arrow')+'</button>').join(''):
    '<div class="empty">'+icon('scan')+'<b>'+(tab==='history'?'No matching scans':'No scans yet')+'</b><p>'+(tab==='history'?'Try another filter.':'Your manual and automatic scans will appear here.')+'</p></div>';
  all('[data-id]').forEach(b=>b.onclick=()=>api('/api/report/'+b.dataset.id).then(report).catch(fail));
}
async function historyPage(append=false) {
  const view=$('#view').value;
  const data=await api('/history?view='+view+'&before='+(append?shown.at(-1)?.id||0:0));
  if(tab!=='history'||view!==$('#view').value)return;
  shown=append?[...shown,...data]:data;
  $('#more').hidden=data.length<50;
  records(shown);
}
$('#view').onchange=()=>historyPage().catch(fail);
$('#more').onclick=()=>historyPage(true).catch(fail);
$('#historyAction').onclick=()=>location.hash='overview';
all('[data-view]').forEach(b=>b.onclick=()=>{$('#view').value=b.dataset.view==='total'?'all':b.dataset.view;location.hash='history';});
$('#see').onclick=()=>{$('#view').value='all';};
$('#train').onclick=async()=>{
  $('#train').disabled=true;
  try{
    state.training=await api('/api/ml/train',{});
    renderModels();
  }catch(e){fail(e);$('#train').disabled=false;}
};
function renderModels(){
  const {models:m,stats:s}=state;
  $('#trainPanel').hidden=m.source==='Local labeled CSVs';
  $('#progress').textContent=state.training.message||'Your inbox is excluded from training.';
  $('#train').disabled=state.training.busy;
  $('#train').textContent=state.training.busy?'Training…':'Download and train';
  $('#modelInfo').innerHTML='<h2>Detection models</h2><p>'+esc(m.source)+'</p><h3>Random Forest · '+m.urls.toLocaleString()+' URLs</h3><p>Most influential features across the forest</p>'+m.importance.map(([feature,w])=>'<div class="row"><b>'+esc(feature)+'</b>'+Math.round(w*100)+'%</div><progress max="1" value="'+w+'"></progress>').join('')+'<h3>TF-IDF and logistic regression</h3><p>Trained on '+m.emails.toLocaleString()+' email examples.</p>';
  const max=Math.max(...Object.values(s.trend).map(x=>x[0]),1);
  $('#trends').innerHTML='<h2>Last seven days</h2><p>All scans and high or critical results by UTC date</p>'+Object.entries(s.trend).map(([d,[n,h]])=>'<div class="row"><b>'+d.slice(5)+'</b>'+n+' scans · '+h+' flagged</div><progress max="'+max+'" value="'+n+'"></progress>').join('');
  $('#performance').innerHTML='<h2>Validation results</h2><p>Local training with scikit-learn '+esc(m.sklearn)+'. Scores can change on new mail. Synthetic performance does not measure live accuracy.</p>'+(Object.keys(m.evaluation).length?Object.entries(m.evaluation).map(([k,v])=>'<h3>'+esc(k)+' · '+v.test+' held out</h3><p>Precision '+v.precision+' · Recall '+v.recall+' · F1 '+v.f1+'</p><small>TN '+v.confusion[0][0]+' · FP '+v.confusion[0][1]+' · FN '+v.confusion[1][0]+' · TP '+v.confusion[1][1]+'</small>').join(''):'<p>For a public dataset evaluation, stop the server and run <code>train-and-start.cmd</code> or <code>python train.py --public</code> before restarting.</p>');
}
function route(){
  tab=['history','models'].includes(location.hash.slice(1))?location.hash.slice(1):'overview';
  all('nav a').forEach(a=>a.classList.toggle('active',a.hash==='#'+tab));
  const [title,sub]=({overview:['Threat overview','Analyze suspicious messages and monitor incoming mail.'],history:['Scan history','Review messages, investigate alerts and download reports.'],models:['Model insights','Training data, detection features and recent activity.']})[tab];
  $('#title').textContent=title;
  $('#subtitle').textContent=sub;
  $('#overview').hidden=tab!=='overview';
  $('#list').hidden=tab==='models';
  $('#models').hidden=tab!=='models';
  $('#listTitle').textContent=tab==='history'?'All scans':'Recent scans';
  $('#view').hidden=tab!=='history';
  $('#see').hidden=tab!=='overview';
  $('#more').hidden=true;
  $('#historyAction').hidden=tab==='overview';
  $('#fresh').hidden=tab!=='overview';
  if(tab==='history')historyPage().catch(fail);
  else if(state && tab==='models')renderModels();
  else if(state)records(state.recent);
}
window.addEventListener('hashchange', route);
function renderStatus(m){
  const names=Object.keys(m.sources).filter(s=>s!=='Folder');
  const trouble=Object.values(m.sources).some(v=>v.state==='Retrying');
  const ready=names.length && names.every(n=>m.sources[n].state==='Monitoring');
  $('#statusDot').classList.toggle('ok',!!ready&&!trouble&&!m.paused&&m.active);
  $('#status').textContent=$('#badge').textContent=!m.active?'Offline':m.paused?'Paused':trouble?'Retrying':ready?'Monitoring':names.length?'Connecting':'Folder only';
  $('#watchTitle').textContent=m.paused?'Monitoring paused':trouble?'Connection interrupted':names.length?names.join(' + ')+' inbox':'Connect your inbox';
  $('#watchCopy').textContent=m.paused?'Resume to check for new messages.':trouble?'Open settings to check the connection. We will retry automatically.':names.length?'Checks for new mail every '+m.interval+' seconds while the server runs. Messages stay unread.':'Scan incoming mail automatically. Only the local .eml folder is being watched right now.';
  $('#connect').textContent=names.length?'Manage sources':'Connect mailbox';
  $('#pause').textContent=m.paused?'Resume':'Pause';
}
async function action(name){
  const data=await api('/api/monitor/'+name,{});
  state.monitor=data;
  renderStatus(data);
}
$('#pause').onclick=()=>action(state.monitor.paused?'resume':'pause').catch(fail);
function settings(){
  if(!state)return toast('Waiting for server.');
  const m=state.monitor;
  let html='<p>Mailwatch checks every '+m.interval+' seconds while the server is running. Close the tab to keep scanning in the background.</p>';
  for(const [k,v] of Object.entries(m.sources)){
    html+='<div class="card"><b>'+esc(k)+' · '+esc(m.paused?'Paused':v.state)+'</b><p>Last successful check · '+(v.checked?date(v.checked):'Pending')+'</p>';
    if(v.error)html+='<small>'+esc(v.error)+' · Check connectivity and permissions. Reconnect if access expired.</small>';
    if(k==='Folder')html+='<small>Save incoming .eml files here</small><code>'+esc(m.folder)+'</code>';
    if(k==='Gmail')html+='<button id="disconnect" class="text">Disconnect Gmail locally</button>';
    html+='</div>';
  }
  html+='<div class="row"><button class="plain" id="toggle">'+(m.paused?'Resume':'Pause')+' monitoring</button><button class="plain" id="check">Check now</button></div>';
  html+='<h3>Gmail · Read-only</h3><p>Enable the Gmail API in Google Cloud, add yourself as a test user and create a Desktop OAuth client. Select its downloaded JSON here. Google will ask for access. The app stores an access grant on this computer and scans new arrivals.</p><input class="field" aria-label="Desktop OAuth client JSON" type="file" accept=".json" id="client"><button id="google" class="primary">'+(m.sources.Gmail?'Reconnect':'Connect')+' Gmail</button><h3>IMAP · Alternative setup</h3><p>On Windows, stop the server and run <code>connect-imap.cmd</code>. Enter your provider’s TLS server, email address and app password in the terminal. Use one connection per mailbox.</p><p>Reports include subjects and sender domains. Automatic scans never submit URLs to third parties.</p>';
  modal('Mailbox settings',html);
  $('#toggle').onclick=()=>action(m.paused?'resume':'pause').then(settings).catch(fail);
  $('#check').disabled=m.paused;
  $('#check').onclick=()=>action('check').then(()=>{dialog.close();toast('Inbox check requested.');}).catch(fail);
  if($('#disconnect'))$('#disconnect').onclick=()=>action('disconnect').then(settings).catch(fail);
  $('#google').onclick=async()=>{
    const data=new FormData(), file=$('#client').files[0];
    if(file)data.set('client',file);
    try{const r=await api('/api/gmail/connect',data);location.assign(r.url);}catch(e){fail(e);}
  };
}
$('#settings').onclick=$('#connect').onclick=settings;
$('#notify').onclick=async()=>{
  if(!('Notification' in window))return toast('Browser notifications unavailable. Alerts still appear in history.');
  if(!alerts && await Notification.requestPermission()!=='granted')return toast('Allow browser notifications to receive alerts.');
  alerts=!alerts;
  localStorage.setItem('alerts',alerts?'yes':'no');
  $('#notify').classList.toggle('on',alerts);
  toast(alerts?'High-risk browser alerts on while this tab is open.':'Browser alerts off.');
};
async function refresh(force=false){
  if(busy)return;
  busy=true;
  try{
    state=await api('/api/overview');
    for(const key of ['total','email','url','alerts'])$('#'+key).textContent=state.stats[key].toLocaleString();
    $('#fresh').textContent='Updated '+new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'});
    $('#modelName').textContent=state.models.source;
    renderStatus(state.monitor);
    const newest=state.recent[0]?.id||0;
    const hits=state.recent.filter(r=>r.id>lastID&&r.score>=60&&!['Manual','Upload'].includes(r.source));
    if(hits.length){
      toast('High-risk incoming mail detected. Check open alerts.');
      if(alerts&&'Notification' in window&&Notification.permission==='granted'){
        try{new Notification('Mailwatch · Incoming mail alert',{body:'High-risk mail detected. Review your dashboard.',tag:'mailwatch'});}catch{}
      }
    }
    if(tab==='overview')records(state.recent);
    if(tab==='history' && (force||newest!==lastID))await historyPage();
    if(tab==='models')renderModels();
    lastID=newest;
  }catch(e){
    $('#status').textContent='Offline';
    $('#statusDot').classList.remove('ok');
    $('#badge').textContent='Offline';
    $('#watchTitle').textContent='Server unavailable';
    $('#watchCopy').textContent='Restart Mailwatch and refresh the page.';
    $('#fresh').textContent='Unable to refresh';
  }finally{busy=false;}
}
const result=new URLSearchParams(location.search).get('gmail');
if(result){toast(result==='connected'?'Gmail connected. Starting the monitor.':'Connection failed. Check the desktop client and Google consent settings.');history.replaceState(null,'','/');}
route();
refresh();
setInterval(refresh,5000);
