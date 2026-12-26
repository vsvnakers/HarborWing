"use strict";
const $=id=>document.getElementById(id);
const browserMode=!!window.browserPanel;
const host=window.browserPanel||window.chrome?.webview;
const send=(cmd,data={})=>host?.postMessage(JSON.stringify({cmd,...data}));
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const nav={home:'概览',nodes:'代理节点',subs:'订阅管理',connections:'流量与进程',rules:'分流规则',logs:'运行日志',settings:'设置'};
const modes={follow:['跟随系统','自动读取当前系统代理与例外列表','change'],local:['本地代理','仅为手动指定本机端口的应用转发','nodes'],system:['系统代理','修改当前用户的系统代理，停止时恢复','pc'],tun:['TUN 模式','接管 IPv4 路由和常规 DNS，需要管理员权限','shield']};
const actions={DIRECT:'直连',BLOCK:'拦截',PROXY:'代理'};
let state={running:false,nodes:[],sources:[],mode:'follow',theme:'auto',delays:{},default:'DIRECT',port:0,started:0};
let frozen=null;
let data={count:0,up:0,down:0,rows:[]},history=[],logs=[],page='home',pause=false,tray=false;
let toastTimer,oldSample,previousStart,ruleDirty=false,settingsDirty=false;
const dark=matchMedia('(prefers-color-scheme:dark)');
const btn=(cmd,txt,cls='',i='')=>'<button data-do="'+cmd+'" data-i="'+i+'" class="'+cls+'">'+txt+'</button>';
const pageLink=k=>'<button title="'+nav[k]+'" data-page="'+k+'">'+icon(k)+nav[k]+'</button>';
const empty=(glyph,title,note,extra='')=>'<div class="empty"><i>'+icon(glyph,26)+'</i><strong>'+title+'</strong><p>'+note+'</p>'+extra+'</div>';
const display=(n,rate=false)=>{
 let unit=0;
 while(n>=1024&&unit<4){n/=1024;unit++}
 return [unit?n.toFixed(1):Math.round(n),['B','KiB','MiB','GiB','TiB'][unit]+(rate?'/s':'')];
};
const fmt=(n,r=false)=>display(n,r).join(' ');
const duration=t=>[Math.floor(t/3600),Math.floor(t/60)%60,Math.floor(t%60)].map(v=>String(v).padStart(2,'0')).join(':');
function clock(){$('clock').textContent=state.running?duration(Math.max(0,Date.now()/1000-state.started)):'未连接'}
function init(){
 $('nav').innerHTML='<small>工作台</small>'+['home','nodes','subs'].map(pageLink).join('')+'<small>网络管理</small>'+['connections','rules','logs'].map(pageLink).join('');
 $('settingsLink').innerHTML=icon('settings')+'设置';
 $('settingsLink').title='设置';
 $('guide').innerHTML=icon('book')+'原理实验室';$('guide').title='原理实验室';
 $('power').innerHTML=icon('power',30);
 $('waves').innerHTML=Array.from({length:26},(_,i)=>'<path d="M -10 '+(235+i*4)+' C 140 '+(146+i*3)+' 218 '+(322-i*6)+' 365 '+(139+i*4)+' S 557 '+(25-i*6)+' 630 '+(44+i*6)+'" fill="none" stroke="white" stroke-width="1.1" opacity="'+(.08+i*.003)+'"/>').join('');
 for(const field of ['port','target','automatic','auto'])$(field).oninput=()=>settingsDirty=true;
 $('raw').oninput=()=>{ruleDirty=true;$('matched').textContent='';drawRules()};
 $('default').onchange=()=>{ruleDirty=true;$('matched').textContent=''};
 $('pattern').oninput=()=>$('matched').textContent='';
 $('query').oninput=$('sort').onchange=drawNodes;
 $('filter').oninput=$('group').onchange=drawConnections;
 $('theme').onchange=()=>changeTheme($('theme').value);
 $('file').onchange=async()=>{
    const file=$('file').files[0];if(!file)return;
    if(file.size>1048576)return toast('文件不得超过 1 MiB',true);
    $('text').value=await file.text();$('filename').textContent=file.name;
 };
 $('plot').onmousemove=e=>{
    if(!history.length)return;
    const r=$('plot').getBoundingClientRect(),x=Math.max(0,Math.min(1,(e.clientX-r.left-52)/(r.width-61)));
    const t=history.at(-1).at-60*(1-x);
    const h=history.reduce((p,q)=>Math.abs(p.at-t)<Math.abs(q.at-t)?p:q);
    $('hover').hidden=false;
    $('hover').style.left=Math.min(r.width-152,Math.max(5,e.clientX-r.left))+'px';
    $('hover').textContent='↑ '+fmt(h.up,true)+'   ↓ '+fmt(h.down,true);
 };
 $('plot').onmouseleave=()=>$('hover').hidden=true;
 window.addEventListener('resize',plot);
 dark.onchange=paintTheme;
 document.addEventListener('keydown',e=>{if(e.ctrlKey&&e.key==='f'&&!$('modal').open){e.preventDefault();if(page!=='connections')go('nodes');$(page==='nodes'?'query':'filter').focus()}});
 go('home');paintTheme();setInterval(clock,1000);
}
function go(next){
 if(!nav[next])return;
 page=next;$('title').textContent=nav[page];
 document.querySelectorAll('section').forEach(s=>s.hidden=s.id!==page);
 document.querySelectorAll('aside [data-page]').forEach(b=>b.classList.toggle('active',b.dataset.page===page));
 $('scroll').scrollTop=0;
 if(page==='nodes')drawNodes();
 if(page==='connections')drawConnections();
 if(page==='home')plot();
}
function paintTheme(){
 const night=state.theme==='auto'?dark.matches:state.theme==='dark';
 document.documentElement.dataset.theme=night?'dark':'light';
 $('theme').value=state.theme;
 $('tools').innerHTML='<button data-do="theme" title="切换亮暗主题">'+icon(night?'sun':'moon')+'</button><button data-do="hide" title="'+(tray?'收起到系统托盘':'最小化到任务栏')+'">'+icon('tray')+'</button>';
 $('trayInfo').innerHTML='<span>'+icon('chip',15)+(tray?'系统托盘已就绪':'使用任务栏')+'</span>';
 if(browserMode){
   $('tools').querySelector('[data-do=hide]').remove();
   $('trayInfo').textContent='本机 · '+location.port;
   $('webInfo').textContent='管理地址 '+location.origin+'。关闭标签页后服务继续运行。再次双击网页启动器可重新打开。请勿分享会话链接。';
   $('webAction').textContent='退出后台服务';
   $('systemInfo').textContent='浏览器模式 · 仅限本机访问';
 }else host?.postMessage(night?'night':'day');
}
function changeTheme(v){state.theme=v;paintTheme();send('theme',{value:v})}
function toast(message,error=false){
 clearTimeout(toastTimer);$('toast').hidden=false;$('toast').textContent=message;
 $('toast').classList.toggle('bad',error);toastTimer=setTimeout(()=>$('toast').hidden=true,3800);
}
function drawLogs(){
 const lines=logs.map(l=>'<div class="item"><time>'+esc(l.time)+'</time><span class="tag '+(l.kind==='error'?'error':'')+'">'+(l.kind==='error'?'异常':'信息')+'</span><span>'+esc(l.message)+'</span></div>');
 $('last').innerHTML=lines.slice(0,3).join('')||'<p>暂无运行记录</p>';
 $('logList').innerHTML=lines.join('')||'<p>暂无运行记录</p>';
}
function plot(){
 const w=$('plot').clientWidth,h=$('plot').clientHeight;
 if(w<100||h<50)return;
 const left=55,end=w-9,bottom=h-23,top=10;
 const max=Math.max(1024,...history.flatMap(s=>[s.down,s.up]))*1.1;
 const x=t=>end-(end-left)*t/60,y=v=>bottom-(bottom-top)*v/max;
 let output='';
 for(const v of [0,max/2,max]){
    output+='<text x="0" y="'+(y(v)+4)+'">'+fmt(v)+'</text><path d="M'+left+' '+y(v)+'H'+end+'" stroke="var(--line)" stroke-dasharray="4 4"/>';
 }
 for(const t of [60,45,30,15,0])output+='<text text-anchor="middle" x="'+x(t)+'" y="'+(h-3)+'">'+(t?'-'+t+'s':'现在')+'</text>';
 for(const [k,c] of [['down','var(--blue)'],['up','var(--aqua)']]){
    if(!history.length)continue;
    const points=history.map(s=>[x(history.at(-1).at-s.at),y(s[k])]);
    const path='M'+points.map(p=>p.join(' ')).join(' L');
    output+='<defs><linearGradient id="g'+k+'" x1="0" x2="0" y1="0" y2="1"><stop stop-color="'+c+'" stop-opacity=".22"/><stop offset="1" stop-color="'+c+'" stop-opacity=".01"/></linearGradient></defs>';
    if(points.length>1)output+='<path d="'+path+' L'+end+' '+bottom+' H'+points[0][0]+'Z" fill="url(#g'+k+')"/><path d="'+path+'" stroke="'+c+'" stroke-width="2.3" stroke-linejoin="round" fill="none"/>';
    output+='<circle cx="'+end+'" cy="'+points.at(-1)[1]+'" fill="'+c+'" r="3.5"/>';
 }
 $('plot').innerHTML='<svg viewBox="0 0 '+w+' '+h+'" role="img" aria-label="过去六十秒的上传与下载曲线">'+output+'</svg>';
}
function stats(sample){
 data=sample;
 if(oldSample&&sample.at<oldSample.at){oldSample=null;history=[]}
 const dt=oldSample?sample.at-oldSample.at:0;
 const delta=k=>dt>0?Math.max(0,(sample[k]-oldSample[k])/dt):0;
 const up=delta('up'),down=delta('down');
 history.push({at:sample.at,up,down});
 history=history.filter(h=>sample.at-h.at<=60);oldSample=sample;
 $('rates').innerHTML=[['down','下载',down],['up','上传',up]].map(([k,title,n])=>{
   const [v,u]=display(n,true);return '<div class="rate"><span>'+icon(k,15)+title+'</span><b>'+v+'</b><small>'+u+'</small></div>'
 }).join('');
 $('totals').innerHTML=[['connections','活跃连接',sample.count],['down','累计下载',fmt(sample.down)],['up','累计上传',fmt(sample.up)],['nodes','可选节点',state.nodes.length]].map(([glyph,title,n])=>'<div class="item"><i>'+icon(glyph,17)+'</i>'+title+'<b>'+n+'</b></div>').join('');
 plot();if(page==='connections'&&!pause)drawConnections();
}
function render(){
 if(state.lines===$('raw').value&&state.default===$('default').value)ruleDirty=false;
 if(state.target===$('target').value&&state.preferredPort===Number($('port').value)&&state.auto===$('auto').checked&&state.automatic===$('automatic').checked)settingsDirty=false;
 const s=state,follow=s.mode==='follow';
 const node=s.nodes[s.active];
 $('status').textContent=s.busy?'处理中':s.running?'运行中':'已停止';
 $('status').className=s.running?'green':'';
 $('power').disabled=s.busy;
 $('power').title=s.running?'停止转发':'启动转发';
 $('online').textContent=s.running?'转发已开启':'转发已关闭';
 $('home').classList.toggle('off',!s.running);
 $('active').textContent=follow?'跟随系统':s.default==='PROXY'?(node?.name||'请选择节点'):actions[s.default];
 $('route').textContent=follow?(s.upstream?'上游  ·  '+s.upstream:'启动时自动读取 Windows 代理'):modes[s.mode][0]+'   /   '+(s.health||'按规则分流');
 $('route').title=$('route').textContent;
 $('local').innerHTML=icon('copy',15)+'127.0.0.1:'+(s.port||s.preferredPort);
 $('local').disabled=!s.running;
 $('modeBtn').innerHTML=icon('change',16)+'切换入口';
 $('switches').innerHTML=[['system','系统代理','pc',s.mode==='system'&&s.running],['tun','TUN 模式','shield',s.mode==='tun'&&s.running],['automatic','智能切换','pulse',s.automatic]].map(([op,title,glyph,on])=>'<button role="switch" aria-checked="'+!!on+'" class="switch" data-do="'+op+'" '+(s.busy?'disabled':'')+'>'+icon(glyph)+title+'<i></i></button>').join('');
 $('recovery').hidden=!s.recovery;
 $('systemInfo').textContent=(s.upstream?'上游 · '+s.upstream+'   /   ':'')+(tray?'托盘已注册':'当前使用任务栏')+'   /   '+(s.health||'代理变化每 4 秒检测一次');
 if(!ruleDirty){$('raw').value=s.lines||'';$('default').value=s.default;drawRules()}
 if(!settingsDirty){$('target').value=s.target||'';$('port').value=s.preferredPort||7890;$('auto').checked=s.auto;$('automatic').checked=s.automatic}
 if(previousStart!==s.started){
    frozen=null;pause=false;$('pause').textContent='暂停刷新';oldSample=null;history=[];previousStart=s.started;
    stats({at:Date.now()/1000,up:0,down:0,rows:[],count:0});
    history=[];oldSample=null;plot();
 }
 $('sourceList').innerHTML=s.sources.map((sub,i)=>'<div class="item wrap"><span>'+esc(sub.domain)+'<br><small>'+sub.count+' 个节点 · '+new Date(sub.updated*1000).toLocaleString()+'</small></span>'+btn('source',sub.auto?'自动更新中':'已暂停','right',i)+btn('refresh','立即更新','',i)+btn('forget','移除链接','bare',i)+'</div>').join('')||'<p>暂无保存的订阅。粘贴文本导入的节点可在代理节点页管理。</p>';
 paintTheme();clock();drawNodes();drawLogs();
}
function filtered(){
 const terms=$('query').value.trim().toLowerCase().split(/\s+/);
 const list=state.nodes.map((n,i)=>({...n,i,d:state.delays[i]})).filter(n=>terms.every(q=>(n.name+' '+n.type+' '+n.server+':'+n.port).toLowerCase().includes(q)));
 if($('sort').selectedIndex===1)list.sort((a,b)=>(a.d>0?a.d:Infinity)-(b.d>0?b.d:Infinity));
 if($('sort').selectedIndex===2)list.sort((a,b)=>a.name.localeCompare(b.name));
 return list;
}
function drawNodes(){
 const list=filtered();
 $('nodeCount').textContent=(state.testing?'测速中 '+Object.keys(state.delays).length+' / '+state.nodes.length:'显示 '+list.length+' / '+state.nodes.length)+'　·　选择节点将启用 PROXY 默认出口，必要时会重连';
 $('nodeGrid').innerHTML=list.map(n=>{
    const selected=n.i===state.active&&state.mode!=='follow'&&state.running&&state.default==='PROXY';
    return '<article class="node '+(selected?'selected':'')+'"><div class="row"><span class="tag">'+esc(n.type.toUpperCase())+'</span><span class="right small">'+(n.d>0?n.d+' ms':n.d===-1?'超时':'未测速')+'</span></div><h3 title="'+esc(n.name)+'">'+esc(n.name)+'</h3><span class="small">'+esc(n.server)+':'+n.port+'</span><div class="row">'+btn('select',selected?'当前出口':'使用',selected?'primary':'',n.i)+btn('rename','改名','bare right',n.i)+btn('remove','移除','bare',n.i)+'</div></article>';
 }).join('')||empty('nodes',state.nodes.length?'无匹配节点':'尚未添加节点','支持订阅、链接或配置文件。跟随系统时无需导入节点。','<button data-page="subs" class="primary">前往导入</button>');
}
function drawConnections(){
 const group=$('group').checked,q=$('filter').value.toLowerCase();
 let list=(frozen||data).rows.filter(r=>[r.app,r.dest,r.rule,r.out,r.net].join(' ').toLowerCase().includes(q));
 if(group){
   const groups=new Map();
   for(const r of list){
     const a=groups.get(r.app)||{app:r.app,count:0,up:0,down:0};
     a.count++;a.up+=r.up;a.down+=r.down;groups.set(r.app,a)
   }
   list=[...groups.values()].sort((a,b)=>b.up+b.down-a.up-a.down);
 }
 $('connHint').textContent='显示 '+list.length+' 项 · 仅统计本实例的活跃连接，最多显示 500 条。'+(pause?' 当前已暂停列表更新。':'')+((frozen||data).restricted?' 系统限制读取进程表，仅显示内核能识别的进程。':'');
 $('columns').innerHTML='<tr>'+(group?['进程','连接数','上传','下载']:['进程','目标地址','协议','出口','规则','上传','下载']).map(v=>'<th>'+v+'</th>').join('')+'</tr>';
 $('connectionsList').innerHTML=list.map(r=>'<tr>'+(group?[r.app,r.count,fmt(r.up),fmt(r.down)]:[r.app,r.dest,r.net,r.out,r.rule,fmt(r.up),fmt(r.down)]).map(v=>'<td>'+esc(v)+'</td>').join('')+'</tr>').join('');
 $('noConnections').innerHTML=list.length?'':empty('connections','暂无匹配的活跃连接','将应用代理设置为顶部显示的本地端口后，连接会出现在这里。');
}
function drawRules(){
 $('ruleList').innerHTML=$('raw').value.split('\n').map((raw,i)=>{
    const line=raw.trim();if(!line)return '';
    const off=line.startsWith('#'),[a,...parts]=line.replace(/^#\s*/,'').split(/\s+/);
    return '<div class="item wrap"><small>'+(i+1)+'</small><span class="tag">'+(off?'停用':actions[a]||'待检查')+'</span><span>'+esc(actions[a]?parts.join(' '):line)+'</span>'+btn('up','↑','right',i)+btn('down','↓','',i)+btn('edit','编辑','',i)+btn('disable',off?'启用':'停用','',i)+btn('delete','删除','bare',i)+'</div>'
 }).join('');
}
let confirmAction;
function modal(title,html,confirm){
 $('modalTitle').textContent=title;
 $('modalBody').innerHTML=html+(confirm?'<div class="row">'+btn('dismiss','取消','right')+btn('ok','确认','primary')+'</div>':'');
 confirmAction=confirm;
 if(!$('modal').open)$('modal').showModal();
 $('modalBody').querySelector('input')?.focus();
}
function choose(mode){
 const start=()=>send('start',{mode});
 if(['system','tun'].includes(mode))modal('启用'+modes[mode][0],'<p>'+modes[mode][1]+'。当前默认出口为'+actions[state.default]+'。请先确认分流规则和节点。</p>',start);
 else {$('modal').close();start()}
}
function rules(){return {lines:$('raw').value,default:$('default').value}}
function updateRules(lines){
 $('raw').value=lines.join('\n');ruleDirty=true;drawRules();$('matched').textContent='';
}
function click(op,i){
 const lines=$('raw').value.split('\n');
 switch(op){
 case 'dismiss':$('modal').close();break;
 case 'ok':$('modal').close();confirmAction?.();break;
 case 'toggle':if(!state.busy)state.running?send('stop'):choose(state.mode);break;
 case 'mode':
   modal('切换入口',Object.entries(modes).map(([k,[name,hint,glyph]])=>btn('choose',icon(glyph)+'<span>'+name+'<small>'+hint+'</small></span>','option '+(state.mode===k?'active':''),k)).join(''));break;
 case 'choose':choose(i);break;
 case 'system':case 'tun':choose(state.running&&state.mode===op?'follow':op);break;
 case 'automatic':
   if(!state.automatic&&state.nodes.length<2)return toast('至少需要两个节点才能自动切换',true);
   if(settingsDirty)return toast('请先保存设置页中的修改',true);
   send('settings',{port:state.preferredPort,target:state.target,auto:state.auto,automatic:!state.automatic});break;
 case 'copy':navigator.clipboard.writeText('127.0.0.1:'+state.port).then(()=>toast('已复制本地地址'),()=>toast('复制失败，请手动复制',true));break;
 case 'theme':changeTheme(document.documentElement.dataset.theme==='dark'?'light':'dark');break;
 case 'hide':host?.postMessage(tray?'hide':'minimize');break;
 case 'web':
   if(browserMode)modal('退出后台服务','<p>即将停止转发并关闭网页控制台，系统代理会尝试恢复。</p>',()=>send('quit'));
   else send('web');
   break;
 case 'guide':case 'restore':case 'speed':send(op);break;
 case 'fast':{
   const n=filtered().filter(n=>n.d>0).sort((a,b)=>a.d-b.d)[0];
   if(n)send('select',{i:n.i});else toast('请先测速，当前列表暂无可用结果',true);break;
 }
 case 'select':case 'refresh':send(op,{i});break;
 case 'rename':modal('节点别名','<input id="entry" maxlength="90" value="'+esc(state.nodes[i].name)+'">',()=>send('rename',{i,name:$('entry').value}));break;
 case 'remove':modal('移除节点','<p>'+esc(state.nodes[i].name)+' 将从本地列表移除。更新订阅后可能再次出现。</p>',()=>send('remove',{i}));break;
 case 'fetch':
   if(!$('url').value.trim())return toast('请输入 HTTPS 订阅地址',true);
   send('import',{url:$('url').value,remember:$('remember').checked});break;
 case 'import':send('import',{text:$('text').value});break;
 case 'file':$('file').click();break;
 case 'source':send('source',{i,auto:!state.sources[i].auto});break;
 case 'forget':modal('移除订阅','<p>停止更新并删除已保存的链接。已导入节点将保留。</p>',()=>send('source',{i,remove:true}));break;
 case 'pause':pause=!pause;frozen=pause?data:null;$('pause').textContent=pause?'恢复刷新':'暂停刷新';drawConnections();break;
 case 'clear':logs=[];drawLogs();break;
 case 'addRule':
   if(!$('pattern').value.trim())return toast('请输入域名或 IP 地址',true);
   updateRules([...lines.filter(x=>x.trim()),$('action').value+' '+$('pattern').value.trim()]);$('pattern').value='';break;
 case 'preview':send('preview',{...rules(),host:$('pattern').value});break;
 case 'edit':modal('编辑规则','<input id="entry" value="'+esc(lines[i])+'">',()=>{lines[i]=$('entry').value;updateRules(lines)});break;
 case 'up':case 'down':{
   const j=i+(op==='up'?-1:1);
   if(j>=0&&j<lines.length){[lines[i],lines[j]]=[lines[j],lines[i]];updateRules(lines)}break;
 }
 case 'disable':lines[i]=/^\s*#/.test(lines[i])?lines[i].replace(/^\s*#\s*/,''):'# '+lines[i];updateRules(lines);break;
 case 'delete':lines.splice(i,1);updateRules(lines);break;
 case 'saveRules':send('rules',rules());break;
 case 'saveSettings':send('settings',{port:$('port').value,target:$('target').value,auto:$('auto').checked,automatic:$('automatic').checked});break;
 }
}
document.addEventListener('click',e=>{
 const b=e.target.closest('button');if(!b||b.disabled)return;
 if(b.dataset.page)go(b.dataset.page);
 if(b.dataset.do)click(b.dataset.do,b.dataset.do==='choose'?b.dataset.i:Number(b.dataset.i));
});
function checkView(){
 for(const p of Object.keys(nav)){
   go(p);if($(p).hidden||$('scroll').scrollWidth>$('scroll').clientWidth+2)throw Error('layout '+p);
 }
 const saved=$('raw').value;
 $('pattern').value='test.example.org';click('addRule');
 if(!$('raw').value.includes('test.example.org'))throw Error('add rule');
 click('disable',$('raw').value.split('\n').length-1);
 if(!$('raw').value.includes('# BLOCK test.example.org'))throw Error('disable rule');
 $('raw').value=saved;drawRules();
 click('system');if(!$('modal').open)throw Error('consent');click('dismiss');
 for(const t of ['dark','light']){
   state.theme=t;paintTheme();if(document.documentElement.dataset.theme!==t)throw Error('theme');
 }
 state.theme='dark';paintTheme();go('home');
 click('mode');if(document.querySelectorAll('.option').length!==4)throw Error('mode');click('dismiss');
 if(history.some((v,i)=>i&&history[i-1].at>v.at))throw Error('chart order');
 if(!document.querySelector('.brand img').naturalWidth||!$('plot').querySelector('svg'))throw Error('asset');
 setTimeout(()=>host.postMessage('captureDark'),250);
}
const testing=!browserMode&&location.search==='?test';
if(testing)window.onerror=(msg,url,line)=>send('testError',{msg,line});
host?.addEventListener('message',({data:m})=>{
 if(testing&&m.darkCaptured){
    state.theme='light';paintTheme();setTimeout(()=>host.postMessage('passed'),250);
 }
 if('tray' in m){tray=m.tray;paintTheme()}
 if(m.page)go(m.page);
 if(m.trigger)click(m.trigger);
 switch(m.event){
 case 'state':
   state=m;render();
   if(testing&&!window.checkScheduled){window.checkScheduled=true;setTimeout(checkView,650)}
   break;
 case 'stats':stats(m);break;
 case 'delay':state.delays[m.index]=m.delay;if(page==='nodes')drawNodes();break;
 case 'notice':
   logs.unshift(m);logs.length=Math.min(logs.length,300);drawLogs();
   if(!testing&&(m.kind==='error'||logs.length>1))toast(m.message,m.kind==='error');break;
 case 'imported':
   for(const k of ['text','url','file'])$(k).value='';
   $('filename').textContent='';$('remember').checked=false;go('nodes');break;
 case 'preview':$('matched').textContent=m.text;break;
 }
});
init();host?.postMessage('ready');
