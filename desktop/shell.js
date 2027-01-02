"use strict";
const $=id=>document.getElementById(id);
const browserMode=!!window.browserPanel;
const macDesktop=!!window.macPanel;
const host=window.macPanel||window.browserPanel||window.chrome?.webview;
let send=(cmd,data={})=>host?.postMessage(JSON.stringify({cmd,...data}));
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const nav=['home','nodes','subs','connections','clinic','rules','apps','logs','settings'];
const modes={follow:'change',local:'nodes',system:'pc',tun:'shield'};
const actions=['DIRECT','BLOCK','PROXY'];
const regionFlags={HK:'🇭🇰',TW:'🇹🇼',JP:'🇯🇵',SG:'🇸🇬',US:'🇺🇸',UK:'🇬🇧',KR:'🇰🇷',DE:'🇩🇪',CA:'🇨🇦',AU:'🇦🇺',EU:'🇪🇺'};
const prefGet=(k,d)=>{try{const v=localStorage.getItem(k);return v===null?d:v}catch{return d}};
const prefSet=(k,v)=>{try{localStorage.setItem(k,v)}catch{}};
let compactNodes=prefGet('hw_compact_nodes','0')==='1';
let hideFailedNodes=prefGet('hw_hide_failed_nodes','0')==='1';
let channelsCollapsed=prefGet('hw_ch_collapsed','0')==='1';
let activeGroup=prefGet('hw_active_grp','')||'';
let chMonCollapsed=prefGet('hw_ch_chart_collapsed','1')==='1';
let selectedMonCh=prefGet('hw_ch_mon_sel','')||'';
let railCollapsed=prefGet('hw_rail_collapsed','0')==='1';
let connFilterCh='';
let liveRates={up:0,down:0};
let chHistory={},chLatest={};
let clinicReport=null,clinicLoading=false,incidentsList=[];
let incidentViewMode='grouped',incidentsCapacity=48,clinicLeaseNext=0;
let incFilterSev='',incFilterRec='',incFilterExit='',incFilterHost='';
const expandedIncidents=new Set();
let lastIncidentSig='',lastHealthSig='',prevHealthVals={},prevIncRowSnap={};
const channelTemplates=[
 ['tpl_video','disneyplus.com\nbamgrid.com\ndssott.com\nhbo.com\nmax.com'],
 ['tpl_game','discord.com\ndiscordapp.com\ndiscordapp.net\ndiscord.gg'],
 ['tpl_music','spotify.com\nscdn.co\nspoti.fi'],
 ['tpl_dev','npmjs.org\npypi.org\ndocker.io\ncrates.io\nhuggingface.co'],
 ['tpl_community','reddit.com\nredd.it\nredditmedia.com\nredditstatic.com']
];
const uiStyles=[
 ['harbor','linear-gradient(135deg,#0a2239,#0f766e,#34d399)'],
 ['aurora','linear-gradient(135deg,#1e1142,#6d28d9,#38bdf8)'],
 ['sakura','linear-gradient(135deg,#9d174d,#db2777,#fda4af)'],
 ['forest','linear-gradient(135deg,#052e16,#15803d,#4ade80)'],
 ['cyber','linear-gradient(135deg,#090d1f,#0284c7,#ec4899)'],
 ['minimal','linear-gradient(135deg,#18181b,#52525b,#d4d4d8)']
];
const bgPresets=[
 ['none','background:var(--bg)'],
 ['mesh','background:radial-gradient(circle at 25% 30%,#2dd4bf88,transparent 55%),radial-gradient(circle at 80% 70%,#60a5fa88,transparent 55%),linear-gradient(135deg,#0f172a22,#0f766e33)'],
 ['waves','background:repeating-radial-gradient(circle at 80% 20%,#0f766e44 0 2px,transparent 2px 10px),var(--tint)'],
 ['grid','background:radial-gradient(#0f766e55 1.2px,transparent 1.2px) 0 0/8px 8px,var(--bg)'],
 ['sunset','background:linear-gradient(135deg,#fde68a,#f472b6,#6366f1)'],
 ['custom','background:linear-gradient(135deg,var(--tint),var(--bg))']
];
const defaultAppearance=()=>({style:'harbor',bgPreset:'none',bgOpacity:55,bgBlur:6,cardOpacity:86,radius:'standard',font:'system',hasBg:false,lang:'zh',themeSchedule:'off',themeLightHour:7,themeDarkHour:19,reduceMotion:false});
let wallpaperUri='';
let state={running:false,nodes:[],regions:[],sources:[],channels:[],bypass:[],nodeHealth:{},autoFast:false,fallback:true,startupMode:'manual',autostart:false,autostartSilent:true,autostartElevated:false,autostartBlocked:false,lastActiveMode:'',activeScene:'',homeLayout:{order:['traffic','widgets','miniGlobe','recent'],show:{traffic:true,widgets:true,recent:true},widgets:{subUsage:true,favNodes:true,aiQuick:false,healthMini:false}},extensions:{globe:true,miniGlobe:false,privacy:false,commandPalette:true,floatBar:false},snapshots:[],tempOps:{pause:null,rules:[],node:null},appHost:{apps:[],env:{enabled:false,autoClear:true,noProxy:'localhost,127.0.0.1,::1'},tools:[]},appearance:defaultAppearance(),mode:'follow',theme:'auto',delays:{},default:'DIRECT',port:0,started:0};
let clinicPrevReport=null,clinicRetestTimer=0,ruleDragIdx=-1,ruleDragBound=false;
let scannedApps=[];
let frozen=null;
let data={count:0,up:0,down:0,rows:[]},history=[],logs=[],page='home',pause=false,tray=false;
let toastTimer,oldSample,previousStart,ruleDirty=false,settingsDirty=false;
const dark=matchMedia('(prefers-color-scheme:dark)');
const btn=(cmd,txt,cls='',i='')=>'<button data-do="'+cmd+'" data-i="'+i+'" class="'+cls+'">'+txt+'</button>';
const navTitle=k=>t('nav_'+k);
const actTitle=k=>t('act_'+k);
const modeTitle=k=>t('mode_'+k);
const modeDesc=k=>t('mode_'+k+'_desc');
const pageLink=k=>'<button title="'+navTitle(k)+'" data-page="'+k+'">'+icon(k)+'<span class="nav-lbl">'+navTitle(k)+'</span></button>';
function applyRailState(){
 document.body.classList.toggle('rail-mini',railCollapsed);
 const lbl=t(railCollapsed?'rail_expand':'rail_collapse');
 const el=$('hdrRailToggle');
 if(el){
  el.innerHTML=icon('sidebar',17);
  el.title=lbl+' (Ctrl+B)';
  el.setAttribute('aria-label',lbl);
  el.setAttribute('aria-expanded',String(!railCollapsed));
 }
}
function drawNav(){
 $('nav').innerHTML='<small>'+t('nav_work')+'</small>'+['home','nodes','subs'].map(pageLink).join('')+'<small>'+t('nav_net')+'</small>'+['connections','clinic','rules','apps','logs'].map(pageLink).join('');
 $('settingsLink').innerHTML=icon('settings')+'<span class="nav-lbl">'+navTitle('settings')+'</span>';
 $('settingsLink').title=navTitle('settings');
 $('title').textContent=navTitle(page);
 document.querySelectorAll('aside [data-page]').forEach(b=>b.classList.toggle('active',b.dataset.page===page));
 applyRailState();
}
const empty=(glyph,title,note,extra='')=>'<div class="empty"><i>'+icon(glyph,26)+'</i><strong>'+title+'</strong><p>'+note+'</p>'+extra+'</div>';
const display=(n,rate=false)=>{
 let unit=0;
 while(n>=1024&&unit<4){n/=1024;unit++}
 return [unit?n.toFixed(1):Math.round(n),['B','KiB','MiB','GiB','TiB'][unit]+(rate?'/s':'')];
};
const fmt=(n,r=false)=>display(n,r).join(' ');
const duration=t=>[Math.floor(t/3600),Math.floor(t/60)%60,Math.floor(t%60)].map(v=>String(v).padStart(2,'0')).join(':');
function clock(){$('clock').textContent=state.running?duration(Math.max(0,Date.now()/1000-state.started)):t('hero_unconn');if(state.tempOps&&(state.tempOps.pause||state.tempOps.node||(state.tempOps.rules&&state.tempOps.rules.length)))drawTempOps();}
// The service owns counters and time buckets. Each view owns its query and presentation.
let usageData=null,usagePage=0,usageNode='',usageRequest=0,usageNext=0,usageWindow={hours:24};
const usageSize=6;
let usageBy='service',usageExit='',usageApp='',usageDebounce;
let usageService='',usageAddress='',usageSearchBy='',usagePickLabel='',usageZoomBack=null;
let usageLabels={};
const usageKinds={app:'apps',node:'nodes',service:'services',address:'addresses'};
function clearUsageScope(scope){
 if(!scope||scope==='app')usageApp='';
 if(!scope||scope==='node')usageExit='';
 if(!scope||scope==='service')usageService='';
 if(!scope||scope==='address')usageAddress='';
 if(!scope||scope==='search'){$('usageSearch').value='';usageSearchBy=''}
 if(!scope){$('usageOnly').checked=false;prefSet('hw_usage_nodes','0');usageLabels={}}
 if(!scope)resetUsage();else refreshUsage();
}
function scopePickedRow(){
 if(usageNode){
   usageLabels[usageBy]=usagePickLabel;
   if(usageBy==='app')usageApp=usageNode;
   if(usageBy==='node')usageExit=usageNode;
   if(usageBy==='service')usageService=usageNode;
   if(usageBy==='address')usageAddress=usageNode;
 }
}
function changeDimension(kind){
 if(kind===usageBy)return;
 scopePickedRow();
 usageBy=kind;prefSet('hw_usage_by',kind);resetUsage();
}
function zoomUsage(i){
 const d=usageData;
 if(!d?.points?.[i])return;
 usageZoomBack??={range:$('usageRange').value,window:usageWindow};
 const start=d.start+i*d.step;
 setUsagePeriod('custom',{start,end:Math.min(start+d.step,d.end)});
}
function setUsagePeriod(range,period){
 $('usageRange').value=range;
 if(range==='custom'){
  $('usageStart').value=usageStamp(period.start,true);$('usageEnd').value=usageStamp(period.end,true);
 }else $('usageHours').value=period.hours;
 usageWindow=period;usageEditor(false);usagePage=0;requestUsage();
}
function drawUsageChips(){
 const items=[];
 if(usageZoomBack)items.push(btn('usageBack',t('period_back'),'bare'));
 const scopes={app:usageApp,node:usageExit,service:usageService,address:usageAddress};
 for(const [key,value] of Object.entries(scopes)){
   if(!value)continue;
   const select=key==='app'?$('usageApp'):key==='node'?$('usageExit'):null;
   const label=select?.selectedOptions[0]?.textContent||usageLabels[key]||value;
   items.push('<button class="gp-pill active" data-do="usageDrop" data-arg="'+key+'">'+esc(t('usage_'+usageKinds[key])+' · '+label)+' ×</button>');
 }
 if(usageSearchBy&&usageSearchBy!==usageBy&&$('usageSearch').value.trim()){
   items.push('<button class="gp-pill active" data-do="usageDrop" data-arg="search">'+esc(t('usage_'+usageKinds[usageSearchBy])+' · '+$('usageSearch').value.trim())+' ×</button>');
 }
 if(items.length||usageNode||$('usageOnly').checked||$('usageSearch').value)items.push(btn('usageReset',t('all_clear'),'bare'));
 $('usageChips').hidden=!items.length;$('usageChips').innerHTML=items.join('');
}
const usageView=Math.random().toString(36).slice(2);
function stopDetails(){send('trafficIdle',{view:usageView})}
function refreshTraffic(){
 if(document.hidden)return;
 if(page==='home'&&extOn('miniGlobe')){
   usageNext=Date.now()+10000;
   send('trafficLive',{view:usageView,live:true});
   return;
 }
 if(page!=='connections')return;
 if(trafficTab==='history')requestUsage();
 else if((trafficTab==='live'||trafficTab==='globe')&&!pause){
   usageNext=Date.now()+10000;
   send('trafficLive',{view:usageView,live:true});
 }
}
function refreshUsage(){
 clearTimeout(usageDebounce);usagePage=0;requestUsage();
}
function resetUsage(){
 usageNode='';usagePickLabel='';refreshUsage();
}
function usageStamp(minute,input=false){
 const d=new Date(minute*60000);
 const iso=new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);
 return input?iso:iso.slice(5).replace('T',' ');
}
function initUsage(){
 const saved=Number(prefGet('hw_usage_hours',24));
 if(Number.isInteger(saved)&&saved>=1&&saved<=720){
  usageWindow={hours:saved};
  $('usageRange').value=[1,6,24,168].includes(saved)?String(saved):'hours';
  $('usageHours').value=saved;
 }
 $('usageGraph').checked=prefGet('hw_usage_graph','1')==='1';
 $('usageOnly').checked=prefGet('hw_usage_nodes','0')==='1';
 const by=prefGet('hw_usage_by','service');
 if(['service','app','address','node'].includes(by))usageBy=by;
 $('usageSearch').oninput=()=>{usageSearchBy=usageBy;clearTimeout(usageDebounce);usageDebounce=setTimeout(refreshUsage,200)};
 $('usageApp').onchange=()=>{usageApp=$('usageApp').value;refreshUsage()};
 document.addEventListener('visibilitychange',()=>{
  if(page==='connections'){if(document.hidden)stopDetails();else refreshTraffic()}
  if(page==='clinic'){if(document.hidden)stopClinic();else{renewClinic();requestIncidents()}}
 });
 $('usageExit').onchange=()=>{usageExit=$('usageExit').value;refreshUsage()};
 $('usageSave').onchange=()=>{
  const remember=$('usageSave').checked;
  $('usageSave').checked=!remember;
  modal(t('usage_save'),'<p>'+esc(t(remember?'usage_optin':'usage_optout'))+'</p>',()=>requestUsage({remember}));
 };
 $('usageRange').onchange=()=>usageEditor(true);
 $('usageSort').onchange=()=>{usagePage=0;if(usageData?.truncated)requestUsage();else drawUsage()};
 $('usageGraph').onchange=()=>{prefSet('hw_usage_graph',$('usageGraph').checked?'1':'0');drawUsage()};
 $('usageOnly').onchange=()=>{prefSet('hw_usage_nodes',$('usageOnly').checked?'1':'0');refreshUsage()};
 $('usageEditor').onkeydown=e=>{if(e.key==='Enter')applyUsage()};
 usageEditor(false);
}
function usageEditor(apply){
 const range=$('usageRange').value,custom=range==='custom';
 $('usageEditor').hidden=!custom&&range!=='hours';
 $('usageHourField').hidden=range!=='hours';
 $('usageStartField').hidden=$('usageEndField').hidden=!custom;
 if(custom&&!$('usageStart').value){
  const end=Math.floor(Date.now()/60000)+1;
  $('usageStart').value=usageStamp(end-60*(usageWindow.hours||24),true);
  $('usageEnd').value=usageStamp(end,true);
 }
 if(apply&&$('usageEditor').hidden)applyUsage();
}
function applyUsage(){
 const range=$('usageRange').value;
 const hours=Number(range==='hours'?$('usageHours').value:range);
 if(range==='custom'){
  const start=new Date($('usageStart').value).getTime()/60000,end=new Date($('usageEnd').value).getTime()/60000;
  if(!Number.isInteger(start)||!Number.isInteger(end)||start>=end)return toast(t('usage_invalid'),true);
  usageWindow={start,end};
 }else{
  if(!Number.isInteger(hours)||hours<1||hours>720)return toast(t('usage_invalid'),true);
  usageWindow={hours};prefSet('hw_usage_hours',String(hours));
 }
 usageZoomBack=null;usagePage=0;requestUsage();
}
function requestUsage(options={}){
 usageNext=Date.now()+10000;
 send('usage',{...usageWindow,...options,by:usageBy,app:usageApp,address:usageAddress,service:usageService,searchBy:usageSearchBy||usageBy,view:usageView,live:page==='connections'&&trafficTab==='live'&&!pause&&!document.hidden,sort:$('usageSort').value,pick:usageNode,exit:usageExit,search:$('usageSearch').value.trim(),nodesOnly:$('usageOnly').checked,request:++usageRequest});
}
function usageName(row,by=usageBy){
 if(by==='app')return row.name||t('usage_no_app');
 if(by==='address')return row.name||t('usage_hidden');
 if(by==='service'){
  if(['cloudcode','other','unassigned'].includes(row.id))return t('usage_'+row.id);
  if(row.id==='cloud_drive')return t('ch_cloud_drive');
  return row.name||t('usage_past');
 }
 return row.name||(['system','direct','unassigned'].includes(row.id)?t('usage_'+row.id):t('usage_old')+' · '+row.id.slice(0,6));
}
let usageChartType=prefGet('hw_usage_chart_type','area')==='bar'?'bar':'area';
function niceCeil(max){
 if(!max||max<=0)return 1024;
 let unit=1;
 while(max/unit>=1024&&unit<1099511627776)unit*=1024;
 const v=max/unit,mag=Math.pow(10,Math.floor(Math.log10(Math.max(1,v))));
 const n=v/mag;
 const step=n<=1?1:n<=1.2?1.2:n<=1.5?1.5:n<=2?2:n<=2.5?2.5:n<=3?3:n<=4?4:n<=5?5:n<=6?6:n<=8?8:10;
 return step*mag*unit;
}
function topRoundRect(x,y,w,h,r){
 const rr=Math.min(r,w/2,h);
 if(rr<=0.1)return 'M'+x.toFixed(1)+' '+y.toFixed(1)+' H'+(x+w).toFixed(1)+' V'+(y+h).toFixed(1)+' H'+x.toFixed(1)+' Z';
 return 'M'+x.toFixed(1)+' '+(y+rr).toFixed(1)
  +' Q'+x.toFixed(1)+' '+y.toFixed(1)+' '+(x+rr).toFixed(1)+' '+y.toFixed(1)
  +' H'+(x+w-rr).toFixed(1)
  +' Q'+(x+w).toFixed(1)+' '+y.toFixed(1)+' '+(x+w).toFixed(1)+' '+(y+rr).toFixed(1)
  +' V'+(y+h).toFixed(1)+' H'+x.toFixed(1)+' Z';
}
function usagePlot(d){
 const el=$('usageChart');
 el.hidden=!$('usageGraph').checked||!d?.points?.length||!d.rows.length||!d.points.some(([up,down])=>up+down);
 if(el.hidden){el.replaceChildren();return}
 const pts=d.points,n=pts.length,isBar=usageChartType==='bar';
 const totals=pts.map(([u,v])=>u+v);
 const peakTotal=Math.max(1,...totals),peakIdx=totals.indexOf(peakTotal);
 const seriesMax=isBar?peakTotal:Math.max(1,...pts.flatMap(([u,v])=>[u,v]));
 const ceilMax=niceCeil(seriesMax);
 const cw=Math.max(320,Math.round((el.clientWidth||720)-32)),ch=164;
 const left=58,right=12,top=12,bottom=10,plotW=Math.max(120,cw-left-right),plotH=ch-top-bottom,baseY=top+plotH;
 const yAt=v=>baseY-(plotH*Math.min(ceilMax,Math.max(0,v))/ceilMax);
 const slotW=plotW/n;
 const fmtTick=v=>v<=0?'0':fmt(v).replace(/\.0(?=\s)/,'');
 const grid=[0,ceilMax/2,ceilMax].map((v,idx)=>{
  const yy=yAt(v).toFixed(1);
  return '<text class="u-ylab" x="'+(left-10)+'" y="'+(yAt(v)+3.5).toFixed(1)+'" text-anchor="end">'+(idx?fmtTick(v):'0')+'</text>'
   +'<line x1="'+left+'" y1="'+yy+'" x2="'+(cw-right)+'" y2="'+yy+'" stroke="var(--line)" stroke-opacity="'+(idx?'.42':'.72')+'" stroke-width="1"/>';
 }).join('');
 let body='',defs='';
 const xCenter=i=>n===1?left+plotW/2:(isBar?left+(i+0.5)*slotW:left+plotW*i/(n-1));
 if(isBar){
  const bw=Math.max(3,Math.min(22,slotW*0.62));
  body=pts.map(([up,down],i)=>{
   const sx=left+i*slotW,bx=sx+(slotW-bw)/2,from=d.start+i*d.step,to=Math.min(from+d.step,d.end);
   const tip=usageStamp(from)+' – '+usageStamp(to)+' · ↓ '+fmt(down)+' ↑ '+fmt(up);
   const hDown=down>0?Math.max(1.5,down/ceilMax*plotH):0;
   const hUp=up>0?Math.max(1.5,up/ceilMax*plotH):0;
   const yDown=baseY-hDown,yUp=Math.max(top,yDown-hUp),effUp=Math.max(0,yDown-yUp);
   let segs='';
   if(hDown>0)segs+='<path class="u-bar" d="'+topRoundRect(bx,yDown,bw,hDown,effUp>0?0:2.5)+'" fill="var(--chart-down)" fill-opacity=".88"/>';
   if(effUp>0)segs+='<path class="u-bar" d="'+topRoundRect(bx,yUp,bw,effUp,2.5)+'" fill="var(--chart-up)" fill-opacity=".92"/>';
   if(hDown>0&&effUp>0)segs+='<line x1="'+bx.toFixed(1)+'" y1="'+yDown.toFixed(1)+'" x2="'+(bx+bw).toFixed(1)+'" y2="'+yDown.toFixed(1)+'" stroke="var(--paper)" stroke-opacity=".7" stroke-width="1" pointer-events="none"/>';
   return '<g class="u-col" data-do="usageZoom" data-arg="'+i+'" role="button" tabindex="0" aria-label="'+esc(tip)+'">'
    +'<rect class="u-hit" x="'+sx.toFixed(1)+'" y="'+top+'" width="'+Math.max(2,slotW).toFixed(1)+'" height="'+plotH+'" fill="transparent"/>'
    +segs+'</g>';
  }).join('');
 }else{
  defs='<linearGradient id="uAreaDown" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="var(--chart-down)" stop-opacity=".26"/><stop offset="85%" stop-color="var(--chart-down)" stop-opacity=".02"/><stop offset="100%" stop-color="var(--chart-down)" stop-opacity="0"/></linearGradient>'
   +'<linearGradient id="uAreaUp" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="var(--chart-up)" stop-opacity=".20"/><stop offset="85%" stop-color="var(--chart-up)" stop-opacity=".01"/><stop offset="100%" stop-color="var(--chart-up)" stop-opacity="0"/></linearGradient>';
  const downPts=pts.map(([,down],i)=>[xCenter(i),yAt(down)]);
  const upPts=pts.map(([up],i)=>[xCenter(i),yAt(up)]);
  const dPath=smoothPath(downPts,top,baseY),uPath=smoothPath(upPts,top,baseY);
  const firstX=xCenter(0).toFixed(1),lastX=xCenter(n-1).toFixed(1);
  if(n>1){
   body+='<path d="'+dPath+' L'+lastX+' '+baseY+' H'+firstX+' Z" fill="url(#uAreaDown)" pointer-events="none"/>'
    +'<path d="'+uPath+' L'+lastX+' '+baseY+' H'+firstX+' Z" fill="url(#uAreaUp)" pointer-events="none"/>'
    +'<path d="'+dPath+'" fill="none" stroke="var(--chart-down)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" pointer-events="none"/>'
    +'<path d="'+uPath+'" fill="none" stroke="var(--chart-up)" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" pointer-events="none"/>';
  }
  const hitW=n>1?plotW/(n-1):plotW;
  body+=pts.map(([up,down],i)=>{
   const cx=xCenter(i),hx=Math.max(left,cx-hitW/2),hw=Math.min(cw-right,cx+hitW/2)-hx;
   const from=d.start+i*d.step,to=Math.min(from+d.step,d.end);
   const tip=usageStamp(from)+' – '+usageStamp(to)+' · ↓ '+fmt(down)+' ↑ '+fmt(up);
   return '<g class="u-col" data-do="usageZoom" data-arg="'+i+'" role="button" tabindex="0" aria-label="'+esc(tip)+'">'
    +'<rect class="u-hit" x="'+hx.toFixed(1)+'" y="'+top+'" width="'+Math.max(2,hw).toFixed(1)+'" height="'+plotH+'" fill="transparent"/>'
    +'</g>';
  }).join('');
  body+='<g class="u-guide" style="display:none" pointer-events="none">'
   +'<line x1="0" y1="'+top+'" x2="0" y2="'+baseY+'" stroke="var(--sub)" stroke-opacity=".45" stroke-width="1" stroke-dasharray="3 3"/>'
   +'<circle class="ug-down" r="4" fill="var(--chart-down)" stroke="var(--paper)" stroke-width="2"/>'
   +'<circle class="ug-up" r="3.6" fill="var(--chart-up)" stroke="var(--paper)" stroke-width="2"/>'
   +'</g>';
 }
 const ticks=cw>=460?[0,.25,.5,.75,1]:[0,.5,1];
 const axis=ticks.map(f=>'<span>'+usageStamp(Math.round(d.start+(d.end-d.start)*f))+'</span>').join('');
 el.innerHTML='<div class="usage-chart-card">'
  +'<div class="usage-chart-head">'
   +'<div class="usage-chart-legend">'
    +'<span class="chart-leg down"><i></i>'+esc(t('usage_down'))+'</span>'
    +'<span class="chart-leg up"><i></i>'+esc(t('usage_up'))+'</span>'
    +'<div class="chart-mode-seg" role="group">'
     +'<button type="button" data-do="usageChartMode" data-arg="area" aria-pressed="'+(!isBar)+'">'+esc(t('chart_area'))+'</button>'
     +'<button type="button" data-do="usageChartMode" data-arg="bar" aria-pressed="'+isBar+'">'+esc(t('chart_bar'))+'</button>'
    +'</div>'
   +'</div>'
   +'<div class="usage-peak"><span>'+esc(t('usage_peak',{step:d.step,amount:fmt(peakTotal)}))+'</span><button type="button" class="usage-peak-btn" data-do="usageZoom" data-arg="'+peakIdx+'">'+esc(t('see_peak'))+' ↗</button></div>'
  +'</div>'
  +'<div class="usage-chart-stage">'
   +'<svg role="img" aria-label="'+esc(t('usage_trend'))+'" viewBox="0 0 '+cw+' '+ch+'">'
    +(defs?'<defs>'+defs+'</defs>':'')
    +grid+body
   +'</svg>'
   +'<div class="usage-hover" hidden></div>'
  +'</div>'
  +'<div class="usage-axis" style="padding-left:'+left+'px;padding-right:'+right+'px">'+axis+'</div>'
 +'</div>';
 const stage=el.querySelector('.usage-chart-stage'),tip=el.querySelector('.usage-hover');
 if(stage&&tip){
  const cols=stage.querySelectorAll('g.u-col');
  const guide=stage.querySelector('.u-guide');
  let hot=-1;
  stage.onmousemove=e=>{
   const r=stage.getBoundingClientRect();
   const relX=e.clientX-r.left,svgX=relX*(cw/Math.max(1,r.width));
   const idx=isBar
    ?Math.max(0,Math.min(n-1,Math.floor((svgX-left)/slotW)))
    :(n<=1?0:Math.max(0,Math.min(n-1,Math.round((svgX-left)/plotW*(n-1)))));
   if(idx!==hot){
    if(hot>=0&&cols[hot])cols[hot].classList.remove('is-hot');
    hot=idx;
    if(cols[hot])cols[hot].classList.add('is-hot');
   }
   const [up,down]=pts[idx],from=d.start+idx*d.step,to=Math.min(from+d.step,d.end);
   if(guide){
    const gx=xCenter(idx).toFixed(1);
    guide.style.display='';
    const ln=guide.querySelector('line'),c1=guide.querySelector('.ug-down'),c2=guide.querySelector('.ug-up');
    if(ln){ln.setAttribute('x1',gx);ln.setAttribute('x2',gx);}
    if(c1){c1.setAttribute('cx',gx);c1.setAttribute('cy',yAt(down).toFixed(1));}
    if(c2){c2.setAttribute('cx',gx);c2.setAttribute('cy',yAt(up).toFixed(1));}
   }
   tip.innerHTML='<div class="uh-time">'+esc(usageStamp(from)+' – '+usageStamp(to))+'</div>'
    +'<div class="uh-row"><span class="uh-dot down"></span><span>'+esc(t('usage_down'))+'</span><b>'+esc(fmt(down))+'</b></div>'
    +'<div class="uh-row"><span class="uh-dot up"></span><span>'+esc(t('usage_up'))+'</span><b>'+esc(fmt(up))+'</b></div>'
    +'<div class="uh-total"><span>'+esc(t('usage_total'))+'</span><b>'+esc(fmt(up+down))+'</b></div>';
   tip.hidden=false;
   const tw=tip.offsetWidth||168;
   tip.style.left=Math.max(6,Math.min(r.width-tw-6,relX-tw/2))+'px';
  };
  stage.onmouseleave=()=>{
   tip.hidden=true;
   if(guide)guide.style.display='none';
   if(hot>=0&&cols[hot])cols[hot].classList.remove('is-hot');
   hot=-1;
  };
 }
}
function usageFilters(d){
 const kind=usageKinds[$('usageSearch').value&&usageSearchBy||usageBy];
 for(const b of $('usageBy').children)b.setAttribute('aria-pressed',String(b.dataset.arg===usageBy));
 $('usageSearch').placeholder=t('usage_search',{kind:t('usage_'+kind)});
 $('usageSearch').setAttribute('aria-label',$('usageSearch').placeholder);
 const apps=$('usageApp');
 apps.hidden=usageBy==='app';
 apps.title=t('usage_app_hint');
 apps.setAttribute('aria-label',t('usage_all_apps'));
 const appOptions='<option value="">'+esc(t('usage_all_apps'))+'</option>'+(d?.apps||[]).map(r=>'<option value="'+esc(r.id)+'">'+esc(usageName(r,'app'))+'</option>').join('');
 if(apps.innerHTML!==appOptions)apps.innerHTML=appOptions;
 apps.value=usageApp;
 const select=$('usageExit');
 select.hidden=usageBy==='node';
 select.setAttribute('aria-label',t('usage_all'));
 const options='<option value="">'+t('usage_all')+'</option>'+(d?.exits||[]).map(r=>'<option value="'+esc(r.id)+'">'+esc(usageName(r,'node'))+'</option>').join('');
 if(select.innerHTML!==options)select.innerHTML=options;
 select.value=usageExit;
 $('usageSave').checked=!!d?.remember;
 $('usageSave').disabled=!d||!!d.error;
 $('usageSave').parentElement.title=t(d?.remember?'usage_public':'usage_private');
}
function usageDetails(d,selected){
 const el=$('usageDetails'),rows=d?.details||[];
 el.hidden=!selected||!rows.length;
 if(el.hidden){el.replaceChildren();return}
 el.innerHTML='<div class="row wrap"><strong>'+esc(t('usage_breakdown'))+'</strong><small class="right">'+esc(t(d.more?'usage_top':'usage_shared'))+'</small></div><div class="usage-breakdown">'+rows.map((r,index)=>{
  const host=r.host||t('usage_hidden'),node=usageName({id:r.exit,name:r.node},'node');
  const label=usageName({id:r.service,name:r.label},'service');
  const app=r.app||t('usage_no_app');
  const identity=label.toLowerCase()===app.toLowerCase()?label:label+' · '+app;
  return '<div><span title="'+esc(host)+'"><button data-do="pastRoute" data-arg="'+index+'" class="route-link">'+esc(host)+'</button><small>'+esc(identity)+'</small></span><span title="'+esc(node)+'">→ '+esc(node)+'</span><strong title="'+(r.up+r.down).toLocaleString()+' B">'+fmt(r.up+r.down)+'<small>↓ '+fmt(r.down)+' · ↑ '+fmt(r.up)+'</small></strong></div>';
 }).join('')+'</div>';
}
function drawUsage(){
 const d=usageData,metric=$('usageSort').value,graph=$('usageGraph').checked;
 const val=r=>metric==='total'?r.up+r.down:r[metric];
 const list=(d?.rows||[]).slice().sort((a,b)=>val(b)-val(a));
 const selected=list.find(r=>r.id===usageNode);
 usageFilters(d);drawUsageChips();usageDetails(d,selected);
 if(usageNode){
  list.length=0;
  if(selected)list.push(selected);
 }
 const totals=!usageNode&&d?.totals?{up:d.totals[0],down:d.totals[1]}:list.reduce((a,r)=>({up:a.up+r.up,down:a.down+r.down}),{up:0,down:0});
 const shown=totals;
 const coverage=$('usageCoverage'),bytes=shown.up+shown.down;
 coverage.hidden=!bytes||!d?.unidentified;
 coverage.title=t('usage_app_hint');
 coverage.textContent=coverage.hidden?'':t('usage_unknown_rate',{rate:(100*d.unidentified/bytes).toFixed(1),amount:fmt(d.unidentified)});
 $('usageRange').setAttribute('aria-label',t('usage_range'));
 $('usageSort').setAttribute('aria-label',t('usage_sort'));
 $('usageCaption').textContent=d?.error?t(d.error==='range'?'usage_invalid':'usage_error'):d?usageStamp(d.start)+' – '+usageStamp(d.end)+' · '+(!usageNode&&d.truncated?t('usage_limit'):t('usage_count',{n:list.length})):t('usage_loading');
 $('usageDrill').hidden=!selected||usageBy==='address';
 $('usageOnlyPick').hidden=!selected;
 $('usageClear').hidden=!usageNode;
 $('usageClear').textContent=usageNode?(selected?usageName(selected):usagePickLabel)+' ×':'';
 $('usageClear').title=t('usage_reset');
 $('usageTotals').innerHTML=d?.error?'':['total','down','up'].map(k=>{
  const n=k==='total'?shown.up+shown.down:shown[k];
  return '<div class="usage-'+k+'" title="'+n.toLocaleString()+' B"><small>'+t('usage_'+k)+'</small><strong>'+fmt(n)+'</strong></div>';
 }).join('');
 usagePlot(d);

 const pages=Math.max(1,Math.ceil(list.length/usageSize));
 usagePage=Math.max(0,Math.min(usagePage,pages-1));
 const offset=usagePage*usageSize,rows=$('usageRows');
 const label=['usage_'+usageBy,'usage_down','usage_up','usage_total','filtered_share'];
 rows.innerHTML=list.length?'<div class="usage-line usage-cols">'+label.map(k=>'<span>'+t(k)+'</span>').join('')+'</div>'+
  list.slice(offset,offset+usageSize).map((r,i)=>{
   const pct=val(totals)?100*val(r)/val(totals):0;
   const name=usageName(r);
   const numbers=[r.down,r.up,r.down+r.up].map(n=>'<span title="'+n.toLocaleString()+' B">'+fmt(n)+'</span>').join('');
   return '<button class="usage-line'+(selected===r?' picked':'')+'" data-do="usagePick" data-arg="'+esc(r.id)+'" aria-pressed="'+(selected===r)+'"><span class="usage-name" title="'+esc(name)+'"><i>'+(offset+i+1)+'</i><b>'+esc(name)+'</b></span>'+numbers+
    '<span class="usage-share">'+(graph?'<i style="--pct:'+pct+'%"></i>':'')+pct.toFixed(1)+'%</span></button>';
  }).join(''):d&&!d.error?'<div class="usage-empty">'+t('usage_empty')+'</div>':'';
 const pager=$('usagePages');pager.hidden=pages===1;
 pager.children[0].disabled=usagePage===0;pager.children[2].disabled=usagePage===pages-1;
 pager.children[0].setAttribute('aria-label',t('usage_prev'));pager.children[2].setAttribute('aria-label',t('usage_next'));
 pager.children[1].textContent=(usagePage+1)+' / '+pages;
}
function acceptUsage(m){
 if(m.request!==usageRequest)return;
 usageData=m;drawUsage();
}

function init(){
 initUsage();
 $('checkService').onchange=()=>{serviceResult=null;showServiceCheck()};
 drawNav();
 if(macDesktop){
   $('envSwitch').closest('article').hidden=true;
   $('webAction').closest('article').hidden=true;
 }

 drawPowerDial(false);
 $('waves').innerHTML=Array.from({length:18},(_,i)=>'<path d="M -10 '+(225+i*5)+' C 150 '+(148+i*3)+' 240 '+(300-i*6)+' 380 '+(136+i*4)+' S 555 '+(30-i*5)+' 630 '+(48+i*5)+'" fill="none" stroke="currentColor" stroke-width="1" opacity="'+(.06+i*.003)+'"/>').join('');
 for(const field of ['portMode','autoRegion','port','target','automatic','auto','autoFast','fallback','setAutoTakeover'])if($(field))$(field).oninput=()=>{settingsDirty=true;if($('settingsDirtyBadge'))$('settingsDirtyBadge').hidden=false;portHint()};
 $('autostart').onchange=()=>send('autostart',{enabled:$('autostart').checked});
 if($('autostartSilent'))$('autostartSilent').onchange=()=>send('autostart',{silent:$('autostartSilent').checked});
 if($('autostartElevated'))$('autostartElevated').onchange=()=>send('autostart',{elevated:$('autostartElevated').checked});
 if($('startupModeSelect'))$('startupModeSelect').onchange=()=>send('autostart',{startupMode:$('startupModeSelect').value});
 $('raw').oninput=()=>{ruleDirty=true;$('matched').textContent='';drawRules();renderPresets()};
 $('default').onchange=()=>{ruleDirty=true;$('matched').textContent='';renderPresets()};
 $('pattern').oninput=()=>$('matched').textContent='';
 if($('incFilterSev'))$('incFilterSev').onchange=()=>{incFilterSev=$('incFilterSev').value;drawIncidents(true)};
 if($('incFilterRec'))$('incFilterRec').onchange=()=>{incFilterRec=$('incFilterRec').value;drawIncidents(true)};
 if($('incFilterExit'))$('incFilterExit').onchange=()=>{incFilterExit=$('incFilterExit').value;drawIncidents(true)};
 if($('incFilterHost'))$('incFilterHost').oninput=()=>{incFilterHost=$('incFilterHost').value.trim();drawIncidents(true)};
 for(const code of Object.keys(regionFlags))$('autoRegion').add(new Option(regionLabel(code),code));
 $('portMode').onchange=portHint;
 $('speedArea').onchange=$('query').oninput=$('sort').onchange=drawNodes;
 if($('hideFailedNodes')){
  $('hideFailedNodes').checked=hideFailedNodes;
  $('hideFailedNodes').onchange=()=>{hideFailedNodes=!!$('hideFailedNodes').checked;prefSet('hw_hide_failed_nodes',hideFailedNodes?'1':'0');drawNodes();};
 }
 $('filter').oninput=$('group').onchange=drawConnections;
 for(const fid of ['globeRoute','globeNet','globeApp','globeExit'])if($(fid))$(fid).oninput=()=>updateGlobeData();
 if($('cmdInput'))$('cmdInput').oninput=()=>{cmdSelIdx=0;renderCmdPalette();};
 if($('cmdInput'))$('cmdInput').onkeydown=e=>{
  if(e.key==='ArrowDown'){e.preventDefault();if(cmdItems.length){cmdSelIdx=(cmdSelIdx+1)%cmdItems.length;renderCmdPalette();}}
  else if(e.key==='ArrowUp'){e.preventDefault();if(cmdItems.length){cmdSelIdx=(cmdSelIdx-1+cmdItems.length)%cmdItems.length;renderCmdPalette();}}
  else if(e.key==='Enter'){e.preventDefault();runCmdItem(cmdSelIdx);}
  else if(e.key==='Escape'){e.preventDefault();closeCmdPalette();}
 };
 if($('cmdDialog'))$('cmdDialog').addEventListener('click',e=>{if(e.target===$('cmdDialog'))closeCmdPalette();});
 document.addEventListener('visibilitychange',()=>syncGlobeLifecycle());
 if($('bypassFilter'))$('bypassFilter').oninput=drawBypass;
 if($('bypassInput'))$('bypassInput').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();click('bypassAdd');}};
 if($('clinicInput'))$('clinicInput').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();click('runClinic');}};
 $('appScanQuery').oninput=drawAppScan;
 const syncEnvOpts=()=>{
   const env=(state.appHost||{}).env||{};
   send('appHost',{action:'env',enabled:!!env.enabled,autoClear:$('envAutoClear').checked,includeAllProxy:!!$('envAllProxy')?.checked,noProxy:$('envNoProxy').value});
 };
 $('envAutoClear').onchange=syncEnvOpts;
 if($('envAllProxy'))$('envAllProxy').onchange=syncEnvOpts;
 $('advList')?.addEventListener('input',()=>{advDirty=true;});
 $('advList')?.addEventListener('change',()=>{advDirty=true;});
 $('theme').onchange=()=>changeTheme($('theme').value);
 if($('themeSchedule'))$('themeSchedule').onchange=()=>{
  const v=$('themeSchedule').value;
  if(v==='auto')state.theme='auto';
  updateAppearance({themeSchedule:v});paintTheme();
 };
 if($('themeLightHour'))$('themeLightHour').onchange=()=>{updateAppearance({themeLightHour:Math.max(4,Math.min(12,Number($('themeLightHour').value)||7))});paintTheme();};
 if($('themeDarkHour'))$('themeDarkHour').onchange=()=>{updateAppearance({themeDarkHour:Math.max(15,Math.min(23,Number($('themeDarkHour').value)||19))});paintTheme();};
 if($('reduceMotion'))$('reduceMotion').onchange=()=>updateAppearance({reduceMotion:!!$('reduceMotion').checked});
 setInterval(()=>{if((state.appearance?.themeSchedule||'off')==='auto')paintTheme();},60000);
 for(const id of ['headerLang','langMode']){
   const select=$(id);
   for(const [code,label] of Object.entries(LANGUAGES)){
     const option=new Option(label,code);
     option.lang=code==='zh'?'zh-CN':code;
     select.add(option);
   }
   select.onchange=()=>updateAppearance({lang:select.value});
 }
 $('radiusMode').onchange=()=>updateAppearance({radius:$('radiusMode').value});
 if($('fontMode'))$('fontMode').onchange=()=>updateAppearance({font:$('fontMode').value});
 for(const [id,key,unit] of [['bgOpacity','bgOpacity','%'],['bgBlur','bgBlur','px'],['cardOpacity','cardOpacity','%']]){
   $(id).oninput=()=>{
     state.appearance={...defaultAppearance(),...(state.appearance||{}),[key]:Number($(id).value)};
     $(id+'Val').textContent=$(id).value+unit;
     applyAppearance();
   };
   $(id).onchange=()=>send('appearance',{[key]:Number($(id).value)});
 }
 $('bgFile').onchange=async()=>{
   const file=$('bgFile').files[0];$('bgFile').value='';
   if(!file)return;
   if(!/^image\/(png|jpeg|webp)$/i.test(file.type))return toast(t('img_type'),true);
   if(file.size>15*1024*1024)return toast(t('file_limit',{size:'15 MiB'}),true);
   try{
     const bgData=await compressWallpaper(file);
     wallpaperUri=bgData;
     state.appearance={...defaultAppearance(),...(state.appearance||{}),hasBg:true,bgPreset:'custom'};
     applyAppearance();
     send('appearance',{bgData});
   }catch{toast(t('img_fail'),true)}
 };
 $('ruleSetFile').onchange=async()=>{
   const file=$('ruleSetFile').files[0];if(!file)return;
   $('ruleSetFile').value='';
   if(file.size>262144)return toast(t('file_limit',{size:'256 KiB'}),true);
   try{$('ruleSetInput').value=await file.text()}catch{toast(t('rules_read_err'),true)}
 };
 $('file').onchange=async()=>{
    const file=$('file').files[0];if(!file)return;
    if(file.size>1048576)return toast(t('file_limit',{size:'1 MiB'}),true);
    $('text').value=await file.text();$('filename').textContent=file.name;
 };
 $('plot').onmousemove=e=>showPlotHover(e,$('plot'),$('hover'),history);
 $('plot').onmouseleave=()=>hidePlotHover($('plot'),$('hover'));
 if($('chPlot')){
   $('chPlot').onmousemove=e=>showPlotHover(e,$('chPlot'),$('chHover'),chHistory[selectedMonCh]||[]);
   $('chPlot').onmouseleave=()=>hidePlotHover($('chPlot'),$('chHover'));
 }
 window.addEventListener('resize',()=>{plot();if(page==='connections'&&!chMonCollapsed)drawChannelPlot();if(page==='connections'&&trafficTab==='history'&&usageData)usagePlot(usageData);});
 dark.onchange=paintTheme;
 $('scroll').addEventListener('scroll',queueNodeWindow,{passive:true});
 new ResizeObserver(queueNodeWindow).observe($('nodeGrid'));
 document.addEventListener('keydown',e=>{
   if($('cmdDialog')?.open){
    if(e.key==='Escape'){e.preventDefault();closeCmdPalette();}
    return;
   }
   if($('modal').open)return;
   if((e.ctrlKey||e.metaKey)&&!e.shiftKey&&!e.altKey&&e.key.toLowerCase()==='k'&&extOn('commandPalette')){
    e.preventDefault();openCmdPalette();return;
   }
   if(e.key==='Escape'&&$('globeCard')?.classList.contains('is-fullscreen')){
    e.preventDefault();click('globeFullscreen');return;
   }
   if(e.key==='Enter'&&e.target.matches('.node')){e.preventDefault();e.target.click()}
   if(['Enter',' '].includes(e.key)&&e.target.matches('.sub-card[data-do=selectSource]')){e.preventDefault();e.target.click()}
   if(['Enter',' '].includes(e.key)&&e.target.matches('g[data-do=usageZoom]')){e.preventDefault();click('usageZoom',e.target.dataset.arg)}
   if((e.ctrlKey||e.metaKey)&&!e.shiftKey&&!e.altKey&&e.key.toLowerCase()==='b'&&!e.target.matches('input,textarea,select')){
    e.preventDefault();click('toggleRail');return;
   }
   if(!(e.ctrlKey||e.metaKey)||e.key.toLowerCase()!=='f')return;
   e.preventDefault();
   if(page!=='connections')go('nodes');
   if(page==='connections'&&trafficTab==='channels')setTrafficTab('live');
   $(page==='nodes'?'query':trafficTab==='live'?'filter':'usageSearch').focus();
 });
 go('home');applyAppearance();paintTheme();setInterval(clock,1000);
}
let trafficTab=prefGet('hw_traffic_tab','history');
if(!['history','live','channels','globe'].includes(trafficTab))trafficTab='history';
function setTrafficTab(next){
 if(!['history','live','channels','globe'].includes(next))return;
 if(next==='globe'&&!extOn('globe'))next='history';
 trafficTab=next;
 prefSet('hw_traffic_tab',next);
 for(const el of $('trafficTabs').children)el.setAttribute('aria-pressed',String(el.dataset.arg===next));
 $('usageCard').hidden=next!=='history';
 $('connLive').hidden=next!=='live';
 $('chMonCard').hidden=next!=='channels';
 if($('globeCard'))$('globeCard').hidden=next!=='globe';
 if(page==='connections'){
   $('scroll').scrollTop=0;
   if(next==='live')drawConnections();
   if(next==='channels')drawChannelMonitor();
   if(next==='globe'){ensureGlobe();updateGlobeData();}
   if(next!=='live'&&next!=='globe')stopDetails();
   if(next==='history')drawUsage();
   refreshTraffic();
 }
 syncGlobeLifecycle();
}
function renewClinic(){
 if(page==='clinic'&&!document.hidden){
  clinicLeaseNext=Date.now()+10000;
  send('clinicActive',{view:usageView,active:true});
 }
}
function stopClinic(){
 clinicLeaseNext=0;
 send('clinicIdle',{view:usageView});
}
function requestIncidents(){
 send('incidents',{grouped:incidentViewMode==='grouped'});
}
function go(next){
 if(!nav.includes(next))return;
 if((page==='connections'||page==='home')&&next!==page)stopDetails();
 if(page==='clinic'&&next!==page)stopClinic();
 if($('globeCard')?.classList.contains('is-fullscreen')&&next!=='connections')$('globeCard').classList.remove('is-fullscreen');
 page=next;$('title').textContent=navTitle(page);
 document.querySelectorAll('section').forEach(s=>s.hidden=s.id!==page);
 document.querySelectorAll('aside [data-page]').forEach(b=>b.classList.toggle('active',b.dataset.page===page));
 $('scroll').scrollTop=0;
 if(page==='nodes'){drawChannels();drawNodes();}
 if(page==='rules'){fillActionSelect();drawBypass();drawRules();}
 if(page==='apps')drawApps();
 if(page==='connections')setTrafficTab(trafficTab);
 if(page==='clinic'){showServiceCheck();drawClinic();drawClinicHealth(true);drawIncidents(true);renewClinic();requestIncidents();}
 if(page==='home'){plot();if(extOn('miniGlobe')){ensureMiniGlobe();updateGlobeData();refreshTraffic();}}
 syncGlobeLifecycle();
}
function paintTheme(){
 const app=state.appearance||{};
 let night=state.theme==='auto'?dark.matches:state.theme==='dark';
 if(state.theme==='auto'&&app.themeSchedule==='auto'){
  const hr=new Date().getHours();
  const lH=Number(app.themeLightHour||7),dH=Number(app.themeDarkHour||19);
  night=(hr<lH||hr>=dH);
 }
 document.documentElement.dataset.theme=night?'dark':'light';
 $('theme').value=state.theme;
 $('tools').innerHTML='<button data-do="openAppearance" title="'+esc(t('tool_app'))+'">'+icon('palette')+'</button><button data-do="theme" class="theme-btn '+(night?'is-dark':'is-light')+'" title="'+esc(t('tool_theme')+' · '+(night?t('theme_dark'):t('theme_light')))+'" aria-label="'+esc(t('tool_theme'))+'">'+icon(night?'moon':'sun')+'</button><button data-do="hide" title="'+esc(tray?t('tool_hide_tray'):t('tool_hide_min'))+'">'+icon('tray')+'</button>';
 $('trayInfo').innerHTML='<span>'+icon('chip',15)+(tray?t('tray_ready'):t('tray_bar'))+'</span>';
 if(browserMode){
   $('tools').querySelector('[data-do=hide]')?.remove();
   $('globeCard')?.querySelector('[data-do=web]')?.setAttribute('hidden','');
   $('trayInfo').textContent=t('web_local')+' · '+location.port;
   $('webInfo').textContent=t('web_note',{origin:location.origin});
   $('webAction').textContent=t('set_web_quit');
   $('webAction').className='primary danger-btn';
   $('systemInfo').textContent=t('web_status');
 }else{
   if($('webInfo'))$('webInfo').textContent=t('set_web_info');
   if($('webAction')){$('webAction').textContent=t('set_web_open');$('webAction').className='primary';}
   if(macDesktop){
     $('tools').querySelector('[data-do=hide]').title=t('mac_hide');
     $('trayInfo').textContent=t('tray_mac');
   }else{host?.postMessage(night?'night':'day');syncTrayState();}
 }
}
function changeTheme(v){
 state.theme=v;
 if(v!=='auto'&&state.appearance?.themeSchedule==='auto'){
  state.appearance={...defaultAppearance(),...(state.appearance||{}),themeSchedule:'off'};
  if($('themeSchedule'))$('themeSchedule').value='off';
  if($('themeSchedHours'))$('themeSchedHours').hidden=true;
 }
 paintTheme();send('theme',{value:v});
}
function updateAppearance(patch){
 const langChanged=('lang' in patch)&&patch.lang!==(state.appearance?.lang||'zh');
 state.appearance={...defaultAppearance(),...(state.appearance||{}),...patch};
 if(langChanged)render();else applyAppearance();
 send('appearance',patch);
}
function applyAppearance(){
 const a={...defaultAppearance(),...(state.appearance||{})};
 setLanguage(a.lang);
 applyStaticI18n();
 if(macDesktop||navigator.platform?.startsWith('Mac'))$('query').placeholder=$('query').placeholder.replace('Ctrl + F','⌘ F');
 drawNav();
 for(const id of ['headerLang','langMode'])$(id).value=getLang();
 for(const option of $('autoRegion').options)if(option.value)option.textContent=regionLabel(option.value);
 $('pause').textContent=t(pause?'conn_resume':'conn_pause');
 const root=document.documentElement;
 const fontVal=(a.font==='clean'?'modern':a.font)||'system';
 root.dataset.style=a.style||'harbor';
 root.dataset.radius=a.radius||'standard';
 root.dataset.font=fontVal;
 root.classList.toggle('reduce-motion',!!a.reduceMotion);
 if($('themeSchedule'))$('themeSchedule').value=a.themeSchedule||'off';
 if($('themeSchedHours'))$('themeSchedHours').hidden=(a.themeSchedule||'off')!=='auto';
 if($('themeLightHour'))$('themeLightHour').value=a.themeLightHour||7;
 if($('themeDarkHour'))$('themeDarkHour').value=a.themeDarkHour||19;
 if($('reduceMotion'))$('reduceMotion').checked=!!a.reduceMotion;
 const activeBg=(a.bgPreset==='custom'&&wallpaperUri)?'custom':(a.bgPreset==='custom'?'none':(a.bgPreset||'none'));
 document.body.dataset.bg=activeBg;
 document.body.classList.toggle('has-bg',activeBg!=='none');
 root.style.setProperty('--bg-opacity',(a.bgOpacity/100).toFixed(2));
 root.style.setProperty('--bg-blur',a.bgBlur+'px');
 root.style.setProperty('--card-alpha',a.cardOpacity+'%');
 root.style.setProperty('--sub-alpha',Math.round(a.cardOpacity*0.68)+'%');
 root.style.setProperty('--hdr-alpha',Math.round(a.cardOpacity*0.52)+'%');
 const layer=$('bgLayer');
 if(layer)layer.style.backgroundImage=activeBg==='custom'?'url("'+wallpaperUri+'")':'';
 if($('radiusMode'))$('radiusMode').value=a.radius||'standard';
 if($('fontMode'))$('fontMode').value=fontVal;
 if($('bgOpacity')){$('bgOpacity').value=a.bgOpacity;$('bgOpacityVal').textContent=a.bgOpacity+'%';}
 if($('bgBlur')){$('bgBlur').value=a.bgBlur;$('bgBlurVal').textContent=a.bgBlur+'px';}
 if($('cardOpacity')){$('cardOpacity').value=a.cardOpacity;$('cardOpacityVal').textContent=a.cardOpacity+'%';}
 if($('clearBgBtn'))$('clearBgBtn').disabled=!a.hasBg;
 if($('bgHint'))$('bgHint').textContent=t(a.hasBg?'bg_loaded':'set_bg_hint');
 const sg=$('styleGrid');
 if(sg)sg.innerHTML=uiStyles.map(([id,grad])=>'<button class="style-chip" data-do="setStyle" data-arg="'+id+'" aria-pressed="'+(a.style===id)+'"><i class="style-swatch" style="background:'+grad+'"></i><span><strong>'+t('style_'+id)+'</strong><small>'+t('style_'+id+'_desc')+'</small></span></button>').join('');
 const bg=$('bgPresetGrid');
 if(bg)bg.innerHTML=bgPresets.map(([id,st])=>{
   const customThumb=id==='custom'&&wallpaperUri?'background-image:url(\''+wallpaperUri+'\');background-size:cover;background-position:center':st;
   const pressed=(a.bgPreset===id)||(id==='none'&&activeBg==='none'&&a.bgPreset==='custom');
   return '<button class="bg-chip" data-do="setBg" data-arg="'+id+'" aria-pressed="'+pressed+'"><span class="bg-thumb" style="'+customThumb+'"></span><small>'+t('bg_'+id)+'</small></button>';
 }).join('');
}
function compressWallpaper(file){
 return new Promise((resolve,reject)=>{
   const reader=new FileReader();
   reader.onerror=reject;
   reader.onload=()=>{
     const img=new Image();
     img.onerror=reject;
     img.onload=()=>{
       const encode=(maxSide,q)=>{
         const scale=Math.min(1,maxSide/Math.max(img.width,img.height));
         const w=Math.max(1,Math.round(img.width*scale)),h=Math.max(1,Math.round(img.height*scale));
         const c=document.createElement('canvas');c.width=w;c.height=h;
         c.getContext('2d').drawImage(img,0,0,w,h);
         let out=c.toDataURL('image/webp',q);
         if(!out.startsWith('data:image/webp'))out=c.toDataURL('image/jpeg',q);
         return out;
       };
       let uri=encode(1920,0.86);
       if(uri.length>1800000)uri=encode(1440,0.78);
       if(uri.length>1800000)uri=encode(1280,0.70);
       resolve(uri);
     };
     img.src=reader.result;
   };
   reader.readAsDataURL(file);
 });
}
function toast(message,error=false){
 clearTimeout(toastTimer);$('toast').hidden=false;$('toast').textContent=message;
 $('toast').classList.toggle('bad',error);toastTimer=setTimeout(()=>$('toast').hidden=true,3800);
}
function drawLogs(){
 const lines=logs.map(l=>'<div class="item"><time>'+esc(l.time)+'</time><span class="tag '+(l.kind==='error'?'error':'')+'">'+(l.kind==='error'?t('log_err'):t('log_info'))+'</span><span>'+esc(l.translations?.[getLang()]??l.message)+'</span></div>');
 $('last').innerHTML=lines.slice(0,3).join('')||'<p>'+t('no_logs')+'</p>';
 $('logList').innerHTML=lines.join('')||'<p>'+t('no_logs')+'</p>';
}
function smoothPath(pts,top,bottom){
 const n=pts.length;
 if(n<2)return '';
 const clamp=v=>Math.max(top,Math.min(bottom,v));
 if(n===2)return 'M'+pts[0][0].toFixed(1)+' '+pts[0][1].toFixed(1)+' L'+pts[1][0].toFixed(1)+' '+pts[1][1].toFixed(1);
 const dx=[],dy=[],m=[];
 for(let i=0;i<n-1;i++){dx.push(pts[i+1][0]-pts[i][0]);dy.push(pts[i+1][1]-pts[i][1]);m.push(dx[i]?dy[i]/dx[i]:0);}
 const t=new Array(n).fill(0);
 t[0]=m[0];t[n-1]=m[n-2];
 for(let i=1;i<n-1;i++){
  if(m[i-1]*m[i]<=0)t[i]=0;
  else{const w1=2*dx[i]+dx[i-1],w2=dx[i]+2*dx[i-1];t[i]=(w1+w2)/(w1/m[i-1]+w2/m[i]);}
 }
 for(let i=0;i<n-1;i++){
  if(m[i]===0){t[i]=0;t[i+1]=0;}
  else{const a=t[i]/m[i],b=t[i+1]/m[i],s=a*a+b*b;if(s>9){const k=3/Math.sqrt(s);t[i]=k*a*m[i];t[i+1]=k*b*m[i];}}
 }
 let d='M'+pts[0][0].toFixed(1)+' '+pts[0][1].toFixed(1);
 for(let i=0;i<n-1;i++){
  const h=dx[i]/3;
  const c1x=pts[i][0]+h,c1y=clamp(pts[i][1]+t[i]*h);
  const c2x=pts[i+1][0]-h,c2y=clamp(pts[i+1][1]-t[i+1]*h);
  d+=' C'+c1x.toFixed(1)+' '+c1y.toFixed(1)+','+c2x.toFixed(1)+' '+c2y.toFixed(1)+','+pts[i+1][0].toFixed(1)+' '+pts[i+1][1].toFixed(1);
 }
 return d;
}
function hidePlotHover(el,tip){
 if(tip)tip.hidden=true;
 const guide=el?.querySelector('.plot-guide');
 if(guide)guide.style.display='none';
}
function showPlotHover(e,el,tip,series){
 if(!series||!series.length)return;
 const r=el.getBoundingClientRect(),w=r.width,h=r.height;
 const left=56,end=w-10,bottom=h-24,top=10;
 const ratio=Math.max(0,Math.min(1,(e.clientX-r.left-left)/Math.max(1,end-left)));
 const ts=series.at(-1).at-60*(1-ratio);
 const sample=series.reduce((p,q)=>Math.abs(p.at-ts)<Math.abs(q.at-ts)?p:q);
 const hasDirect=series.some(s=>s.hasSplit&&s.directDown>0);
 const guide=el.querySelector('.plot-guide');
 if(guide){
  const max=niceCeil(Math.max(1024,...series.flatMap(s=>hasDirect?[s.proxyDown||0,s.directDown||0,s.up]:[s.down,s.up])));
  const px=Math.max(left,Math.min(end,end-(end-left)*(series.at(-1).at-sample.at)/60));
  const yVal=v=>bottom-(bottom-top)*Math.min(max,Math.max(0,v||0))/max;
  guide.style.display='';
  const ln=guide.querySelector('line'),c1=guide.querySelector('.pd-down'),c2=guide.querySelector('.pd-up'),c3=guide.querySelector('.pd-direct');
  if(ln){ln.setAttribute('x1',px.toFixed(1));ln.setAttribute('x2',px.toFixed(1));}
  if(c1){c1.setAttribute('cx',px.toFixed(1));c1.setAttribute('cy',yVal(hasDirect?sample.proxyDown:sample.down).toFixed(1));}
  if(c2){c2.setAttribute('cx',px.toFixed(1));c2.setAttribute('cy',yVal(sample.up).toFixed(1));}
  if(c3){c3.style.display=hasDirect?'':'none';c3.setAttribute('cx',px.toFixed(1));c3.setAttribute('cy',yVal(sample.directDown).toFixed(1));}
 }
 tip.hidden=false;
 if(hasDirect){
  tip.innerHTML='<span class="ph-item"><i class="ph-dot down"></i>'+esc(t('rate_proxy'))+' ↓ '+esc(fmt(sample.proxyDown||0,true))+'</span>'
    +'<span class="ph-item"><i class="ph-dot direct"></i>'+esc(t('rate_direct'))+' ↓ '+esc(fmt(sample.directDown||0,true))+'</span>'
    +'<span class="ph-item"><i class="ph-dot up"></i>↑ '+esc(fmt(sample.up,true))+'</span>';
 }else{
  tip.innerHTML='<span class="ph-item"><i class="ph-dot down"></i>↓ '+esc(fmt(sample.down,true))+'</span><span class="ph-item"><i class="ph-dot up"></i>↑ '+esc(fmt(sample.up,true))+'</span>';
 }
 const tw=tip.offsetWidth||164;
 tip.style.left=Math.min(w-tw-6,Math.max(6,e.clientX-r.left-tw/2))+'px';
}
function renderTrafficSvg(el,series,gradPrefix,label){
 if(!el)return;
 const w=el.clientWidth,h=el.clientHeight;
 if(w<100||h<50)return;
 const left=56,end=w-10,bottom=h-24,top=10;
 const pts=series||[];
 const hasDirect=pts.some(s=>s.hasSplit&&s.directDown>0);
 const max=niceCeil(Math.max(1024,...pts.flatMap(s=>hasDirect?[s.proxyDown||0,s.directDown||0,s.up]:[s.down,s.up])));
 const x=tSec=>end-(end-left)*tSec/60,y=v=>bottom-(bottom-top)*Math.min(max,Math.max(0,v||0))/max;
 let output='';
 const fmtTick=v=>v<=0?'0':fmt(v).replace(/\.0(?=\s)/,'');
 for(const [idx,v] of [0,max/2,max].entries()){
    output+='<text x="'+(left-8)+'" y="'+(y(v)+3.5).toFixed(1)+'" text-anchor="end">'+(idx?fmtTick(v):'0')+'</text><line x1="'+left+'" y1="'+y(v).toFixed(1)+'" x2="'+end+'" y2="'+y(v).toFixed(1)+'" stroke="var(--line)" stroke-opacity="'+(idx?'.42':'.72')+'" stroke-width="1"/>';
 }
 for(const tSec of [60,45,30,15,0])output+='<text text-anchor="middle" x="'+x(tSec).toFixed(1)+'" y="'+(h-4)+'">'+(tSec?'-'+tSec+'s':t('traffic_now'))+'</text>';
 let defs='';
 const lines=hasDirect
  ?[['directDown','var(--green)','1.8','.15','.82'],['proxyDown','var(--chart-down)','2','.24','1'],['up','var(--chart-up)','1.75','.20','1']]
  :[['down','var(--chart-down)','2','.24','1'],['up','var(--chart-up)','1.75','.22','1']];
 for(const [k,c,sw,fillOp,strokeOp] of lines){
    if(!pts.length)continue;
    const points=pts.map(s=>[x(pts.at(-1).at-s.at),y(s[k])]);
    const path=smoothPath(points,top,bottom);
    const gid=gradPrefix+k;
    defs+='<linearGradient id="'+gid+'" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="'+c+'" stop-opacity="'+fillOp+'"/><stop offset="80%" stop-color="'+c+'" stop-opacity=".02"/><stop offset="100%" stop-color="'+c+'" stop-opacity="0"/></linearGradient>';
    if(points.length>1)output+='<path d="'+path+' L'+end+' '+bottom+' H'+points[0][0].toFixed(1)+'Z" fill="url(#'+gid+')"/><path d="'+path+'" stroke="'+c+'" stroke-opacity="'+strokeOp+'" stroke-width="'+sw+'" stroke-linecap="round" stroke-linejoin="round" fill="none"/>';
    const last=points.at(-1);
    output+='<circle cx="'+end+'" cy="'+last[1].toFixed(1)+'" fill="'+c+'" fill-opacity=".20" r="5.5"/><circle cx="'+end+'" cy="'+last[1].toFixed(1)+'" fill="'+c+'" fill-opacity="'+strokeOp+'" stroke="var(--paper)" stroke-width="1.5" r="3.2"/>';
 }
 output+='<g class="plot-guide" style="display:none" pointer-events="none"><line x1="0" y1="'+top+'" x2="0" y2="'+bottom+'" stroke="var(--sub)" stroke-opacity=".45" stroke-dasharray="3 3"/><circle class="pd-direct" r="3.8" fill="var(--green)" stroke="var(--paper)" stroke-width="2" style="display:none"/><circle class="pd-down" r="4" fill="var(--chart-down)" stroke="var(--paper)" stroke-width="2"/><circle class="pd-up" r="3.6" fill="var(--chart-up)" stroke="var(--paper)" stroke-width="2"/></g>';
 el.innerHTML='<svg viewBox="0 0 '+w+' '+h+'" role="img" aria-label="'+esc(label)+'"><defs>'+defs+'</defs>'+output+'</svg>';
}
function plot(){
 renderTrafficSvg($('plot'),history,'g',t('usage_trend')+' · '+t('traffic_60s'));
}
function drawChannelPlot(){
 const ch=(state.channels||[]).find(c=>c.id===selectedMonCh);
 renderTrafficSvg($('chPlot'),chHistory[selectedMonCh]||[],'chg',chDisplayName(ch)+' · '+t('traffic_60s'));
}
function updateChannelCardBadges(){
 for(const c of (state.channels||[])){
   const el=$('chLive_'+c.id);
   if(!el)continue;
   const st=chLatest[c.id];
   const active=st&&(st.downRate>0||st.upRate>0||st.count>0||st.down>0||st.up>0);
   el.hidden=!active;
   if(active){
     const rate=st.downRate>0||st.upRate>0?('↓ '+fmt(st.downRate,true)):('↓ '+fmt(st.down));
     const liveDot=st.downRate>0||st.upRate>0||st.count>0?'<i></i>':'';
     const connTxt=st.count?(' · '+t('ch_mon_conns',{n:st.count})):'';
     el.innerHTML=liveDot+'<span>'+esc(rate+connTxt)+'</span><span class="ch-live-go">'+(t('chart')+' ↗')+'</span>';
   }
 }
}
function drawChannelMonitor(){
 const card=$('chMonCard'),body=$('chMonBody'),grid=$('chMonGrid'),detail=$('chMonDetail'),badge=$('chMonBadge'),brief=$('chMonBrief'),tog=$('chMonToggle');
 if(!card||!grid)return;
 const chs=state.channels||[];
 const statOf=id=>chLatest[id]||{up:0,down:0,upRate:0,downRate:0,count:0,exits:[]};
 const isLive=st=>st.downRate>0||st.upRate>0||st.count>0;
 const hasData=st=>isLive(st)||st.down>0||st.up>0;
 const coreIds=new Set(['chatgpt','gemini','antigravity','claude','ai']);
 const shownChs=chs.filter(c=>coreIds.has(c.id)||c.enabled||hasData(statOf(c.id))||c.id===selectedMonCh||!c.preset);
 if(!shownChs.some(c=>c.id===selectedMonCh)){
   const hot=shownChs.find(c=>isLive(statOf(c.id)))||shownChs.find(c=>c.enabled)||shownChs[0];
   selectedMonCh=hot?hot.id:'';
 }
 const liveCount=chs.filter(c=>isLive(statOf(c.id))).length;
 if(badge){
   badge.textContent=liveCount?t('ch_mon_active',{on:liveCount,total:shownChs.length}):t('ch_total',{total:shownChs.length});
   badge.className='tag '+(liveCount?'green':'');
 }
 if(brief){
   brief.textContent=chMonCollapsed?t('ch_mon_collapsed_idle'):t('ch_mon_hint');
 }
 card.classList.toggle('is-collapsed',chMonCollapsed);
 if(tog){
   tog.setAttribute('aria-expanded',String(!chMonCollapsed));
   tog.innerHTML=(chMonCollapsed?t('ch_mon_expand'):t('ch_mon_collapse'))+icon('chevron',15);
 }
 if(body)body.hidden=false;
 if(!shownChs.length){
   grid.innerHTML='<p class="small">'+esc(t('ch_mon_empty'))+'</p>';
   if(detail)detail.hidden=true;
   return;
 }
 grid.innerHTML=shownChs.map(c=>{
   const st=statOf(c.id);
   const glyph=channelGlyphs[c.preset]||'rules';
   const sel=!chMonCollapsed&&c.id===selectedMonCh;
   const live=isLive(st);
   const routeLbl=c.enabled?(actionLabel(c.exit||'PROXY')||t('act_PROXY')):t('ch_mon_default');
   return '<button type="button" class="ch-mon-tile'+(sel?' selected':'')+(live?' live':'')+'" data-do="selectMonCh" data-ch="'+esc(c.id)+'" aria-pressed="'+sel+'">'
     +'<div class="ch-mon-tile-top"><span class="ch-icon">'+icon(glyph,15)+'</span><span class="ch-mon-name">'+esc(chDisplayName(c))+'</span><span class="ch-mon-route'+(c.enabled?' on':'')+'" title="'+esc(routeLbl)+'">'+esc(routeLbl)+'</span></div>'
     +'<div class="ch-mon-speeds"><span class="spd-d"><b>↓</b> '+esc(fmt(st.downRate,true))+'</span><span class="spd-u"><b>↑</b> '+esc(fmt(st.upRate,true))+'</span></div>'
     +'<div class="ch-mon-foot"><span>↓ '+esc(fmt(st.down))+' · ↑ '+esc(fmt(st.up))+'</span><span class="right">'+(live?'<i class="ch-live-dot" aria-hidden="true"></i>':'')+esc(t('ch_mon_conns',{n:st.count}))+'</span></div>'
     +'</button>';
 }).join('');
 if(detail)detail.hidden=chMonCollapsed;
 if(chMonCollapsed)return;
 const cur=shownChs.find(c=>c.id===selectedMonCh)||shownChs[0];
 if(detail&&cur){
   detail.hidden=false;
   const st=statOf(cur.id);
   const glyph=channelGlyphs[cur.preset]||'rules';
   const routeLbl=cur.enabled?(actionLabel(cur.exit||'PROXY')||t('act_PROXY')):t('ch_mon_default');
   const exitTag=st.exits&&st.exits.length?'<span class="tag route-node">'+esc(t('ch_mon_exit',{exit:st.exits.join(' / ')}))+'</span>':'';
   $('chMonSelTitle').innerHTML='<span class="ch-icon" style="width:28px;height:28px">'+icon(glyph,15)+'</span><strong>'+esc(chDisplayName(cur))+'</strong><span class="tag'+(cur.enabled?' green':'')+'">'+esc(routeLbl)+'</span>'+exitTag;
   const ebtn=$('chMonEditBtn');
   if(ebtn)ebtn.dataset.ch=cur.id;
   const fbtn=$('chMonFilterBtn');
   if(fbtn){
     const on=connFilterCh===cur.id;
     fbtn.textContent=on?t('ch_mon_filtered'):t('ch_mon_filter');
     fbtn.classList.toggle('active',on);
     fbtn.dataset.ch=cur.id;
   }
   $('chRates').innerHTML=[['down',t('traffic_down'),st.downRate],['up',t('traffic_up'),st.upRate]].map(([k,title,n])=>{
     const [v,u]=display(n,true);return '<div class="rate"><span>'+icon(k,15)+title+'</span><b>'+v+'</b><small>'+u+'</small></div>';
   }).join('');
   $('chTotals').innerHTML='<span>'+esc(t('summary_active'))+' <b>'+st.count+'</b></span><span>'+esc(t('summary_tdown'))+' <b>'+esc(fmt(st.down))+'</b></span><span>'+esc(t('summary_tup'))+' <b>'+esc(fmt(st.up))+'</b></span>';
   drawChannelPlot();
 }
}
function drawRailCard(){
 const el=$('railCard');if(!el)return;
 const rust=state.engine==='rust';
 const port=state.port||state.preferredPort||7890;
 el.className='rail-card '+(state.running?'is-on':'');
 el.title=(rust?'HarborWing Core':'Mihomo')+' :'+port+' · ↓ '+fmt(liveRates.down,true)+' · ↑ '+fmt(liveRates.up,true);
 el.innerHTML='<div class="rail-top"><span class="rail-dot"></span><strong>'+(rust?'HarborWing Core':'Mihomo')+'</strong><span class="rail-port">:'+(port)+'</span></div>'
  +'<div class="rail-rates"><span><b>↓</b> '+esc(fmt(liveRates.down,true))+'</span><span><b>↑</b> '+esc(fmt(liveRates.up,true))+'</span></div>';
}
function updateHeroDelay(){
 const el=$('heroDelay');if(!el)return;
 const active=state.active;
 const show=state.running&&state.mode!=='follow'&&state.default==='PROXY'&&active>=0&&active<state.nodes.length;
 const d=show?state.delays[active]:undefined;
 if(!show||!(d>0||d===-1)){el.hidden=true;return;}
 el.hidden=false;
 const result=probeView(active);
 el.className='hero-delay '+result.tone;
 el.textContent=result.text;
 el.title=result.title;
}
function drawPolicyBar(){
 const bar=$('policyBar'),hint=$('policyHint');if(!bar)return;
 const follow=state.mode==='follow';
 const items=[['PROXY',t('policy_proxy'),t('policy_proxy_tip')],['DIRECT',t('policy_direct'),t('policy_direct_tip')],['BLOCK',t('policy_block'),t('policy_block_tip')]];
 bar.innerHTML=items.map(([val,lbl,tip])=>{
  const active=!follow&&state.default===val;
  return '<button type="button" class="seg-btn '+(active?'active':'')+'" data-do="quickPolicy" data-arg="'+val+'" title="'+(follow?t('policy_follow_tip'):tip)+'" '+(state.busy||follow?'disabled':'')+'>'+lbl+'</button>';
 }).join('');
 if(hint)hint.textContent=follow?modeTitle('follow'):actTitle(state.default)||'';
}
function stats(sample){
 data=sample;
 if(Date.now()>=usageNext)refreshTraffic();
 const native=sample.native, panel=$('nativeMetrics');
 panel.hidden=!native;
 if(native){
   const fields=[[t('active_tcp'),native.activeTcp],[t('active_udp'),native.activeUdp],
     [t('udp_drop'),native.udpDrops],[t('dial_fail'),native.failedDials],
     [t('rule_block'),native.rejected],[t('fake_mapping'),native.activeLeases],
     [t('dns_hits'),native.hits],[t('dns_errors'),native.upstreamErrors]];
   const reasons={timeout:t('dial_timeout'),refused:t('dial_refused'),unreachable:t('dial_unreach'),reset:t('dial_reset'),
     resolution:t('dial_dns'),denied:t('dial_denied'),protocol:t('dial_proto'),other:t('dial_other')};
   if(native.addressRecovered)fields.push([t('usage_recovered'),native.addressRecovered]);
   if(native.addressRefresh)fields.push([t('usage_dns'),native.addressRefresh]);
   if(native.addressV4||native.addressV6)fields.push(['IPv4',native.addressV4],['IPv6',native.addressV6]);
   if(native.recovered)fields.push([t('dial_backup'),native.recovered]);
   for(const [key,label] of Object.entries(reasons)){
     if(native.dialErrors?.[key])fields.push([label,native.dialErrors[key]]);
   }
   panel.replaceChildren(...fields.map(([label,value])=>{
     const tile=document.createElement('div'),n=document.createElement('b');
     n.textContent=Number(value).toLocaleString(document.documentElement.lang);
     tile.append(label,n);
     return tile;
   }));
 }
 if(oldSample&&sample.at<oldSample.at){oldSample=null;history=[];chHistory={};chLatest={}}
 const dt=oldSample?sample.at-oldSample.at:0;
 const delta=k=>dt>0?Math.max(0,(sample[k]-oldSample[k])/dt):0;
 const up=delta('up'),down=delta('down');
 const hasSplit=typeof sample.proxyDown==='number'&&typeof sample.directDown==='number'
  &&oldSample&&typeof oldSample.proxyDown==='number'&&typeof oldSample.directDown==='number'&&dt>0;
 const proxyDown=hasSplit?delta('proxyDown'):0;
 const directDown=hasSplit?delta('directDown'):0;
 liveRates={up,down};
 history.push({at:sample.at,up,down,proxyDown,directDown,hasSplit});
 history=history.filter(h=>sample.at-h.at<=60);oldSample=sample;
 const chMap=sample.channels||{};
 chLatest=chMap;
 const validCh=new Set((state.channels||[]).map(c=>c.id));
 for(const cid of Object.keys(chHistory)){if(!validCh.has(cid))delete chHistory[cid];}
 for(const c of (state.channels||[])){
   const st=chMap[c.id]||{up:0,down:0,upRate:0,downRate:0,count:0,exits:[]};
   const arr=(chHistory[c.id]||=[]);
   arr.push({at:sample.at,up:Number(st.upRate||0),down:Number(st.downRate||0)});
   chHistory[c.id]=arr.filter(h=>sample.at-h.at<=60);
 }
 $('rates').innerHTML=[['down',t('traffic_down'),down],['up',t('traffic_up'),up]].map(([k,title,n])=>{
   const [v,u]=display(n,true);return '<div class="rate"><span>'+icon(k,15)+title+'</span><b>'+v+'</b><small>'+u+'</small></div>'
 }).join('');
 const splitEl=$('rateSplit');
 if(splitEl){
   if(hasSplit&&(directDown>=1024||proxyDown>=1048576)){
     const [pv,pu]=display(proxyDown,true),[dv,du]=display(directDown,true);
     splitEl.hidden=false;
     splitEl.innerHTML='<span class="rs-item"><i class="rs-dot proxy" aria-hidden="true"></i>'+esc(t('rate_proxy'))+' <b>↓ '+pv+' '+pu+'</b></span>'
       +'<span class="rs-item"><i class="rs-dot direct" aria-hidden="true"></i>'+esc(t('rate_direct'))+' <b>↓ '+dv+' '+du+'</b></span>';
   }else{
     splitEl.hidden=true;
   }
 }
 $('totals').innerHTML=[['connections',t('summary_active'),sample.count],['down',t('summary_tdown'),fmt(sample.down)],['up',t('summary_tup'),fmt(sample.up)],['nodes',t('summary_nodes'),state.nodes.length]].map(([glyph,title,n])=>'<div class="item"><i>'+icon(glyph,17)+'</i>'+title+'<b>'+n+'</b></div>').join('');
 drawRailCard();
 if(page==='home'){plot();if(getHomeLayout().widgets.healthMini)drawHomeWidgets();}
 if(page==='nodes')updateChannelCardBadges();
 if(page==='clinic'&&!document.hidden){
  if(Date.now()>=clinicLeaseNext)renewClinic();
  if(Array.isArray(sample.incidents)&&incidentViewMode==='grouped'){
   incidentsList=sample.incidents;
   if(sample.incidentsCapacity)incidentsCapacity=sample.incidentsCapacity;
   drawIncidents();
  }
  drawClinicHealth();
 }
 if(page==='connections'&&trafficTab==='channels')drawChannelMonitor();
 if(page==='connections'&&trafficTab==='live'&&!pause)drawConnections();
 if((page==='connections'&&trafficTab==='globe')||(page==='home'&&extOn('miniGlobe')))updateGlobeData();
 pushFloatBarStats();
}
function drawPowerDial(on,busy=false){
 const ringStroke=on?'#34d399':'currentColor';
 const dash=on?'none':'6 5';
 const label=busy?t('power_busy'):(on?t('power_on'):t('power_off'));
 $('power').innerHTML='<svg class="dial-ring" viewBox="0 0 110 110" aria-hidden="true"><circle cx="55" cy="55" r="51" fill="none" stroke="'+ringStroke+'" stroke-width="'+(on?'3':'2')+'" stroke-dasharray="'+dash+'" opacity="'+(on?'0.95':'0.4')+'"/></svg>'+icon('power',28)+'<span class="dial-label">'+label+'</span>';
}
// Send only the labels used by the native Windows menu, never the full language pack.
function trayLabels(){
 const keys=[
  'tray_fast','tray_err','status_busy','status_on','status_off','mode_system',
  'mode_local','mode_follow','tray_open','act_PROXY','act_DIRECT','act_BLOCK',
  'mode_tun','tray_stop','tray_start','tray_switch','nav_nodes','nav_connections',
  'tray_copy','tray_quit','tray_admin','tray_tip','node','tray_policy',
  'tray_temp_pause','tray_temp_resume',
 ];
 return Object.fromEntries(keys.map(k=>[k,t(k)]));
}
function syncTrayState(){
 if(browserMode||macDesktop||!host)return;
 const s=state,node=s.nodes?.[s.active];
 const nodeLabel=s.mode==='follow'?(s.upstream==='系统直连'?t('system_direct'):s.upstream||modeTitle('follow')):(s.default==='PROXY'?(node?.name||''):actTitle(s.default));
 const ranked=(s.nodes||[]).map((n,i)=>{
  const rawD=s.delays?.[i];
  const delay=rawD>0?Math.round(rawD):(rawD===-1&&s.probeIssues?.[i]!=='unsupported'?0:-1);
  return {i,name:n.name||'',delay,active:i===s.active&&s.running&&s.mode!=='follow'&&s.default==='PROXY',pinned:!!n.pinned};
 }).sort((a,b)=>{
  if(a.active!==b.active)return a.active?-1:1;
  if(a.pinned!==b.pinned)return a.pinned?-1:1;
  const da=a.delay>0?a.delay:1e9,db=b.delay>0?b.delay:1e9;
  if(da!==db)return da-db;
  return a.i-b.i;
 }).slice(0,12);
 host.postMessage('trayState:'+JSON.stringify({
  running:!!s.running,busy:!!s.busy,admin:!!(s.platform&&s.platform.admin),
  tempPaused:!!s.tempOps?.pause,
  mode:s.mode||'follow',def:s.default||'DIRECT',port:s.port||s.preferredPort||7890,
  node:nodeLabel||'',labels:trayLabels(),nodesCount:(s.nodes||[]).length,sysOwner:s.systemProxyOwner||'',
  topNodes:ranked
 }));
}
function handleTrayAction(m){
 const act=m.trayAction;
 if(!act)return;
 if(act==='copied'){toast(t('hero_copy_tip'));return;}
 if(act==='networkResume'){send('resume');return;}
 if(state.busy)return;
 if(act==='tempPause'){send('tempPause',{minutes:Number(m.minutes)||15});return;}
 if(act==='cancelTempPause'){send('cancelTempPause');return;}
 if(act==='selectNode'){
  const idx=Number(m.index);
  if(Number.isInteger(idx)&&idx>=0&&idx<state.nodes.length)selectInScope({i:idx},'');
  return;
 }
 if(act==='pickFastest'){
  const best=state.nodes.map((n,i)=>({...n,i,d:state.delays[i]})).filter(n=>n.d>0).sort((a,b)=>nodeScore(a)-nodeScore(b))[0];
  if(best)selectInScope({strategy:'smart'},'');
  else if(state.nodes.length)send('speed',{});
  return;
 }
 if(act==='power'){
  if(state.running){send('stop');return;}
  if(state.mode==='system'){
   host?.postMessage('restore');choose('system');return;
  }
  if(state.mode==='tun'&&state.platform?.windows&&!state.platform?.admin){
   host?.postMessage('restore');toast(t('mode_tun')+' · '+t('sw_need_admin'),true);return;
  }
  send('start',{mode:state.mode});return;
 }
 if(act==='system'){
  if(state.running&&state.mode==='system'){send('start',{mode:'follow'});return;}
  host?.postMessage('restore');choose('system');return;
 }
 if(act==='tun'){
  if(state.running&&state.mode==='tun'){send('start',{mode:'follow'});return;}
  if(state.platform?.windows&&!state.platform?.admin){
   host?.postMessage('restore');toast(t('mode_tun')+' · '+t('sw_need_admin'),true);return;
  }
  send('start',{mode:'tun'});return;
 }
 if(act==='policy'){
  if(state.mode==='follow')return;
  const next=String(m.value||'');
  if(!actions.includes(next)||state.default===next)return;
  const curLines=ruleDirty?$('raw').value:(state.lines||'');
  send('rules',{lines:curLines,default:next});
 }
}
function updateStatusVisuals(running,mode){
 const orb=$('brandOrb');
 const isTun=running&&mode==='tun';
 orb.classList.toggle('on',running&&!isTun);
 orb.classList.toggle('tun',isTun);
 $('brandState').textContent=isTun?t('brand_tun'):(running?t('brand_on'):t('brand_off'));
 if(!browserMode){
   host?.postMessage(isTun?'status:tun':(running?'status:on':'status:off'));
 }else{
   let link=document.querySelector('link[rel="icon"]');
   if(!link){link=document.createElement('link');link.rel='icon';document.head.appendChild(link);}
   const ring=isTun?'#38bdf8':(running?'#34d399':'#94a3b8');
   const dot=isTun?'#38bdf8':(running?'#10b981':'#64748b');
   const drawFav=img=>{
     const c=document.createElement('canvas');c.width=64;c.height=64;
     const g=c.getContext('2d');
     g.strokeStyle=ring;g.lineWidth=4.6;g.beginPath();g.arc(32,32,28.5,0,Math.PI*2);g.stroke();
     g.save();g.beginPath();g.arc(32,32,25,0,Math.PI*2);g.clip();
     g.drawImage(img,7,7,50,50);
     if(!running){g.fillStyle='rgba(15,23,42,0.45)';g.fillRect(0,0,64,64);}
     g.restore();
     g.fillStyle='#0a1628';g.beginPath();g.arc(51.5,51.5,10,0,Math.PI*2);g.fill();
     g.fillStyle=dot;g.beginPath();g.arc(51.5,51.5,7.5,0,Math.PI*2);g.fill();
     link.href=c.toDataURL('image/png');
   };
   if(!window._birdImg){const im=new Image();im.onload=()=>{window._birdImg=im;drawFav(im);};im.src='/harbor.png';}
   else drawFav(window._birdImg);
 }
}
function render(){
 applyAppearance();
 if(state.lines===$('raw').value&&state.default===$('default').value)ruleDirty=false;
 if((state.portMode||'auto')===$('portMode').value&&(state.speedRegion||'')===$('autoRegion').value&&state.target===$('target').value&&state.preferredPort===Number($('port').value)&&state.auto===$('auto').checked&&state.automatic===$('automatic').checked&&!!state.autoFast===$('autoFast').checked&&(state.fallback??true)===$('fallback').checked&&(!$('setAutoTakeover')||!!state.autoTakeover===$('setAutoTakeover').checked))settingsDirty=false;
 if($('settingsDirtyBadge'))$('settingsDirtyBadge').hidden=!settingsDirty;
 const s=state,follow=s.mode==='follow';
 const node=s.nodes[s.active];
 const rust=s.engine==='rust';
 $('dnsSettings').hidden=!rust;
 const dnsKey=[rust,s.dnsMode,s.dnsPort,s.doh].join('/');
 if($('dnsSettings').dataset.key!==dnsKey){
   $('dnsSettings').dataset.key=dnsKey;
   $('dnsMode').value=s.dnsMode||'off';
   $('dnsPort').value=s.dnsPort||1053;
   $('dnsDoh').value=s.doh||'';
 }
 $('dnsApply').disabled=s.busy;
 $('engineStatus').textContent=(t(s.running?'status_on':'selected')+' · ')+(rust?'HarborWing Core':'Mihomo');
 $('engineM').setAttribute('aria-pressed',String(!rust));
 $('engineR').setAttribute('aria-pressed',String(rust));
 const caps=s.platform;
 $('platformStatus').hidden=!caps;
 if(caps)$('platformStatus').textContent='Rust · '+t('proc_route')+' · '+t(caps.process?'available':'limited')+
   (caps.windows?' / Wintun '+t(caps.driver?'available':'missing')+' / '+(caps.admin?t('admin'):'TUN · '+t('sw_need_admin')):macDesktop?' / macOS utun · '+t('auth_on'):' / '+t('no_tun'));
 $('engineM').hidden=!!s.rustOnly;
 $('engineR').style.gridColumn=s.rustOnly?'1 / -1':'';
 $('engineM').disabled=s.rustOnly||s.busy||!rust;
 $('engineR').disabled=s.busy||rust||!s.rustAvailable;
 $('engineNote').textContent=t(s.rustOnly?'core_only':s.rustAvailable?'core_note':'core_missing')+(caps?.windows&&(s.rustOnly||s.rustAvailable)?' '+t('core_win'):'');
 if(s.nodes.length){
   const failed=s.nodes.filter(n=>n.rustIssue).length;
   $('engineNote').textContent+=' '+t('core_check',{n:s.nodes.length-failed,total:s.nodes.length})+' · '+(failed?t('core_skip',{n:failed}):t('core_probe'));
 }
 $('status').textContent=s.busy?t('status_busy'):s.running?t('status_on'):t('status_off');
 $('status').className=s.running?'green':'';
 $('power').disabled=s.busy;
 $('power').title=s.running?t('power_tip_on'):t('power_tip_off');
 drawPowerDial(s.running,s.busy);
 updateStatusVisuals(s.running,s.mode);
 $('online').textContent=(s.running?t('hero_on'):t('hero_off'))+' · '+(rust?'Rust':'Mihomo');
 $('home').classList.toggle('off',!s.running);
 $('active').textContent=follow?modeTitle('follow'):s.default==='PROXY'?(node?.name||(t('node_pick'))):actTitle(s.default);
 const upstream=s.upstream==='系统直连'?t('system_direct'):s.upstream;
 $('route').textContent=(follow?(upstream?t('upstream')+' · '+upstream+(s.bypassCount?' · '+t('exceptions',{n:s.bypassCount}):''):modeDesc('follow')):modeTitle(s.mode)+' / '+(s.health||t('by_rules')))+(s.portShifted?' · '+t('shifted',{port:s.port}):'');
 $('route').title=$('route').textContent;
 $('effectiveMode').innerHTML=[[t('ports_active'),s.running],[t('mode_system'),s.systemActive],[t('mode_tun'),s.running&&s.mode==='tun']].map(([name,on])=>'<span class="tag '+(on?'green':'')+'">'+esc(name)+' · '+t(on?'state_on':'dns_off')+'</span>').join('');
 if(page==='clinic')showServiceCheck();
 $('local').innerHTML=icon('settings',15)+'127.0.0.1:'+(s.port||s.preferredPort||7890);
 $('local').title=t('ports_title');
 $('local').setAttribute('aria-label',t('ports_edit')+' · '+$('local').textContent);
 $('local').disabled=!!s.busy;
 $('copyPort').hidden=!s.running;
 $('copyPort').innerHTML=icon('copy',15);
 $('copyPort').title=t('ports_copy');
 $('copyPort').setAttribute('aria-label',t('ports_copy'));
 $('launchSummary').textContent=t('ports_start')+' · '+t('ports_'+(s.startupMode||'manual'));
 $('modeBtn').innerHTML=icon('change',16)+t('hero_mode');
 if($('tempPauseBtn')){
  $('tempPauseBtn').innerHTML=icon('clock',15)+t('temp_pause_btn');
  $('tempPauseBtn').disabled=s.busy;
  $('tempPauseBtn').hidden=!!s.tempOps?.pause;
 }
 const occ=s.portOccupant;
 const showTakeover=!!(!(s.running&&s.mode==='system')&&occ&&occ.stoppable&&(s.portShifted||follow||(!s.running&&s.systemProxyOwner)||s.mode==='local'));
 if($('takeoverBtn')){
  $('takeoverBtn').hidden=!showTakeover;
  $('takeoverBtn').innerHTML=icon('shield',15)+t('hero_takeover',{port:occ?occ.port:''});
  $('takeoverBtn').title=occ?t('proxy_busy',occ):'';
  $('takeoverBtn').disabled=s.busy;
 }
 $('importSysBtn').hidden=!(follow&&s.upstream&&s.upstream!=='系统直连');
 $('importSysBtn').innerHTML=icon('subs',15)+t('hero_import_sys');
 $('importSysBtn').disabled=s.busy;
 $('rotateBtn').hidden=s.nodes.length<2;
 $('rotateBtn').innerHTML=icon('spark',15)+t('hero_rotate');
 $('rotateBtn').disabled=s.busy||s.nodes.length<2;
 $('diagnoseBtn').innerHTML=icon('shield',15)+t('hero_diag');
 $('diagnoseBtn').disabled=s.busy;
 const sysHint=s.mode==='system'&&s.running?t('sw_taken'):(s.systemProxyOwner==='PAC'?t('sw_pac'):(s.systemProxyOwner?t('sw_occupied',{owner:s.systemProxyOwner}):''));
 const tunHint=s.mode==='tun'&&s.running?t('sw_enabled'):(s.platform?.windows&&!s.platform?.admin?t('sw_need_admin'):'');
 const autoHint=s.automatic?t('sw_enabled'):(s.nodes.length<2?t('sw_need_nodes'):'');
 $('switches').innerHTML=[['system',t('sw_system'),'pc',s.mode==='system'&&s.running,sysHint],['tun',t('sw_tun'),'shield',s.mode==='tun'&&s.running,tunHint],['automatic',t('sw_auto'),'pulse',s.automatic,autoHint]].map(([op,title,glyph,on,hint])=>'<button role="switch" aria-checked="'+!!on+'" class="switch" data-do="'+op+'" '+(s.busy?'disabled':'')+'>'+icon(glyph)+'<span class="sw-label"><span>'+title+'</span>'+(hint?'<small>'+esc(hint)+'</small>':'')+'</span><i></i></button>').join('');
 $('recovery').hidden=!s.recovery;
 $('systemInfo').textContent=(upstream?t('upstream')+' · '+upstream+' / ':'')+t(macDesktop?'tray_mac':tray?'tray_ready':'tray_bar')+(s.health?' / '+s.health:'');
 if(!ruleDirty){$('raw').value=s.lines||'';$('default').value=s.default;drawRules()}
 renderPresets();
 if(!settingsDirty){$('portMode').value=s.portMode||'auto';$('autoRegion').value=s.speedRegion||'';$('target').value=s.target||'';$('port').value=s.preferredPort||7890;$('auto').checked=s.auto;$('automatic').checked=s.automatic;$('autoFast').checked=!!s.autoFast;$('fallback').checked=s.fallback??true;if($('setAutoTakeover'))$('setAutoTakeover').checked=!!s.autoTakeover;}
 if($('autoTakeoverRow'))$('autoTakeoverRow').hidden=!s.platform?.windows;
 if($('autoTakeoverHint'))$('autoTakeoverHint').hidden=!s.platform?.windows;
 $('autostart').checked=!!s.autostart;
 if($('autostartBlockedRow'))$('autostartBlockedRow').hidden=!s.autostartBlocked;
 if($('autostartSilent')){$('autostartSilent').checked=s.autostartSilent!==false;$('autostartSilent').disabled=!s.autostart;}
 if($('autostartSilentRow')){$('autostartSilentRow').hidden=!s.platform?.windows;$('autostartSilentRow').classList.toggle('is-muted',!s.autostart);}
 if($('autostartElevated')){$('autostartElevated').checked=!!s.autostartElevated;}
 if($('autostartElevatedRow')){$('autostartElevatedRow').hidden=!s.platform?.windows;}
 if($('startupModeSelect')){
  const sysOpt=$('startupModeSelect').querySelector('option[value="system"]');if(sysOpt)sysOpt.hidden=!s.platform?.windows;
  const tunOpt=$('startupModeSelect').querySelector('option[value="tun"]');if(tunOpt)tunOpt.hidden=!s.platform?.windows;
  $('startupModeSelect').value=s.startupMode||'manual';
 }
 if($('autostartTip'))$('autostartTip').hidden=!s.platform?.windows;
 if(previousStart!==s.started){
    frozen=null;pause=false;$('pause').textContent=t('conn_pause');oldSample=null;history=[];chHistory={};chLatest={};previousStart=s.started;
    stats({at:Date.now()/1000,up:0,down:0,rows:[],count:0,channels:{}});
    history=[];chHistory={};oldSample=null;plot();
 }
 $('sourceList').innerHTML=s.sources.map((sub,i)=>drawSubCard(sub,i)).join('')||'<p class="small">'+esc(t('sub_empty'))+'</p>';
 if($('subCountBadge'))$('subCountBadge').textContent=s.sources.length?String(s.sources.length):'0';
 if($('appVersionBadge'))$('appVersionBadge').textContent=s.appVersion?('v'+String(s.appVersion).replace(/^v/,'')):'';
 const gs=$('geoStatusList');
 if(gs)gs.innerHTML=(s.geoStatus||[]).map(g=>'<span class="tag '+(g.installed?'green':'')+'">'+esc(I18N[getLang()][g.key]||g.label)+' · '+(g.installed?(t('usage_count',{n:g.count.toLocaleString(document.documentElement.lang)})):t('geo_builtin'))+'</span>').join('');
 const rsl=$('ruleSourceList');
 if(rsl)rsl.innerHTML=(s.ruleSources||[]).map(r=>'<div class="item wrap"><span class="'+(r.enabled?'tag green':'tag')+'">'+esc(actionLabel(r.action)||r.action)+'</span><span><strong>'+esc(r.name)+'</strong><br><small>'+esc(r.domain)+' · '+t('usage_count',{n:r.count})+(r.updated?' · '+new Date(r.updated*1000).toLocaleString():'')+'</small></span><button class="right" data-do="rsToggle" data-arg="'+esc(r.id)+'">'+(t(r.enabled?'sw_enabled':'disable'))+'</button><button data-do="rsAuto" data-arg="'+esc(r.id)+'">'+(t(r.auto?'geo_auto':'manual'))+'</button><button data-do="rsRefresh" data-arg="'+esc(r.id)+'">'+t('clinic_refresh')+'</button><button class="bare" data-do="rsRemove" data-arg="'+esc(r.id)+'">'+t('ch_del')+'</button></div>').join('')||'<p class="small">'+t('geo_empty')+'</p>';
 portHint();regionChoices();drawPolicyBar();updateHeroDelay();drawRailCard();
 paintTheme();fillActionSelect();clock();drawChannels();drawNodes();drawBypass();drawApps();drawLogs();drawAdvanced();
 applyExtensions();drawExtensions();drawSnapshots();drawTempOps();drawScenes();applyHomeLayout();drawHomeWidgets();
 if(ruleDirty)drawRules();
 if(page==='clinic'){drawClinic();drawClinicHealth(true);drawIncidents(true)}
 if(page==='connections'){drawChannelMonitor();drawConnections();drawUsage();if(trafficTab==='globe')updateGlobeData();}
}
const channelGlyphs={
 antigravity:'spark',gemini:'spark',openai:'chat',claude:'brain',copilot:'spark',ai:'layers',
 youtube:'pulse',netflix:'pulse',tiktok:'pulse',bilibili:'pulse',douyin:'pulse',
 telegram:'chat',twitter:'chat',whatsapp:'chat',
 steam:'bolt',github:'rules',microsoft:'pc',apple:'shield',google:'globe',download:'down',cloud_drive:'down'
};
const chBrandNames={bilibili:'Bilibili',douyin:'Douyin',microsoft:'Microsoft',apple:'Apple',google:'Google'};
function chDisplayName(c){
 if(!c)return '';
 if(getLang()==='zh'||!c.preset)return c.name;
 if(c.id==='ai'||c.id==='download'||c.id==='cloud_drive')return t('ch_'+c.id);
 return chBrandNames[c.id]||c.name;
}
function actionLabel(act){
 const up=String(act||'').toUpperCase();
 if(actions.includes(up))return actTitle(up);
 if(up.startsWith('REGION:')){
   const code=up.slice(7);
   if(code==='AI'||code==='MO')return regionLabel(code);
   return t('region')+' · '+regionLabel(code);
 }
 if(/^N\d+$/.test(up)){
   const n=state.nodes[Number(up.slice(1))];
   return t('node')+' · '+(n?n.name:up);
 }
 return '';
}
function actionTagClass(act,off){
 if(off)return 'tag';
 const up=String(act||'').toUpperCase();
 if(up.startsWith('REGION:'))return 'tag route-region';
 if(/^N\d+$/.test(up))return 'tag route-node';
 if(up==='BLOCK')return 'tag bad-tag';
 return 'tag';
}
function exitOptionsHtml(selectedVal,ruleOrder=false){
 const base=(ruleOrder?['BLOCK','DIRECT','PROXY']:['PROXY','DIRECT','BLOCK']).map(v=>[v,v==='PROXY'?t(ruleOrder?'main_node':'grp_follow'):actTitle(v)]);
 let html='<optgroup label="'+t('base_exit')+'">'+base.map(([v,l])=>'<option value="'+v+'"'+(selectedVal===v?' selected':'')+'>'+l+'</option>').join('')+'</optgroup>';
 const regs=state.regions||[];
 html+='<option value="REGION:AI"'+(selectedVal==='REGION:AI'?' selected':'')+'>'+esc(t('ai_smart'))+'</option>';
 if(regs.length){
   html+='<optgroup label="'+t('region_best')+'">'+regs.map(r=>{
     const v='REGION:'+r.code;
     return '<option value="'+v+'"'+(selectedVal===v?' selected':'')+'>'+t('region')+' · '+esc(regionLabel(r.code))+' ('+t('nodes_count',{n:r.indices.length})+')</option>';
   }).join('')+'</optgroup>';
 }
 if(state.nodes.length){
   html+='<optgroup label="'+t('pin_node')+'">'+state.nodes.map((n,i)=>{
     const v='N'+i;
     return '<option value="'+v+'"'+(selectedVal===v?' selected':'')+'>'+t('node')+' · '+esc(n.name)+'</option>';
   }).join('')+'</optgroup>';
 }
 return html;
}
function fillActionSelect(){
 const sel=$('action');if(!sel)return;
 const prev=sel.value||'BLOCK';
 sel.innerHTML=exitOptionsHtml(prev,true);
 if(![...sel.options].some(o=>o.value===prev))sel.value='BLOCK';
}
function showAiHint(chs){
 const regionOf=i=>(state.regions||[]).find(r=>r.indices.includes(i))?.code;
 if((state.running&&state.mode==='follow')||regionOf(state.active)!=='HK')return false;
 return !chs.some(c=>{
  if(!c.enabled||!['ai','openai','gemini'].includes(c.preset))return false;
  const ex=c.exit||'PROXY';
  const code=ex.startsWith('REGION:')?ex.slice(7):/^N\d+$/.test(ex)?regionOf(Number(ex.slice(1))):'';
  return code&&code!=='HK'&&code!=='MO';
 });
}
function drawChannels(){
 const grid=$('channelGrid'),tabs=$('groupTabs'),card=$('channelsCard'),badge=$('channelBadge'),tog=$('channelToggle');
 if(!grid||!tabs)return;
 const chs=state.channels||[];
 $('aiHint').hidden=!showAiHint(chs);
 if(activeGroup&&!chs.some(c=>c.id===activeGroup)){activeGroup='';prefSet('hw_active_grp','');}
 const enabledChs=chs.filter(c=>c.enabled);
 const enabledCount=enabledChs.length;
 if(badge){
  badge.textContent=enabledCount?t('ch_enabled',{on:enabledCount,total:chs.length}):t('ch_total',{total:chs.length});
  badge.className='tag '+(enabledCount?'green':'');
 }
 if(card)card.classList.toggle('is-collapsed',channelsCollapsed);
 if(tog){
  tog.setAttribute('aria-expanded',String(!channelsCollapsed));
  tog.innerHTML=(channelsCollapsed?t('ch_expand'):t('ch_collapse'))+icon('chevron',15);
 }
 if(!tabs.dataset.wheelBound){
  tabs.dataset.wheelBound='1';
  tabs.addEventListener('wheel',e=>{if(Math.abs(e.deltaY)>Math.abs(e.deltaX)&&tabs.scrollWidth>tabs.clientWidth){e.preventDefault();tabs.scrollLeft+=e.deltaY;}},{passive:false});
 }
 const mainTab='<button type="button" role="tab" aria-selected="'+(activeGroup==='')+'" class="group-tab'+(activeGroup===''?' active':'')+'" data-do="pickGroup" data-arg="">'+(state.running?'<i class="gt-dot"></i>':'')+esc(t('grp_main'))+'</button>';
 const chTabs=chs.map(c=>{
  const sel=activeGroup===c.id;
  const routeHint=c.enabled?(actionLabel(c.exit||'PROXY')||t('act_PROXY')):t('grp_follow');
  return '<button type="button" role="tab" aria-selected="'+sel+'" class="group-tab'+(sel?' active':'')+(c.enabled?' on':'')+'" data-do="pickGroup" data-arg="'+esc(c.id)+'" title="'+esc(chDisplayName(c)+' · '+routeHint)+'">'+(c.enabled?'<i class="gt-dot"></i>':'')+esc(chDisplayName(c))+'</button>';
 }).join('');
 tabs.innerHTML=mainTab+chTabs;
 grid.hidden=channelsCollapsed;
 if(channelsCollapsed)return;
 if(!activeGroup){
  if(enabledChs.length){
   grid.innerHTML='<div class="gp-row"><span class="small">'+esc(t('grp_active_overrides'))+'</span><div class="gp-pills">'+enabledChs.map(c=>'<button type="button" class="gp-pill active" data-do="pickGroup" data-arg="'+esc(c.id)+'"><span>'+esc(chDisplayName(c))+'</span><span class="gp-exit">· '+esc(actionLabel(c.exit||'PROXY'))+'</span></button>').join('')+'</div></div>';
  }else{
   grid.innerHTML='<p class="gp-hint">'+esc(t('grp_main_hint'))+'</p>';
  }
  return;
 }
 const ch=chs.find(c=>c.id===activeGroup);
 if(!ch)return;
 const glyph=channelGlyphs[ch.preset]||'rules';
 const on=!!ch.enabled;
 const curExit=ch.exit||'PROXY';
 const routeLbl=on?(actionLabel(curExit)||t('act_PROXY')):t('grp_follow');
 const rotBtn=state.nodes.length>=2?'<button type="button" class="bare" data-do="rotateChannel" data-ch="'+esc(ch.id)+'">'+esc(t('ch_rotate'))+'</button>':'';
 const editBtn='<button type="button" class="bare" data-do="editChDomains" data-ch="'+esc(ch.id)+'">'+esc(t('grp_edit_doms'))+'</button>';
 const removeBtn=ch.preset?'':'<button type="button" class="bare" data-do="removeChannel" data-ch="'+esc(ch.id)+'">'+esc(t('ch_del'))+'</button>';
 const liveBtn='<button type="button" class="ch-card-live" id="chLive_'+esc(ch.id)+'" data-do="inspectChannel" data-ch="'+esc(ch.id)+'" hidden></button>';
 const aiPill=['ai','gemini','antigravity','openai','claude','copilot'].includes(ch.preset)
  ?'<button type="button" class="gp-pill ai-policy'+(on&&curExit==='REGION:AI'?' active':'')+'" data-do="setGroupPolicy" data-arg="REGION:AI" title="'+esc(t('ai_policy'))+'">'+esc(t('ai_smart'))+'</button>':'';
 const regPills=(state.regions||[]).map(r=>{
  const val='REGION:'+r.code;
  const active=on&&curExit===val;
  return '<button type="button" class="gp-pill'+(active?' active':'')+'" data-do="setGroupPolicy" data-arg="'+val+'">'+(regionFlags[r.code]?regionFlags[r.code]+' ':'')+esc(regionLabel(r.code))+'</button>';
 }).join('');
 const policyPills='<button type="button" class="gp-pill'+(!on?' active':'')+'" data-do="setGroupPolicy" data-arg="PROXY">'+esc(t('grp_follow'))+'</button>'
  +'<button type="button" class="gp-pill'+(on&&curExit==='DIRECT'?' active-direct':'')+'" data-do="setGroupPolicy" data-arg="DIRECT">'+esc(t('grp_direct'))+'</button>'
  +'<button type="button" class="gp-pill'+(on&&curExit==='BLOCK'?' active-block':'')+'" data-do="setGroupPolicy" data-arg="BLOCK">'+esc(t('grp_block'))+'</button>'
  +aiPill+regPills;
 grid.innerHTML='<div class="gp-row"><span class="ch-icon" style="width:30px;height:30px">'+icon(glyph,16)+'</span><strong>'+esc(chDisplayName(ch))+'</strong><span class="tag '+(on?'green':'')+'">'+esc(routeLbl)+'</span><span class="right row">'+editBtn+rotBtn+removeBtn+'<button class="ch-toggle" role="switch" aria-checked="'+on+'" data-do="toggleChannel" data-ch="'+esc(ch.id)+'"><i></i></button></span></div>'
  +liveBtn
  +(ch.preset==='antigravity'?'<p class="gp-hint">'+esc(t('usage_policy'))+'</p>':'')
  +'<div class="gp-pills">'+policyPills+'</div>';
 updateChannelCardBadges();
}
function portHint(){
 const mode=$('portMode').value||'auto';
 const parts=state.running?[t('ports_active')+' '+state.port]:[];
 if(mode==='inherit')parts.push(t('ports_original')+' '+(state.inheritedPort||t('ports_unknown')));
 if(state.portShifted)parts.push(t('ports_target')+' '+state.portTarget);
 parts.push(t('ports_'+mode+'_tip'));
 $('portHint').textContent=parts.join(' · ');
 $('retryPort').hidden=!state.running||(!state.portShifted&&mode!=='inherit');
 $('retryPort').disabled=state.busy||settingsDirty;
 $('retryPort').textContent=t('ports_retry');
 $('retryPort').title=settingsDirty?t('ports_busy'):t('ports_retry');
}
function openPortDialog(){
 if(settingsDirty)return toast(t('ports_busy'),true);
 const startup=state.startupMode||'manual';
 const choices=['manual','last','local','follow'];
 if(state.platform?.windows)choices.push('system','tun');
 const options=(keys,prefix)=>keys.map(k=>'<option value="'+k+'">'+esc(t(prefix+k))+'</option>').join('');
 modal(t('ports_title'),'<div class="port-editor">'
   +'<div class="port-status"><span>'+t(state.running?'ports_active':'ports_idle')+'</span><strong>127.0.0.1:'+(state.port||state.preferredPort||7890)+'</strong></div>'
   +'<p class="small">'+t('ports_desc')+'</p>'
   +'<label for="editPort">'+t('ports_label')+'</label><div class="row"><input id="editPort" inputmode="numeric" maxlength="5" autocomplete="off" aria-describedby="portError">'+btn('portReset',t('ports_reset'),'bare')+'</div>'
   +'<div id="portError" role="alert" hidden></div>'
   +'<label for="editPolicy">'+t('set_port_mode')+'</label><select id="editPolicy">'+options(['auto','fixed','inherit'],'pm_')+'</select><p class="small" id="policyHelp"></p>'
   +'<label for="editStartup">'+t('ports_start')+'</label><select id="editStartup">'+options(choices,'ports_')+'</select><p class="small" id="startupHelp"></p>'
   +(state.platform?.windows?'<label class="manual-permission"><input id="autoTakeover" type="checkbox"'+(state.autoTakeover?' checked':'')+'>'+t('proxy_allow')+'</label><p class="small">'+t('proxy_guard')+'</p>':'')
   +(state.running?'<p class="small">'+t('ports_reconnect')+'</p>':'')
   +'<div class="row wrap">'+btn('dismiss',t('ports_cancel'),'right')+btn('portSave',t('ports_apply'),'primary')+'</div></div>');
 $('editPort').value=state.preferredPort||7890;
 $('editPolicy').value=state.portMode||'auto';
 $('editStartup').value=choices.includes(startup)?startup:'manual';
 $('editPort').oninput=$('editPolicy').onchange=$('editStartup').onchange=validatePortDialog;
 $('editPort').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();click('portSave')}};
 $('editPort').select();
 validatePortDialog();
}
function validatePortDialog(){
 const raw=$('editPort').value, port=Number(raw);
 const invalid=!/^[0-9]{1,5}$/.test(raw)||port<1||port>65535;
 const conflict=port===state.managementPort||(state.engine==='rust'&&state.dnsMode!=='off'&&port===state.dnsPort);
 const error=invalid?t('ports_invalid'):conflict?t('ports_conflict'):'';
 $('portError').hidden=!error;
 $('portError').textContent=error;
 $('editPort').setAttribute('aria-invalid',String(!!error));
 $('policyHelp').textContent=t('ports_'+$('editPolicy').value+'_tip');
 $('startupHelp').textContent=t('ports_'+$('editStartup').value+'_tip');
 $('modalBody').querySelector('[data-do=portSave]').disabled=!!error;
 return !error;
}
function regionChoices(){
 const el=$('speedArea'), value=el.value;
 const choices=(state.regions||[]).map(r=>[r.code,regionLabel(r.code)+' ('+r.indices.length+')']);
 if(value&&!choices.some(([code])=>code===value))choices.push([value,regionLabel(value)+' (0)']);
 const key=getLang()+JSON.stringify(choices);
 if(el.dataset.key===key)return;
 el.dataset.key=key;
 el.replaceChildren(new Option(t('nodes_all_regions'),''),...choices.map(([code,label])=>new Option(label,code)));
 el.value=value;
}
function probeHost(){
 try{return new URL(state.target).hostname}catch{return ''}
}
function probeView(i){
 const result=probeResult(i),at=state.probeTimes?.[i];
 if(at)result.title=[result.title,probeHost(),new Date(at*1000).toLocaleString(document.documentElement.lang)].filter(Boolean).join(' · ');
 return result;
}
function probeResult(i){
 const d=state.delays[i],issue=state.probeIssues?.[i];
 if(d>0){
  const tone=d<=150?'ok':(d<=300?'warn':'slow');
  return {tone,text:d+' ms',title:t('probe_ok')};
 }
 if(d!==-1)return {tone:'idle',text:'',title:''};
 if(issue==='unsupported')return {tone:'idle',text:t('probe_skipped'),title:t('probe_unsupported')};
 const code=/^http_([1-5]\d{2})$/.exec(issue)?.[1];
 const label={timeout:'nodes_timeout',connect:'probe_connect',tls:'probe_tls'}[issue];
 const text=code?'HTTP '+code:t(label||'probe_fail');
 const detail={response:'probe_response',target:'probe_target',cooldown:'probe_cooldown',timeout:'probe_limit'}[issue];
 const reason=code?t('probe_http',{code}):detail?t(detail):text;
 return {tone:code||issue==='tls'?'warn':'failed',text,title:reason+' · '+t('probe_hint')};
}
function protoClass(t){
 const k=String(t||'').toLowerCase();
 if(k==='vless'||k==='anytls')return 'proto-vless';
 if(k==='vmess'||k==='tuic')return 'proto-vmess';
 if(k==='ss'||k==='ssr'||k==='wireguard')return 'proto-ss';
 if(k==='hysteria2'||k==='hysteria')return 'proto-hy2';
 if(k==='trojan')return 'proto-trojan';
 return 'proto-http';
}
function updateProbeBar(){
 const bar=$('probeBar'),fill=$('probeBarFill');if(!bar||!fill)return;
 bar.hidden=!state.testing;
 if(state.testing){
  const pct=state.speedTotal>0?Math.min(100,Math.max(4,Math.round((state.speedDone/state.speedTotal)*100))):12;
  fill.style.width=pct+'%';
 }
}
function drawRegionChips(){
 const wrap=$('regionChips');if(!wrap)return;
 const regs=state.regions||[];
 if(!regs.length){wrap.hidden=true;wrap.innerHTML='';return;}
 wrap.hidden=false;
 const cur=$('speedArea').value;
 const chips=[['',t('nodes_all'),state.nodes.length,'🌐'],...regs.map(r=>[r.code,regionLabel(r.code),r.indices.length,regionFlags[r.code]||''])];
 wrap.innerHTML=chips.map(([code,label,cnt,flag])=>'<button type="button" role="tab" aria-selected="'+(cur===code)+'" class="region-chip '+(cur===code?'active':'')+'" data-do="pickRegion" data-arg="'+esc(code)+'">'+(flag?'<span class="r-flag">'+flag+'</span>':'')+'<span>'+esc(label)+'</span><em>'+cnt+'</em></button>').join('');
}
function probeRate(h){
 if(!h?.total)return '';
 const cls=h.loss===0?'ok':(h.loss<50?'warn':'slow');
 return '<span title="'+esc(t('probe_rate',h))+'" class="delay-pill stab-pill '+cls+'">'+(100-h.loss)+'%</span>';
}
function updateDelay(m){
 state.delays[m.index]=m.delay;
 (state.probeTimes??={})[m.index]=m.at;
 state.probeIssues??={};
 if(m.issue)state.probeIssues[m.index]=m.issue;
 else delete state.probeIssues[m.index];
 if(m.health)state.nodeHealth[m.index]=m.health;
 state.speedDone=m.speedDone;
 if(m.index===state.active)updateHeroDelay();
 updateProbeBar();
 if(page!=='nodes')return;
 const pill=$('nodeDelay'+m.index);
 const result=probeView(m.index);
 if(pill){pill.textContent=result.text;pill.className='delay-pill '+result.tone;pill.title=result.title}
 const sig=$('nodeSig'+m.index);
 if(sig){
  sig.innerHTML=signalBars(m.delay,result.tone);
  if(m.health){
   sig.parentElement.querySelector('.stab-pill')?.remove();
   sig.insertAdjacentHTML('beforebegin',probeRate(m.health));
  }
 }
 $('nodeCount').textContent=progressText();
}
function progressText(){
 return t('nodes_progress',{scope:state.speedScope||'',done:state.speedDone,total:state.speedTotal});
}
function fmtAgo(ts){
 if(!ts)return '';
 const diff=Math.max(0,Math.floor(Date.now()/1000-ts));
 if(diff<90)return t('sub_just_now');
 if(diff<3600)return t('sub_mins_ago',{n:Math.floor(diff/60)});
 if(diff<86400)return t('sub_hours_ago',{n:Math.floor(diff/3600)});
 return t('sub_days_ago',{n:Math.floor(diff/86400)});
}
function drawSubCard(sub,i){
 const u=sub.usage;
 let usageHtml='';
 if(u&&u.total>0){
  const used=(u.upload||0)+(u.download||0);
  const pct=Math.min(100,Math.max(0,Math.round((used/u.total)*100)));
  const barCls=pct>=90?'danger':(pct>=75?'warn':'');
  let expTag='';
  if(u.expire>0){
   const d=new Date(u.expire*1000);
   const days=Math.ceil((u.expire*1000-Date.now())/86400000);
   const dateStr=d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');
   expTag='<span class="tag '+(days<=0?'bad-tag':(days<=7?'amber':'green'))+'">'+(days<=0?t('sub_expired'):(t('sub_expire',{date:dateStr})+' · '+t('sub_days_left',{days})))+'</span>';
  }
  usageHtml='<div class="sub-usage"><div class="sub-usage-meta"><span>'+esc(fmt(used)+' / '+fmt(u.total))+'</span><span class="right">'+pct+'%</span>'+expTag+'</div><div class="sub-bar"><i class="'+barCls+'" style="width:'+pct+'%"></i></div></div>';
 }else if(u&&(u.remainText||u.expireText)){
  usageHtml='<div class="sub-usage"><div class="sub-usage-meta">'+(u.remainText?'<span class="tag green">'+esc(t('sub_remain',{remain:u.remainText}))+'</span>':'')+(u.expireText?'<span class="tag">'+esc(t('sub_expire',{date:u.expireText}))+'</span>':'')+'</div></div>';
 }
 const active=!!sub.active;
 const acts=(sub.hasUrl?'<button type="button" class="bare" data-do="refresh" data-arg="'+i+'" title="'+esc(t('sub_refresh_now'))+'">↻</button><button type="button" class="bare" data-do="copySourceUrl" data-arg="'+i+'" title="'+esc(t('sub_copy_url'))+'">'+icon('copy',13)+'</button>':'')
   +'<button type="button" class="bare" data-do="renameSource" data-arg="'+esc(sub.id||String(i))+'" title="'+esc(t('sub_rename'))+'">✎</button>'
   +'<button type="button" class="bare" data-do="forget" data-arg="'+i+'" title="'+esc(t('sub_forget'))+'">✕</button>';
 const ago=fmtAgo(sub.updated);
 const dom=sub.domain||t('local_config');
 const prevHtml=sub.preview?'<div class="sub-card-preview" title="'+esc(sub.preview)+'">'+esc(sub.preview)+'</div>':'';
 return '<div class="sub-card'+(active?' active':'')+'" data-do="selectSource" data-arg="'+esc(sub.id||String(i))+'" role="button" tabindex="0">'
   +'<div class="sub-card-head"><span class="sub-card-title">'+esc(sub.name||dom)+'</span>'+(active?'<span class="tag green">'+esc(t('sub_active'))+'</span>':'')+'<div class="sub-card-acts">'+acts+'</div></div>'
   +'<div class="sub-card-meta"><span class="sub-card-domain" title="'+esc(dom)+'">'+esc(dom)+'</span><span>'+esc(t('nodes_count',{n:sub.count}))+'</span>'+(ago?'<span class="right">'+esc(ago)+'</span>':'')+(sub.hasUrl?'<button type="button" class="q-btn" data-do="source" data-arg="'+i+'">'+esc(sub.auto?t('sub_auto_on'):t('sub_auto_off'))+'</button>':'')+'</div>'
   +prevHtml+usageHtml+'</div>';
}
const NODE_PINYIN_GROUPS=[
 ['香港','hk','xg','xianggang','hongkong'],
 ['日本','jp','rb','riben','dj','dongjing','tokyo','db','daban','osaka'],
 ['新加坡','狮城','獅城','sg','xjp','xinjiapo','shicheng','singapore'],
 ['台湾','台灣','tw','taiwan','tb','taibei','taipei'],
 ['美国','美國','us','mg','meiguo','lsj','losangeles','gg','guigu','ny','niuyue','xyt','seattle','dls','dallas','sj','sanjose','america'],
 ['韩国','韓國','kr','hg','hanguo','se','shouer','seoul','korea'],
 ['英国','英國','gb','uk','yg','yingguo','ld','lundun','london'],
 ['德国','德國','de','dg','deguo','flkf','frankfurt','germany'],
 ['法国','法國','fr','fg','faguo','bl','bali','paris','france'],
 ['荷兰','荷蘭','nl','hl','helan','ams','netherlands'],
 ['加拿大','ca','jnd','jianada','dld','toronto','wgh','vancouver','canada'],
 ['澳大利亚','澳洲','au','adly','az','aozhou','xn','xini','sydney','australia'],
 ['欧洲','歐洲','eu','oz','ouzhou','europe'],
 ['印度','in','yd','yindu','india'],
 ['俄罗斯','俄羅斯','ru','els','eluosi','russia'],
 ['澳门','澳門','mo','am','aomen','macau'],
 ['专线','專線','zx','zhuanxian','iepl','iplc'],
 ['游戏','遊戲','yx','youxi','game'],
 ['下载','下載','xz','xiazai','dl'],
 ['高速','gs','gaosu','fast'],
 ['低倍率','dbl','0.1','0.2','0.5','x0.'],
];
function nodeSearchText(n){
 const base=(String(n.name||'')+' '+String(n.type||'')+' '+String(n.server||'')+':'+String(n.port||'')).toLowerCase();
 let extra='';
 for(const grp of NODE_PINYIN_GROUPS){
  if(grp.some(tok=>base.includes(tok))){extra+=' '+grp.join(' ');}
 }
 return base+extra;
}
function filtered(){
 const area=$('speedArea').value;
 const members=new Set((state.regions||[]).find(r=>r.code===area)?.indices||[]);
 const terms=$('query').value.trim().toLowerCase().split(/\s+/).filter(Boolean);
 const list=state.nodes.map((n,i)=>({...n,i,d:state.delays[i]})).filter(n=>{
  if(area&&!members.has(n.i))return false;
  if(hideFailedNodes&&n.d===-1)return false;
  if(!terms.length)return true;
  const hay=nodeSearchText(n);
  return terms.every(q=>hay.includes(q));
 });
 const mode=$('sort').selectedIndex;
 list.sort((a,b)=>{
  if(!!a.pinned!==!!b.pinned)return a.pinned?-1:1;
  if(mode===1)return (a.d>0?a.d:Infinity)-(b.d>0?b.d:Infinity);
  if(mode===2)return a.name.localeCompare(b.name);
  return a.i-b.i;
 });
 return list;
}
function nodeScore(n){
 const h=(state.nodeHealth||{})[String(n.i)];
 if(!(n.d>0))return 1e9;
 return h?Math.floor((3*n.d+(h.avg||n.d))/4)+(h.jitter||0)+h.loss*20:n.d;
}
let nodeWindow=null,nodeFrame=0;
function queueNodeWindow(){
 if(!nodeWindow||page!=='nodes'||nodeFrame)return;
 nodeFrame=requestAnimationFrame(()=>{nodeFrame=0;if(page==='nodes'&&nodeWindow)paintNodeWindow()});
}
function paintNodeWindow(){
 const view=nodeWindow,grid=$('nodeGrid'),scroll=$('scroll');
 const large=view.list.length>96;
 let start=0,end=view.list.length,top=0,bottom=0;
 if(large){
   const gap=compactNodes?10:13,step=(compactNodes?110:150)+gap;
   const cols=Math.max(1,Math.floor((grid.clientWidth+gap)/((compactNodes?228:254)+gap)));
   const offset=scroll.getBoundingClientRect().top-grid.getBoundingClientRect().top;
   const rows=Math.ceil(view.list.length/cols);
   const first=Math.max(0,Math.min(rows-1,Math.floor(offset/step)-2));
   const last=Math.min(rows,Math.max(first+1,Math.ceil((offset+scroll.clientHeight)/step)+2));
   start=first*cols;end=Math.min(last*cols,end);top=first*step;bottom=(rows-last)*step;
 }
 if(view.start===start&&view.end===end&&view.top===top&&view.bottom===bottom)return;
 Object.assign(view,{start,end,top,bottom});
 const focused=document.activeElement,card=focused?.closest('.node');
 grid.classList.toggle('windowed',large);
 grid.style.paddingTop=top+'px';grid.style.paddingBottom=bottom+'px';
 grid.innerHTML=view.list.slice(start,end).map(view.card).join('')||empty('nodes',state.nodes.length?t('nodes_empty_match'):t('nodes_empty_none'),t('nodes_empty_note'),'<button data-page="subs" class="primary">'+t('nodes_go_subs')+'</button>');
 if(card){
   const next=grid.querySelector('[data-select-node="'+card.dataset.selectNode+'"]');
   (focused===card?next:next?.querySelector('[data-do="'+focused.dataset.do+'"]'))?.focus({preventScroll:true});
 }
}
function selectInScope(opts,group=activeGroup){
 if(state.busy)return;
 const ch=group&&(state.channels||[]).find(c=>c.id===group);
 if(group&&!ch)return;
 const scope={revision:state.routeRevision,scope:ch?'channel':'main',id:ch?ch.id:''};
 const dispatch=()=>send('select',{...scope,...opts});
 if(ch&&ch.enabled&&ch.exit?.startsWith('REGION:')&&Number.isInteger(opts.i)){
   modal(t('pin_node'),'<p>'+esc(t('replace_policy',{name:chDisplayName(ch),policy:actionLabel(ch.exit),node:state.nodes[opts.i].name}))+'</p>',dispatch);
 }else dispatch();
}
function drawNodes(){
 const list=filtered();
 const scoped=activeGroup||$('speedArea').value||$('query').value.trim();
 const probe=$('speedButton');
 const label=state.testing?t('nodes_probe_stop'):!list.length?t('nodes_probe_empty'):scoped?t('nodes_probe_scope',{n:list.length}):t('nodes_probe_all',{n:list.length});
 probe.setAttribute('aria-label',label);
 probe.classList.toggle('is-running',state.testing);
 probe.innerHTML=icon(state.testing?'probeStop':'bolt',21);
 probe.disabled=!state.testing&&!list.length;
 const db=$('densityBtn');
 if(db){
  db.innerHTML=icon(compactNodes?'grid':'compact',17);
  db.title=compactNodes?t('nodes_compact_on'):t('nodes_compact_off');
  db.setAttribute('aria-pressed',String(compactNodes));
 }
 drawRegionChips();
 updateProbeBar();
 const activeCh=activeGroup?(state.channels||[]).find(c=>c.id===activeGroup):null;
 $('nodeCount').textContent=state.testing?progressText():t('nodes_select',{shown:list.length,total:state.nodes.length});
 const target=activeCh?chDisplayName(activeCh):t('main_node');
 const chosen=activeCh?(activeCh.enabled?(activeCh.exit?.startsWith('REGION:')?state.regionChoices?.[activeCh.id]:/^N[0-9]+$/.test(activeCh.exit)?Number(activeCh.exit.slice(1)):null):null):(state.preferred??state.active);
 const proxyOn=state.running&&state.mode!=='follow';
 $('selectionTarget').textContent=target;
 const route=activeCh?(activeCh.enabled?actionLabel(activeCh.exit):t('grp_follow')):'';
 const labelNode=Number.isInteger(chosen)?state.nodes[chosen]?.name:'';
 $('selectionRoute').textContent=[route,(!activeCh||activeCh.exit?.startsWith('REGION:'))&&labelNode,
   !proxyOn&&t('save_only'),!activeCh&&proxyOn&&state.active!==chosen&&state.nodes[state.active]&&t('temporary',{name:state.nodes[state.active].name})].filter(Boolean).join(' · ');
 $('undoSelection').hidden=!state.canUndo;
 $('startSaved').hidden=proxyOn||!state.nodes.length;
 $('startSaved').textContent=t(state.running?'switch_local':'start_saved');
 $('fastButton').textContent=t('smart');
 $('fastButton').title=t('choose_target',{name:target})+' · '+t('smart_note');
 $('fastButton').setAttribute('aria-label',t('choose_target',{name:target}));
 $('fastButton').disabled=state.busy||!list.length;
 $('probeTarget').textContent=probeHost();
 const grid=$('nodeGrid');
 grid.classList.toggle('compact',compactNodes);
 nodeWindow={list,card:n=>{
    const selected=chosen===n.i||(!activeCh&&proxyOn&&state.default==='PROXY'&&n.i===state.active);
    const badge=!proxyOn?'preferred':activeCh?'grp_node_active':
      state.default!=='PROXY'||n.i!==state.active?'preferred':n.i===chosen?'nodes_active':'fallback_badge';
    const h=(state.nodeHealth||{})[String(n.i)];
    const result=probeView(n.i);
    const stab=probeRate(h);
    const testButton='<button type="button" class="probe" data-do="testOne" data-i="'+n.i+'" aria-label="'+esc(t('nodes_probe_one'))+'"'+(state.testing?' disabled':'')+'>'+icon('bolt',16)+'</button>';
    const pinTitle=n.pinned?t('nodes_unpin'):t('nodes_pin');
    const tools='<span class="node-tools"><button type="button" class="mini-icon" data-do="nodeDetail" data-i="'+n.i+'" title="'+esc(t('node_detail_tip'))+'" aria-label="'+esc(t('node_detail_tip'))+'">'+icon('connections',14)+'</button><button type="button" class="mini-icon '+(n.pinned?'pinned':'')+'" data-do="pin" data-i="'+n.i+'" title="'+esc(pinTitle)+'" aria-label="'+esc(pinTitle)+'">'+icon('star',14)+'</button><button type="button" class="mini-icon" data-do="rename" data-i="'+n.i+'" title="'+esc(t('nodes_rename'))+'" aria-label="'+esc(t('nodes_rename'))+'">'+icon('edit',14)+'</button><button type="button" class="mini-icon danger" data-do="remove" data-i="'+n.i+'" title="'+esc(t('nodes_remove'))+'" aria-label="'+esc(t('nodes_remove'))+'">'+icon('trash',14)+'</button></span>';
    const showRustWarn=(state.engine==='rust'||state.rustOnly)&&n.rustIssue;
    const rustWarn=showRustWarn?('<small class="rust-warning">'+(n.rustIssue.startsWith('Rust')?'':'Rust · ')+esc(n.rustIssue)+'</small>'):'';
    return '<article tabindex="0" class="node '+(selected?'selected':'')+(n.pinned?' pinned':'')+'" data-select-node="'+n.i+'" title="'+esc(n.name+' · '+n.server+':'+n.port)+'">'
      +'<div class="row node-head"><span class="tag proto-tag '+protoClass(n.type)+'">'+esc(n.type.toUpperCase())+'</span>'+(selected?'<span class="active-badge"><i></i>'+t(badge)+'</span>':'')+'<span class="right row probe-results">'+stab+'<span id="nodeSig'+n.i+'" class="sig-wrap">'+signalBars(state.delays[n.i],result.tone)+'</span><span id="nodeDelay'+n.i+'" class="delay-pill '+result.tone+'" title="'+esc(result.title)+'">'+esc(result.text)+'</span>'+testButton+'</span></div>'
      +'<div class="row node-title-row"><h3 title="'+esc(n.name)+'">'+esc(n.name)+'</h3>'+tools+'</div>'
      +'<div class="node-meta"><span class="small">'+esc(n.server)+':'+n.port+'</span>'+rustWarn+'</div>'
      +'</article>';
 }};
 paintNodeWindow();
}
function connRuleTarget(r,group){
 if(group){
   const app=String(r.app||'').trim();
   if(!app||app==='未知进程'||app==='系统'||app==='未识别'||/[,\\\/:\r\n\t]/.test(app))return '';
   return 'proc:'+app;
 }
 const raw=String(r.dest||'').trim();
 if(!raw)return '';
 const host=raw.startsWith('[')?raw.slice(1,raw.indexOf(']')):raw.replace(/:\d+$/,'');
 if(!host||host==='127.0.0.1'||host==='::1'||host==='localhost'||/\s/.test(host))return '';
 return host;
}
function quickBtns(target){
 if(!target)return '<span class="small">-</span>';
 const pick=state.nodes.length?'<button class="q-btn" data-do="pickRuleExit" data-target="'+esc(target)+'">'+t('conn_pick')+'</button>':'';
 const tmp='<button class="q-btn" data-do="tempRuleModal" data-target="'+esc(target)+'" title="'+esc(t('temp_rule_tip'))+'">'+t('temp_short')+'</button>';
 return '<div class="quick-acts">'
   +[['DIRECT',t('act_DIRECT')],['PROXY',t('act_PROXY')],['BLOCK',t('act_BLOCK')]].map(([act,lbl])=>'<button class="q-btn" data-do="quickRule" data-act="'+act+'" data-target="'+esc(target)+'">'+lbl+'</button>').join('')
   +tmp+pick+'</div>';
}
function drawClinic(){
 const el=$('clinicResult'),btn=$('clinicRunBtn');
 if(btn){btn.disabled=clinicLoading;btn.textContent=clinicLoading?t('clinic_running'):t('clinic_run');}
 if(!el)return;
 if(clinicLoading){
  el.innerHTML='<p class="gp-hint">'+esc(t('clinic_running'))+'</p>';
  return;
 }
 if(!clinicReport){
  el.innerHTML='<p class="gp-hint">'+esc(t('clinic_idle'))+'</p>';
  return;
 }
 const r=clinicReport,labels=r.translations?.[getLang()],v={...r.verdict};
 if(labels){v.title=labels.title;v.summary=labels.summary;}
 if(v.code==='ai_region_hk'){v.title=t('ai_title');v.summary=t('ai_summary');}
 const acts=(v.actions||[]).map((a,idx)=>'<button type="button" class="'+(idx===0?'primary':'')+'" data-do="clinicAct" data-arg="'+idx+'">'+esc(a.kind==='ai_smart'?t('ai_fix'):(labels?.actions[idx]??a.label))+'</button>').join('');
 const tempHint=(v.actions||[]).find(a=>a.kind==='rule_direct'||a.kind==='rule_proxy');
 const extraActs=(r.host&&tempHint?'<button type="button" data-do="clinicTempFix" data-arg="'+esc(tempHint.kind==='rule_direct'?'DIRECT':'PROXY')+'">'+esc(t('clinic_temp_fix'))+'</button>':'')
  +'<button type="button" class="bare" data-do="clinicCopyReport">'+esc(t('clinic_copy_report'))+'</button>';
 let diffHtml='';
 if(clinicPrevReport&&clinicPrevReport!==r&&clinicPrevReport.host&&clinicPrevReport.host===r.host){
  const pLab=clinicPrevReport.translations?.[getLang()];
  const pTitle=pLab?.title||clinicPrevReport.verdict?.title||'';
  const pMs=(clinicPrevReport.steps||[]).reduce((s,x)=>s+(Number(x.ms)||0),0);
  const cMs=(r.steps||[]).reduce((s,x)=>s+(Number(x.ms)||0),0);
  diffHtml='<div class="clinic-diff"><span class="tag">'+esc(t('clinic_diff_title'))+'</span><span>'+esc(pTitle)+' ('+pMs+' ms) → <strong>'+esc(v.title||'')+'</strong> ('+cMs+' ms)</span><button type="button" class="bare right" data-do="clinicClearDiff">'+esc(t('clinic_diff_clear'))+'</button></div>';
 }
 const steps=(r.steps||[]).map((step,idx)=>{
  const st={...step,...labels?.steps[idx]};
  const cls=st.ok?'ok':(st.status==='warn'?'warn':'error');
  const alts=Array.isArray(st.items)?'<div class="clinic-alts">'+st.items.map(it=>'<span class="tag '+(it.ok?'green':'bad-tag')+'">'+esc(it.name)+(it.ok?' · '+it.ms+' ms':' · '+t('probe_fail'))+'</span>').join('')+'</div>':'';
  return '<div class="clinic-step '+cls+'"><div class="clinic-step-head"><i class="clinic-dot"></i><span>'+esc(st.title)+'</span>'+(st.ms?'<span class="right small">'+st.ms+' ms</span>':'')+'</div><p>'+esc(st.detail)+'</p>'+alts+'</div>';
 }).join('');
 el.innerHTML='<div class="clinic-verdict '+(v.level||'warn')+'"><strong>'+esc(v.title||'')+'</strong><p>'+esc(v.summary||'')+'</p>'+diffHtml+'<div class="row wrap">'+acts+extraActs+'</div></div><div class="clinic-steps">'+steps+'</div>';
}
const INC_SEVERITIES=['recovered','intermittent','persistent','multi_node','target_down','node_fault','dns'];
const INC_ERROR_CODES={reset:'ERR_CONNECTION_RESET',direct_reset:'ERR_CONNECTION_RESET',direct_failed:'ERR_CONNECTION_FAILED',timeout:'ERR_CONNECTION_TIMED_OUT',direct_timeout:'ERR_CONNECTION_TIMED_OUT',refused:'ERR_CONNECTION_REFUSED',unreachable:'ERR_NETWORK_UNREACHABLE',resolution:'ERR_NAME_NOT_RESOLVED',protocol:'ERR_SSL_PROTOCOL_ERROR',denied:'ERR_ACCESS_DENIED',other:'ERR_CONNECTION_ABORTED'};
function normIncident(raw,idx){
 const ts=Number(raw.ts||0),firstTs=Number(raw.firstTs||ts),count=Math.max(1,Number(raw.count||1));
 const reason=String(raw.reason||'other'),recovered=!!raw.recovered;
 const sev=raw.severity||(recovered?'recovered':(reason==='resolution'||raw.stage==='dns'?'dns':(count>=3?'persistent':'intermittent')));
 const sevLevel=raw.severityLevel||(sev==='recovered'?'ok':(sev==='intermittent'?'info':(sev==='multi_node'||sev==='target_down'?'elevated':'warn')));
 const id=String(raw.id||((incidentViewMode==='grouped'?'g':'r')+'|'+raw.host+':'+raw.port+'|'+raw.exit+'|'+reason+'|'+(recovered?1:0)+'|'+firstTs+'|'+idx));
 return {
  ...raw,id,ts,firstTs,count,reason,recovered,severity:sev,severityLevel:sevLevel,
  errorCode:raw.errorCode||INC_ERROR_CODES[reason]||'ERR_CONNECTION_ABORTED',
  affectedExits:Array.isArray(raw.affectedExits)?raw.affectedExits:[],
 };
}
function incFmtTime(ts){
 if(!ts)return '';
 const d=new Date(ts*1000);
 return String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0')+':'+String(d.getSeconds()).padStart(2,'0');
}
function drawClinicHealth(force=false){
 const grid=$('clinicHealthGrid');
 if(!grid)return;
 const nat=data?.native||null;
 const running=!!state.running;
 const activeNode=state.nodes?.[state.active];
 const activeDelay=activeNode?state.delays?.[state.active]:null;
 const connVal=running?(activeNode?activeNode.name:t('hl_conn_run')):t('hl_conn_stopped');
 const connSub=running?(activeDelay>0?t('hl_conn_run')+' · '+activeDelay+' ms':modeTitle(state.mode)):t('hl_nodata');
 const connDot=running?'ok':'';

 const hasNative=!!nat;
 const recVal=hasNative?String(Number(nat.recovered||0)):(incidentsList.length?String(incidentsList.filter(x=>x.recovered).reduce((a,x)=>a+Math.max(1,Number(x.count||1)),0)):t('hl_nodata'));
 const recEmpty=!hasNative&&!incidentsList.length;
 const recDot=recEmpty?'':(Number(recVal)>0?'ok':'info');

 const hasSup=hasNative&&typeof nat.suppressedTargetRetries==='number';
 const supVal=hasSup?String(nat.suppressedTargetRetries):t('hl_nodata');
 const supDot=hasSup?(nat.suppressedTargetRetries>0?'info':'ok'):'';

 const nh=state.nodeHealth||{};
 const dmap=state.delays||{};
 let okNodes=0,warnNodes=0;
 (state.nodes||[]).forEach((_,idx)=>{
  const h=nh[idx]||nh[String(idx)];
  const dl=dmap[idx]??dmap[String(idx)];
  if(h&&typeof h.score==='number'){if(h.score>=80)okNodes++;else warnNodes++;}
  else if(h&&typeof h.loss==='number'&&h.total>0){if(h.loss<20&&!(dl<0))okNodes++;else warnNodes++;}
  else if(typeof dl==='number'){if(dl>0)okNodes++;else if(dl<0)warnNodes++;}
 });
 const hasNodes=okNodes+warnNodes>0;
 const nodesVal=hasNodes?t('hl_nodes_stat',{ok:okNodes,warn:warnNodes}):t('hl_nodata');
 const nodesSub=state.nodes?.length?t('nodes_count',{n:state.nodes.length}):t('hl_nodata');
 const nodesDot=!hasNodes?'':(warnNodes===0?'ok':(okNodes>0?'warn':'warn'));

 const dnsInc=incidentsList.filter(x=>!x.recovered&&(x.reason==='resolution'||x.stage==='dns')).reduce((a,x)=>a+Math.max(1,Number(x.count||1)),0);
 const dnsErrs=hasNative?Number(nat.upstreamErrors||0):0;
 const dnsVal=hasNative?(dnsErrs+dnsInc>0?t('hl_dns_err',{n:dnsErrs+dnsInc}):t('hl_dns_ok',{hits:Number(nat.hits||0)})):(dnsInc>0?t('hl_dns_err',{n:dnsInc}):t('hl_nodata'));
 const dnsEmpty=!hasNative&&dnsInc===0;
 const dnsSub=hasNative?(state.dnsMode==='fake-ip'?'Fake-IP · '+Number(nat.activeLeases||0):t('dns_hits')+' '+Number(nat.hits||0)):t('hl_nodata');
 const dnsDot=dnsEmpty?'':(dnsErrs+dnsInc>0?'warn':'ok');

 const totalEvents=incidentsList.reduce((a,x)=>a+Math.max(1,Number(x.count||1)),0);
 const hasInc=incidentsList.length>0;
 const trendVal=hasInc?(incidentsList.length+' / '+t('inc_times',{n:totalEvents})):t('hl_no_inc');
 const trendDot=!hasInc?'ok':(incidentsList.some(x=>!x.recovered)?'warn':'ok');

 // 12-slot smooth monotone SVG sparkline over observed incident timestamps (pure in-memory, zero extra polling)
 const slots=Array.from({length:12},()=>({n:0,unrec:0}));
 if(hasInc){
  const times=incidentsList.map(x=>Number(x.ts||0)).filter(Boolean);
  const maxT=Math.max(...times,Math.floor(Date.now()/1000));
  const minT=Math.min(...times,maxT-110);
  const span=Math.max(12,maxT-minT);
  for(const x of incidentsList){
   const c=Math.max(1,Number(x.count||1));
   const bi=Math.max(0,Math.min(11,Math.floor(((Number(x.ts||maxT)-minT)/span)*11.99)));
   slots[bi].n+=c;
   if(!x.recovered)slots[bi].unrec+=c;
  }
 }
 const maxSlot=Math.max(1,...slots.map(s=>s.n));
 const sw=180,sh=34,padX=4,padTop=5,padBot=4,baseY=sh-padBot;
 const hasUnrec=slots.some(s=>s.unrec>0);
 const strokeColor=!hasInc?'var(--sub)':(hasUnrec?'var(--amber)':'var(--green)');
 const pts=slots.map((s,idx)=>{
  const x=padX+(sw-padX*2)*idx/11;
  const y=hasInc?(baseY-(baseY-padTop)*(s.n/maxSlot)):baseY;
  return [x,y];
 });
 let sparkSvg='<svg viewBox="0 0 '+sw+' '+sh+'" preserveAspectRatio="none" aria-hidden="true">';
 sparkSvg+='<line x1="'+padX+'" y1="'+baseY+'" x2="'+(sw-padX)+'" y2="'+baseY+'" stroke="var(--line)" stroke-opacity=".55" stroke-width="1"/>';
 let sparkDot='';
 if(hasInc){
  const path=smoothPath(pts,padTop,baseY);
  const gid='hlSparkGrad_'+(hasUnrec?'w':'o');
  sparkSvg+='<defs><linearGradient id="'+gid+'" x1="0" x2="0" y1="0" y2="1">'
    +'<stop offset="0%" stop-color="'+strokeColor+'" stop-opacity=".28"/>'
    +'<stop offset="78%" stop-color="'+strokeColor+'" stop-opacity=".04"/>'
    +'<stop offset="100%" stop-color="'+strokeColor+'" stop-opacity="0"/>'
    +'</linearGradient></defs>';
  sparkSvg+='<line x1="'+padX+'" y1="'+((padTop+baseY)/2).toFixed(1)+'" x2="'+(sw-padX)+'" y2="'+((padTop+baseY)/2).toFixed(1)+'" stroke="var(--line)" stroke-opacity=".28" stroke-dasharray="2 3" stroke-width="1"/>';
  sparkSvg+='<path d="'+path+' L'+pts[11][0].toFixed(1)+' '+baseY+' H'+pts[0][0].toFixed(1)+'Z" fill="url(#'+gid+')"/>';
  sparkSvg+='<path d="'+path+'" fill="none" stroke="'+strokeColor+'" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>';
  let lastIdx=11;
  for(let k=11;k>=0;k--){if(slots[k].n>0){lastIdx=k;break;}}
  const lp=pts[lastIdx];
  sparkDot='<span class="hl-spark-dot'+(hasUnrec?' warn':'')+'" style="left:'+(lp[0]/sw*100).toFixed(2)+'%;top:'+(lp[1]/sh*100).toFixed(2)+'%"></span>';
 }
 sparkSvg+='</svg>';
 const sparkHtml='<div class="hl-spark">'+sparkSvg+sparkDot+'</div>';

 const tiles=[
  {k:'conn',label:t('hl_conn'),val:connVal,sub:connSub,dot:connDot,empty:!running},
  {k:'rec',label:t('hl_recovered'),val:recVal,sub:t('hl_recovered_sub'),dot:recDot,empty:recEmpty},
  {k:'sup',label:t('hl_suppressed'),val:supVal,sub:t('hl_suppressed_sub'),dot:supDot,empty:!hasSup},
  {k:'nodes',label:t('hl_nodes'),val:nodesVal,sub:nodesSub,dot:nodesDot,empty:!hasNodes},
  {k:'dns',label:t('hl_dns'),val:dnsVal,sub:dnsSub,dot:dnsDot,empty:dnsEmpty},
  {k:'trend',label:t('hl_trend'),val:trendVal,sub:t('hl_trend_cap',{cap:incidentsCapacity}),dot:trendDot,empty:!hasInc,extra:sparkHtml},
 ];
 const sig=getLang()+'|'+tiles.map(x=>x.k+':'+x.val+':'+x.sub+':'+x.dot).join('|')+'|'+slots.map(s=>s.n+','+s.unrec).join(';');
 if(!force&&sig===lastHealthSig)return;
 lastHealthSig=sig;
 const changed=new Set();
 for(const item of tiles){
  if(prevHealthVals[item.k]!==undefined&&prevHealthVals[item.k]!==item.val)changed.add(item.k);
  prevHealthVals[item.k]=item.val;
 }
 grid.innerHTML=tiles.map(x=>'<div class="health-tile'+(x.empty?' is-empty':'')+(changed.has(x.k)?' hl-bump':'')+'" data-hl="'+x.k+'">'
  +'<div class="health-tile-head"><i class="hl-dot '+x.dot+'"></i><span>'+esc(x.label)+'</span></div>'
  +'<strong title="'+esc(x.val)+'">'+esc(x.val)+'</strong>'
  +(x.extra||'')
  +'<small title="'+esc(x.sub)+'">'+esc(x.sub)+'</small>'
  +'</div>').join('');
}
function syncIncidentFilterOptions(items){
 const sevSel=$('incFilterSev'),recSel=$('incFilterRec'),exitSel=$('incFilterExit');
 if(sevSel){
  const sevHtml='<option value="">'+esc(t('inc_sev_all'))+'</option>'+INC_SEVERITIES.map(s=>'<option value="'+s+'">'+esc(t('inc_sev_'+s))+'</option>').join('');
  if(sevSel.innerHTML!==sevHtml)sevSel.innerHTML=sevHtml;
  sevSel.value=incFilterSev;
 }
 if(recSel){
  const recHtml='<option value="">'+esc(t('inc_rec_all'))+'</option><option value="open">'+esc(t('inc_rec_open'))+'</option><option value="done">'+esc(t('inc_rec_done'))+'</option>';
  if(recSel.innerHTML!==recHtml)recSel.innerHTML=recHtml;
  recSel.value=incFilterRec;
 }
 if(exitSel){
  const exits=[...new Set(items.map(x=>x.exit).filter(Boolean))];
  if(incFilterExit&&!exits.includes(incFilterExit))exits.unshift(incFilterExit);
  const exitHtml='<option value="">'+esc(t('inc_exit_all'))+'</option>'+exits.map(ex=>'<option value="'+esc(ex)+'">'+esc(ex)+'</option>').join('');
  if(exitSel.innerHTML!==exitHtml)exitSel.innerHTML=exitHtml;
  exitSel.value=incFilterExit;
 }
 const clr=$('incFilterClear');
 if(clr)clr.hidden=!(incFilterSev||incFilterRec||incFilterExit||incFilterHost);
 const seg=$('incModeSeg');
 if(seg){
  for(const b of seg.querySelectorAll('button'))b.setAttribute('aria-pressed',String(b.dataset.arg===incidentViewMode));
 }
}
function renderIncidentInner(x,isOpen){
 const sevLabel=t('inc_sev_'+x.severity)||t('clinic_radar_fail');
 const targetUrl=(x.port===80?'http://':'https://')+x.host+(x.port!==443&&x.port!==80?':'+x.port:'');
 const via=x.recovered&&x.recoveredBy?(' '+t('clinic_radar_via',{node:x.recoveredBy})):'';
 const firstStr=incFmtTime(x.firstTs),lastStr=incFmtTime(x.ts);
 const timeBrief=(incidentViewMode==='grouped'&&x.count>1&&firstStr&&lastStr&&firstStr!==lastStr)?(t('inc_first')+' '+firstStr+' → '+t('inc_last')+' '+lastStr):lastStr;
 const countPill=(incidentViewMode==='grouped'&&x.count>1)?'<span class="inc-count-pill">×'+x.count+'</span>':'';
 const exitPill='<span class="inc-exit-pill" title="'+esc(x.exit+via)+'">'+esc(x.exit+via)+'</span>';
 const expText=t('inc_exp_'+x.reason)||x.explain||x.reasonText;
 const sugText=t('inc_sug_'+x.reason)||x.suggestion||'';
 const detailHtml=isOpen?('<div class="inc-detail">'
  +'<div class="inc-detail-copy">'
   +'<p><b>'+esc(t('inc_detail_explain'))+'</b>'+esc(expText)+'</p>'
   +(sugText?'<p><b>'+esc(t('inc_detail_suggest'))+'</b>'+esc(sugText)+'</p>':'')
  +'</div>'
  +'<div class="inc-meta-grid">'
   +'<span>'+esc(t('inc_detail_code'))+': <code>'+esc(x.errorCode)+'</code> (<code>'+esc(x.reason)+'</code>)</span>'
   +(x.stage?'<span>'+esc(t('inc_detail_stage'))+': <code>'+esc(x.stage)+'</code></span>':'')
   +(x.rule?'<span>'+esc(t('inc_detail_rule'))+': <code>'+esc(x.rule)+'</code></span>':'')
   +'<span>'+esc(t('inc_detail_window'))+': '+esc((firstStr&&lastStr&&firstStr!==lastStr)?(firstStr+' – '+lastStr):lastStr)+(incidentViewMode==='grouped'?' · '+esc(t('inc_times',{n:x.count})):'')+(x.elapsedMs?' · '+x.elapsedMs+' ms':'')+'</span>'
   +(x.affectedExits.length?'<span>'+esc(t('inc_detail_exits'))+': <code>'+esc(x.affectedExits.join(', '))+'</code></span>':'')
  +'</div>'
  +'<div class="inc-detail-acts">'
   +'<button type="button" class="primary" data-do="clinicQuick" data-arg="'+esc(targetUrl)+'">'+esc(t('clinic_radar_probe'))+'</button>'
   +(incidentViewMode==='grouped'?'<button type="button" data-do="incViewRawHost" data-arg="'+esc(x.host)+'">'+esc(t('inc_view_raw'))+'</button>':'')
  +'</div>'
 +'</div>'):'';
 return '<div class="inc-row" data-inc-toggle="'+esc(x.id)+'">'
  +'<span class="inc-sev sev-'+esc(x.severityLevel)+'">'+esc(sevLabel)+'</span>'
  +'<div class="inc-main">'
   +'<div class="inc-title-line"><strong>'+esc(x.host+':'+x.port)+'</strong>'+countPill+exitPill+'</div>'
   +'<small>'+esc(x.reasonText)+(x.elapsedMs?' · '+x.elapsedMs+' ms':'')+'</small>'
  +'</div>'
  +'<div class="inc-row-right">'
   +'<span class="inc-time" title="'+esc(timeBrief)+'">'+esc(timeBrief)+'</span>'
   +'<button type="button" class="q-btn" data-do="clinicQuick" data-arg="'+esc(targetUrl)+'">'+esc(t('clinic_radar_probe'))+'</button>'
   +'<button type="button" class="bare inc-exp-btn" data-do="toggleIncident" data-arg="'+esc(x.id)+'" aria-expanded="'+isOpen+'">▾</button>'
  +'</div>'
 +'</div>'+detailHtml;
}
function drawIncidents(force=false){
 const el=$('incidentList'),badge=$('incidentBadge');
 const items=incidentsList.map(normIncident);
 const hostQ=incFilterHost.toLowerCase();
 const shown=items.filter(x=>{
  if(incFilterSev&&x.severity!==incFilterSev)return false;
  if(incFilterRec==='open'&&x.recovered)return false;
  if(incFilterRec==='done'&&!x.recovered)return false;
  if(incFilterExit&&x.exit!==incFilterExit)return false;
  if(hostQ&&!x.host.toLowerCase().includes(hostQ))return false;
  return true;
 });
 const liveIds=new Set(items.map(x=>x.id));
 for(const eid of [...expandedIncidents]){if(!liveIds.has(eid)&&items.length)expandedIncidents.delete(eid);}
 const sig=getLang()+'|'+incidentViewMode+'|'+incFilterSev+'|'+incFilterRec+'|'+incFilterExit+'|'+hostQ+'|'+incidentsCapacity+'|'
  +items.length+'|'+shown.map(x=>x.id+'#'+x.count+'#'+x.ts+'#'+x.elapsedMs+'#'+x.severity+'#'+(expandedIncidents.has(x.id)?1:0)).join(';');
 if(!force&&sig===lastIncidentSig)return;
 lastIncidentSig=sig;
 syncIncidentFilterOptions(items);
 const totalOccurrences=items.reduce((a,x)=>a+x.count,0);
 const healedOccurrences=items.filter(x=>x.recovered).reduce((a,x)=>a+x.count,0);
 const hasUnrecovered=items.some(x=>!x.recovered);
 if(badge){
  if(!items.length){
   badge.textContent=t('hl_no_inc');
   badge.className='tag';
  }else if(incidentViewMode==='grouped'){
   badge.textContent=t('inc_summary',{groups:items.length,total:totalOccurrences,cap:incidentsCapacity})+(healedOccurrences?' · '+t('clinic_radar_healed')+' '+healedOccurrences:'');
   badge.className='tag '+(hasUnrecovered?'amber':'green');
  }else{
   badge.textContent=t('inc_summary_raw',{n:items.length});
   badge.className='tag '+(hasUnrecovered?'amber':'green');
  }
 }
 if(!el)return;

 const scroller=$('scroll'),savedScroll=scroller?scroller.scrollTop:0;
 if(!items.length){
  el.innerHTML='<p class="gp-hint">'+esc(t('clinic_radar_empty'))+'</p>';
  prevIncRowSnap={};
  return;
 }
 if(!shown.length){
  el.innerHTML='<p class="gp-hint">'+esc(t('inc_filter_empty'))+'</p>';
  return;
 }
 let listEl=el.querySelector(':scope > .inc-list');
 if(!listEl){
  el.innerHTML='<div class="inc-list"></div>';
  listEl=el.firstElementChild;
 }
 const existing=new Map();
 for(const node of listEl.children){
  if(node.dataset&&node.dataset.incId)existing.set(node.dataset.incId,node);
 }
 const nextSnap={};
 const orderedNodes=[];
 for(const x of shown){
  const isOpen=expandedIncidents.has(x.id);
  const rowSnap=getLang()+'|'+incidentViewMode+'|'+x.count+'|'+x.ts+'|'+x.elapsedMs+'|'+x.severity+'|'+(isOpen?1:0);
  nextSnap[x.id]=rowSnap;
  let card=existing.get(x.id);
  if(card){
   existing.delete(x.id);
   if(prevIncRowSnap[x.id]!==rowSnap){
    const bumped=prevIncRowSnap[x.id]&&prevIncRowSnap[x.id].split('|')[2]!==String(x.count);
    card.className='inc-item'+(isOpen?' is-open':'')+(bumped?' inc-bump':'');
    card.innerHTML=renderIncidentInner(x,isOpen);
   }
  }else{
   card=document.createElement('div');
   card.className='inc-item'+(isOpen?' is-open':'');
   card.dataset.incId=x.id;
   card.innerHTML=renderIncidentInner(x,isOpen);
  }
  orderedNodes.push(card);
 }
 for(const stale of existing.values())stale.remove();
 orderedNodes.forEach((node,i)=>{
  if(listEl.children[i]!==node)listEl.insertBefore(node,listEl.children[i]||null);
 });
 prevIncRowSnap=nextSnap;
 if(scroller&&Math.abs(scroller.scrollTop-savedScroll)>1)scroller.scrollTop=savedScroll;
}
function drawBypass(){
 const list=$('bypassList'),cnt=$('bypassCount');if(!list)return;
 const all=state.bypass||[];
 if(cnt)cnt.textContent=t('bypass_count',{n:all.length});
 const q=($('bypassFilter')?.value||'').trim().toLowerCase();
 const shown=all.map((v,i)=>[v,i]).filter(([v])=>!q||v.toLowerCase().includes(q));
 list.innerHTML=shown.map(([v,i])=>'<div class="bypass-row"><code>'+esc(v)+'</code><button type="button" class="bypass-del" data-do="bypassDel" data-i="'+i+'" title="'+esc(t('bypass_del'))+'" aria-label="'+esc(t('bypass_del'))+'">✕</button></div>').join('')||'<p class="bypass-empty">'+t('bypass_empty')+'</p>';
}
let visibleConnections=[],serviceResult=null,serviceChecking=false;
function showRoute(row,past){
 if(!row)return;
 const node=past?usageName({id:row.exit,name:row.node},'node'):row.out;
 const hits=(row.channels||[]).map(id=>state.channels.find(c=>c.id===id)).filter(Boolean);
 const group=hits.find(c=>c.enabled);
 const app=row.app&&row.app!=='未识别'?row.app:t('usage_no_app');
 const service=usageName({id:row.service,name:row.label||chDisplayName(state.channels.find(c=>c.preset===row.service))||({codex:'Codex',googleai:'Google AI'})[row.service]},'service');
 const item=(name,value)=>'<div><small>'+esc(t(name))+'</small><strong>'+esc(value||'—')+'</strong></div>';
 const rule=[row.rule,row.ruleIndex?'#'+row.ruleIndex:'',row.policy?t('route_'+row.policy):''].filter(Boolean).join(' · ');
 const changed=row.fallback==null?t('not_recorded'):row.fallback?t('state_on'):t('dns_off');
 const body=item('usage_apps',app)+item('usage_services',service)+item('conn_col_dest',past?row.host||t('usage_hidden'):row.dest)+
   item('conn_col_rule',past?t('not_recorded'):rule||t('not_recorded'))+item('initial_exit',row.requested||t('not_recorded'))+
   item('actual_exit',node)+item('fallback_badge',changed);
 const resolved=state.regionChoices?.[group?.id];
 const preview=group?[chDisplayName(group),actionLabel(group.exit),
   Number.isInteger(resolved)&&state.nodes[resolved]?.name].filter(Boolean).join(' · '):t('no_override');
 const note=row.host?'<p>'+esc(t('preview_note'))+'</p>'+item('current_preview',preview)+
   (hits.length>1?item('also_matches',hits.map(chDisplayName).join(' · ')):'')+
   (group?'<button class="bare" data-do="reviewGroup" data-arg="'+esc(group.id)+'">'+t('review_group')+'</button>':''):'';
 modal(t('why_route'),'<div class="route-path">'+body+note+'</div>');
}
function showServiceCheck(){
 const el=$('serviceResult'),r=serviceResult;
 $('checkServiceBtn').disabled=serviceChecking;
 $('checkService').disabled=serviceChecking;
 if(serviceChecking){el.textContent=t('clinic_running');return}
 if(!r){el.textContent=t(state.running?'service_ready':'service_stopped');return}
 const name=$('checkService').querySelector('option[value="'+r.service+'"]')?.textContent;
 const code=r.status;
 const result=code?(code===401?'auth':code===403?'forbidden':code===429?'limit':code>=500?'server':'reached'):
  ['busy','stopped','changed'].includes(r.reason)?r.reason:r.reason==='timeout'?'timeout':r.stage==='tls'?'tls':'offline';
 el.textContent=[name,code?'HTTP '+code:'',r.ms?r.ms+' ms':'',t('service_'+result)].filter(Boolean).join(' · ');
}
function drawConnections(){
 const snap=frozen||data;
 const group=$('group').checked,q=$('filter').value.toLowerCase();
 if(connFilterCh&&!(state.channels||[]).some(c=>c.id===connFilterCh))connFilterCh='';
 const chip=$('connChChip');
 if(chip){
   const chObj=(state.channels||[]).find(c=>c.id===connFilterCh);
   chip.hidden=!chObj;
   if(chObj)chip.innerHTML=esc(t('ch_mon_chip',{name:chDisplayName(chObj)}))+'<button type="button" data-do="clearChFilter" aria-label="'+t('conn_clear')+'">✕</button>';
 }
 let list=snap.rows.filter(r=>(!connFilterCh||(r.channels||[]).includes(connFilterCh))&&[r.app,r.dest,r.rule,r.out,r.net].join(' ').toLowerCase().includes(q));
 if(group){
   const groups=new Map();
   for(const r of list){
     const a=groups.get(r.app)||{app:r.app,count:0,up:0,down:0};
     a.count++;a.up+=r.up;a.down+=r.down;groups.set(r.app,a)
   }
   list=[...groups.values()].sort((a,b)=>b.up+b.down-a.up-a.down);
 }
 const cs=$('connStats');
 if(cs){
  cs.innerHTML=[[t('summary_active'),snap.count,'connections'],[t('summary_tdown'),fmt(snap.down),'down'],[t('summary_tup'),fmt(snap.up),'up']].map(([lbl,val,g])=>'<div class="conn-kpi"><i>'+icon(g,15)+'</i><span>'+lbl+'</span><b>'+esc(val)+'</b></div>').join('');
 }
 $('connHint').textContent=t('conn_hint',{n:list.length})+(pause?' '+t('sub_auto_off'):'')+(snap.restricted?' '+t('conn_restricted'):'');
 $('columns').innerHTML='<tr>'+(group?[t('conn_col_proc'),t('conn_col_count'),t('conn_col_up'),t('conn_col_down'),t('conn_col_act')]:[t('conn_col_proc'),t('conn_col_dest'),t('conn_col_proto'),t('conn_col_exit'),t('conn_col_rule'),t('conn_col_up'),t('conn_col_down'),t('conn_col_act')]).map(v=>'<th>'+v+'</th>').join('')+'</tr>';
 visibleConnections=list;
 $('connectionsList').innerHTML=list.map((r,index)=>{
   if(group){
     return '<tr><td class="cell-clip" title="'+esc(r.app)+'">'+esc(r.app)+'</td><td class="cell-num">'+esc(r.count)+'</td><td class="cell-num">'+esc(fmt(r.up))+'</td><td class="cell-num">'+esc(fmt(r.down))+'</td><td class="cell-fit">'+quickBtns(connRuleTarget(r,group))+'</td></tr>';
   }
   const netCls=String(r.net||'').toUpperCase()==='UDP'?'tag amber':'tag';
   const outUp=String(r.out||'').toUpperCase();
   const outCls=outUp==='DIRECT'?'tag green':outUp==='REJECT'||outUp==='BLOCK'?'tag bad-tag':'tag route-node';
   return '<tr><td class="cell-clip" title="'+esc(r.app)+'">'+esc(r.app)+'</td><td class="cell-clip" title="'+esc(r.dest)+'"><button class="route-link" data-do="liveRoute" data-arg="'+index+'" title="'+esc(t('why_route'))+'">'+esc(r.dest)+'</button></td><td class="cell-fit"><span class="'+netCls+'">'+esc(r.net)+'</span></td><td class="cell-fit"><span class="'+outCls+'">'+esc(r.out)+'</span></td><td class="cell-clip" title="'+esc(r.rule)+'">'+esc(r.rule)+'</td><td class="cell-num">'+esc(fmt(r.up))+'</td><td class="cell-num">'+esc(fmt(r.down))+'</td><td class="cell-fit">'+quickBtns(connRuleTarget(r,group))+'</td></tr>';
 }).join('');
 $('noConnections').innerHTML=list.length?'':empty('connections',t('conn_empty_title'),t('conn_empty_note'));
}
function bindRuleDrag(){
 if(ruleDragBound)return;
 const box=$('ruleList');if(!box)return;
 ruleDragBound=true;
 box.addEventListener('dragstart',e=>{
  const row=e.target.closest('.item[data-rule-idx]');if(!row)return;
  ruleDragIdx=Number(row.dataset.ruleIdx);
  row.classList.add('dragging');
  if(e.dataTransfer){e.dataTransfer.effectAllowed='move';e.dataTransfer.setData('text/plain',String(ruleDragIdx));}
 });
 box.addEventListener('dragover',e=>{
  const row=e.target.closest('.item[data-rule-idx]');
  if(!row||ruleDragIdx<0)return;
  e.preventDefault();
  box.querySelectorAll('.drag-over').forEach(el=>{if(el!==row)el.classList.remove('drag-over');});
  row.classList.add('drag-over');
 });
 box.addEventListener('dragleave',e=>{
  const row=e.target.closest('.item[data-rule-idx]');
  if(row)row.classList.remove('drag-over');
 });
 box.addEventListener('drop',e=>{
  const row=e.target.closest('.item[data-rule-idx]');
  box.querySelectorAll('.drag-over,.dragging').forEach(el=>el.classList.remove('drag-over','dragging'));
  if(!row||ruleDragIdx<0)return;
  e.preventDefault();
  const to=Number(row.dataset.ruleIdx);
  const from=ruleDragIdx;ruleDragIdx=-1;
  if(from===to||from<0||to<0)return;
  const arr=$('raw').value.split('\n');
  if(from>=arr.length||to>=arr.length)return;
  const [moved]=arr.splice(from,1);
  arr.splice(to,0,moved);
  updateRules(arr);
 });
 box.addEventListener('dragend',()=>{
  ruleDragIdx=-1;
  box.querySelectorAll('.drag-over,.dragging').forEach(el=>el.classList.remove('drag-over','dragging'));
 });
}
function highlightRuleLine(lineNum){
 const box=$('ruleList');if(!box||!lineNum)return;
 const row=box.querySelector('.item[data-line="'+lineNum+'"]');
 if(!row)return;
 row.classList.remove('rule-match-flash');
 void row.offsetWidth;
 row.classList.add('rule-match-flash');
 row.scrollIntoView({behavior:'smooth',block:'center'});
}
function drawRules(){
 const rawVal=$('raw').value;
 $('ruleList').innerHTML=rawVal.split('\n').map((raw,i)=>{
    const line=raw.trim();if(!line)return '';
    const off=line.startsWith('#'),[a,...parts]=line.replace(/^#\s*/,'').split(/\s+/);
    const lbl=actionLabel(a);
    return '<div class="item wrap" draggable="true" data-rule-idx="'+i+'" data-line="'+(i+1)+'"><span class="rule-grip" title="'+esc(t('rule_drag_tip'))+'">⋮⋮</span><small>'+(i+1)+'</small><span class="'+actionTagClass(a,off)+'">'+esc(off?t('disable'):lbl||t('pending'))+'</span><span>'+esc(lbl?parts.join(' '):line)+'</span>'+btn('up','↑','right',i)+btn('down','↓','',i)+btn('edit',t('edit'),'',i)+btn('disable',off?t('enable'):t('disable'),'',i)+btn('delete',t('ch_del'),'bare',i)+'</div>'
 }).join('');
 bindRuleDrag();
 drawRuleLint(rawVal);
}
function drawRuleLint(rawVal){
 const bar=$('ruleLintBar');if(!bar)return;
 const issues=[],seenExact=new Map(),seenTarget=new Map(),doms=[];
 const lines=String(rawVal||'').split('\n');
 for(let i=0;i<lines.length;i++){
  const line=lines[i].trim();if(!line||line.startsWith('#'))continue;
  const m=line.match(/^(\S+)\s+(.+)$/);
  const ln=i+1;
  if(!m||!actionLabel(m[1])){issues.push({line:ln,kind:'invalid',target:line.slice(0,48)});continue;}
  const act=m[1].toUpperCase(),target=m[2].trim(),key=target.toLowerCase();
  if(seenExact.has(act+'|'+key)){issues.push({line:ln,kind:'duplicate',target,rel:seenExact.get(act+'|'+key)});continue;}
  if(seenTarget.has(key)){issues.push({line:ln,kind:'conflict',target,rel:seenTarget.get(key)});continue;}
  const isDom=/^[a-z0-9.-]+\.[a-z]{2,}$/.test(key)&&!key.includes(':');
  if(isDom){
   const prev=doms.find(d=>key.endsWith('.'+d.dom));
   if(prev)issues.push({line:ln,kind:'shadowed',target,rel:prev.ln,prevDom:prev.dom});
   doms.push({ln,dom:key});
  }
  seenExact.set(act+'|'+key,ln);seenTarget.set(key,ln);
 }
 bar.hidden=!issues.length;
 if(!issues.length)return;
 const hasDup=issues.some(it=>it.kind==='duplicate');
 bar.innerHTML='<div class="row wrap"><strong>'+esc(t('lint_found',{n:issues.length}))+'</strong><span class="small">'+esc(t('lint_note'))+'</span>'+(hasDup?'<button type="button" class="q-btn right" data-do="dedupeRules">'+esc(t('lint_dedupe'))+'</button>':'')+'</div>'
  +issues.slice(0,6).map(it=>'<div class="rule-lint-item"><span class="tag '+(it.kind==='invalid'||it.kind==='conflict'?'bad-tag':'amber')+'">'+esc(t('lint_'+it.kind))+'</span><span>L'+it.line+' · '+esc(it.target)+(it.rel?' ('+esc(t('lint_rel',{n:it.rel}))+')':'')+'</span></div>').join('');
}
let advOpen='',advDirty=false;
function defaultAdvanced(){
 return {
  network:{enabled:false,allowLan:false,ipv6:false,tcpConcurrent:false,findProcessMode:'always',keepAliveIdle:15,keepAliveInterval:15,logLevel:'warning'},
  dns:{enabled:false,enhancedMode:'fake-ip',fakeIpRange:'198.18.0.1/16',nameservers:'223.5.5.5\n119.29.29.29',fallback:'https://dns.google/dns-query\nhttps://cloudflare-dns.com/dns-query',fakeIpFilter:''},
  ntp:{enabled:false,server:'time.apple.com',port:123,interval:30,writeToSystem:false},
  sniffer:{enabled:false,sniffHttp:true,sniffTls:true,sniffQuic:false,blockQuic:false,skipDomains:'Mijia Cloud\n+.push.apple.com'},
  probe:{enabled:false,concurrency:10,timeoutMs:3500,autoFastDeltaMs:35,failThreshold:2,cooldownSec:90},
  subscription:{enabled:false,userAgent:'auto',customUa:'',refreshHours:6,excludeKeywords:'',stripPrefixes:''},
  extraRules:{enabled:false,prepend:'',append:''},
  override:{enabled:false,content:''}
 };
}
function advData(){
 const d=defaultAdvanced(),src=state.advanced||{};
 for(const k of Object.keys(d))if(src[k]&&typeof src[k]==='object')d[k]={...d[k],...src[k]};
 return d;
}
function advBodyHtml(sec,cfg){
 const en='<label class="check"><input type="checkbox" id="adv_en_'+sec+'" '+(cfg.enabled?'checked':'')+'><strong>'+esc(t('adv_enable_sec'))+'</strong></label>';
 const save='<div class="row wrap">'+(sec==='override'?'<button type="button" data-do="advTpl">'+esc(t('adv_ov_tpl'))+'</button>':'')+'<button type="button" class="primary right" data-do="saveAdv" data-arg="'+sec+'">'+esc(t('set_save'))+'</button></div>';
 if(sec==='network'){
  return en
   +'<div class="adv-grid">'
   +'<label class="check"><input type="checkbox" id="adv_allowLan" '+(cfg.allowLan?'checked':'')+'>'+esc(t('adv_net_lan'))+'</label>'
   +'<label class="check"><input type="checkbox" id="adv_ipv6" '+(cfg.ipv6?'checked':'')+'>'+esc(t('adv_net_ipv6'))+'</label>'
   +'<label class="check"><input type="checkbox" id="adv_tcpConc" '+(cfg.tcpConcurrent?'checked':'')+'>'+esc(t('adv_net_tcp'))+'</label>'
   +'</div>'
   +'<div class="adv-grid">'
   +'<div class="adv-field"><label for="adv_fpm">'+esc(t('adv_net_proc'))+'</label><select id="adv_fpm">'
   +['always','strict','off'].map(v=>'<option value="'+v+'" '+(cfg.findProcessMode===v?'selected':'')+'>'+v+'</option>').join('')+'</select></div>'
   +'<div class="adv-field"><label for="adv_logLvl">'+esc(t('adv_net_log'))+'</label><select id="adv_logLvl">'
   +['silent','error','warning','info','debug'].map(v=>'<option value="'+v+'" '+(cfg.logLevel===v?'selected':'')+'>'+v+'</option>').join('')+'</select></div>'
   +'<div class="adv-field"><label for="adv_kaIdle">'+esc(t('adv_net_ka_idle'))+'</label><input id="adv_kaIdle" type="number" min="5" max="600" value="'+esc(cfg.keepAliveIdle)+'"></div>'
   +'<div class="adv-field"><label for="adv_kaInt">'+esc(t('adv_net_ka_int'))+'</label><input id="adv_kaInt" type="number" min="5" max="600" value="'+esc(cfg.keepAliveInterval)+'"></div>'
   +'</div>'+save;
 }
 if(sec==='dns'){
  return en
   +'<div class="adv-grid">'
   +'<div class="adv-field"><label for="adv_dnsMode">'+esc(t('adv_dns_mode'))+'</label><select id="adv_dnsMode">'
   +'<option value="fake-ip" '+(cfg.enhancedMode==='fake-ip'?'selected':'')+'>fake-ip</option>'
   +'<option value="redir-host" '+(cfg.enhancedMode==='redir-host'?'selected':'')+'>redir-host</option></select></div>'
   +'<div class="adv-field"><label for="adv_fakeRange">'+esc(t('adv_dns_range'))+'</label><input id="adv_fakeRange" value="'+esc(cfg.fakeIpRange)+'" placeholder="198.18.0.1/16"></div>'
   +'</div>'
   +'<div class="adv-field"><label for="adv_ns">'+esc(t('adv_dns_ns'))+'</label><textarea id="adv_ns" class="adv-code" rows="3" placeholder="223.5.5.5&#10;119.29.29.29">'+esc(cfg.nameservers)+'</textarea></div>'
   +'<div class="adv-field"><label for="adv_fb">'+esc(t('adv_dns_fb'))+'</label><textarea id="adv_fb" class="adv-code" rows="3" placeholder="https://dns.google/dns-query">'+esc(cfg.fallback)+'</textarea></div>'
   +'<div class="adv-field"><label for="adv_flt">'+esc(t('adv_dns_flt'))+'</label><textarea id="adv_flt" class="adv-code" rows="2" placeholder="+.example.local">'+esc(cfg.fakeIpFilter)+'</textarea></div>'
   +save;
 }
 if(sec==='ntp'){
  return en
   +'<div class="adv-grid">'
   +'<div class="adv-field"><label for="adv_ntpSrv">'+esc(t('adv_ntp_srv'))+'</label><input id="adv_ntpSrv" value="'+esc(cfg.server)+'" placeholder="time.apple.com"></div>'
   +'<div class="adv-field"><label for="adv_ntpPort">'+esc(t('adv_ntp_port'))+'</label><input id="adv_ntpPort" type="number" min="1" max="65535" value="'+esc(cfg.port)+'"></div>'
   +'<div class="adv-field"><label for="adv_ntpInt">'+esc(t('adv_ntp_int'))+'</label><input id="adv_ntpInt" type="number" min="1" max="1440" value="'+esc(cfg.interval)+'"></div>'
   +'</div>'
   +'<label class="check"><input type="checkbox" id="adv_ntpWrite" '+(cfg.writeToSystem?'checked':'')+'>'+esc(t('adv_ntp_write'))+'</label>'
   +save;
 }
 if(sec==='sniffer'){
  return en
   +'<p class="small">'+esc(t('adv_sn_hint'))+'</p>'
   +'<div class="adv-grid">'
   +'<label class="check"><input type="checkbox" id="adv_snHttp" '+(cfg.sniffHttp?'checked':'')+'>'+esc(t('adv_sn_http'))+'</label>'
   +'<label class="check"><input type="checkbox" id="adv_snTls" '+(cfg.sniffTls?'checked':'')+'>'+esc(t('adv_sn_tls'))+'</label>'
   +'<label class="check"><input type="checkbox" id="adv_snQuic" '+(cfg.sniffQuic?'checked':'')+'>'+esc(t('adv_sn_quic'))+'</label>'
   +'<label class="check"><input type="checkbox" id="adv_snBlockQuic" '+(cfg.blockQuic?'checked':'')+'>'+esc(t('adv_sn_block_quic'))+'</label>'
   +'</div>'
   +'<div class="adv-field"><label for="adv_snSkip">'+esc(t('adv_sn_skip'))+'</label><textarea id="adv_snSkip" class="adv-code" rows="3" placeholder="Mijia Cloud&#10;+.push.apple.com">'+esc(cfg.skipDomains)+'</textarea></div>'
   +save;
 }
 if(sec==='probe'){
  return en
   +'<p class="small">'+esc(t('adv_pr_hint'))+'</p>'
   +'<div class="adv-grid">'
   +'<div class="adv-field"><label for="adv_prConc">'+esc(t('adv_pr_conc'))+'</label><input id="adv_prConc" type="number" min="3" max="20" value="'+esc(cfg.concurrency)+'"></div>'
   +'<div class="adv-field"><label for="adv_prTo">'+esc(t('adv_pr_timeout'))+'</label><input id="adv_prTo" type="number" min="1500" max="8000" step="100" value="'+esc(cfg.timeoutMs)+'"></div>'
   +'<div class="adv-field"><label for="adv_prDelta">'+esc(t('adv_pr_delta'))+'</label><input id="adv_prDelta" type="number" min="10" max="200" step="5" value="'+esc(cfg.autoFastDeltaMs)+'"></div>'
   +'<div class="adv-field"><label for="adv_prFail">'+esc(t('adv_pr_fail'))+'</label><input id="adv_prFail" type="number" min="1" max="5" value="'+esc(cfg.failThreshold)+'"></div>'
   +'<div class="adv-field"><label for="adv_prCool">'+esc(t('adv_pr_cool'))+'</label><input id="adv_prCool" type="number" min="30" max="300" step="10" value="'+esc(cfg.cooldownSec)+'"></div>'
   +'</div>'
   +'<div class="row wrap" style="margin:6px 0 10px"><span class="small">'+esc(t('adv_pr_presets'))+'</span>'
   +[['Google 204','https://www.gstatic.com/generate_204'],['Cloudflare','https://cp.cloudflare.com/generate_204'],['Apple','https://captive.apple.com/hotspot-detect.html'],['GitHub','https://github.com/favicon.ico']].map(([lb,u])=>'<button type="button" class="q-btn" data-do="setProbePreset" data-arg="'+esc(u)+'">'+esc(lb)+'</button>').join('')
   +'</div>'+save;
 }
 if(sec==='subscription'){
  return en
   +'<p class="small">'+esc(t('adv_sub_hint'))+'</p>'
   +'<div class="adv-grid">'
   +'<div class="adv-field"><label for="adv_subUa">'+esc(t('adv_sub_ua'))+'</label><select id="adv_subUa">'
   +[['auto',t('adv_sub_ua_auto')],['flclash','FlClash'],['clash_verge','Clash Verge'],['mihomo','Mihomo'],['custom',t('adv_sub_ua_custom')]].map(([v,lb])=>'<option value="'+v+'" '+(cfg.userAgent===v?'selected':'')+'>'+esc(lb)+'</option>').join('')
   +'</select></div>'
   +'<div class="adv-field"><label for="adv_subHours">'+esc(t('adv_sub_hours'))+'</label><select id="adv_subHours">'
   +[[0,t('adv_sub_h0')],[2,'2 h'],[6,'6 h'],[12,'12 h'],[24,'24 h']].map(([v,lb])=>'<option value="'+v+'" '+(Number(cfg.refreshHours)===v?'selected':'')+'>'+esc(lb)+'</option>').join('')
   +'</select></div>'
   +'</div>'
   +'<div class="adv-field"><label for="adv_subCua">'+esc(t('adv_sub_cua'))+'</label><input id="adv_subCua" maxlength="120" value="'+esc(cfg.customUa)+'" placeholder="clash.meta/1.19.20"></div>'
   +'<div class="adv-field"><label for="adv_subExcl">'+esc(t('adv_sub_excl'))+'</label><textarea id="adv_subExcl" class="adv-code" rows="3" placeholder="剩余&#10;到期&#10;x5&#10;官网">'+esc(cfg.excludeKeywords)+'</textarea></div>'
   +'<div class="adv-field"><label for="adv_subStrip">'+esc(t('adv_sub_strip'))+'</label><textarea id="adv_subStrip" class="adv-code" rows="2" placeholder="【高速】&#10;[VIP]">'+esc(cfg.stripPrefixes)+'</textarea></div>'
   +save;
 }
 if(sec==='extraRules'){
  return en
   +'<p class="small">'+esc(t('adv_rules_hint'))+'</p>'
   +'<div class="adv-field"><label for="adv_pre">'+esc(t('adv_rules_pre'))+'</label><textarea id="adv_pre" class="adv-code" rows="4" placeholder="DOMAIN-SUFFIX,example.com,DIRECT">'+esc(cfg.prepend)+'</textarea></div>'
   +'<div class="adv-field"><label for="adv_app">'+esc(t('adv_rules_app'))+'</label><textarea id="adv_app" class="adv-code" rows="4" placeholder="PROCESS-NAME,demo.exe,PROXY">'+esc(cfg.append)+'</textarea></div>'
   +save;
 }
 return en
  +'<p class="small">'+esc(t('adv_ov_hint'))+'</p>'
  +'<div class="adv-field"><label for="adv_ovTxt">'+esc(t('adv_ov_label'))+'</label><textarea id="adv_ovTxt" class="adv-code" rows="7" placeholder="tcp-concurrent: true&#10;unified-delay: true&#10;hosts:&#10;  example.local: 127.0.0.1">'+esc(cfg.content)+'</textarea></div>'
  +save;
}
function drawAdvanced(force=false){
 const box=$('advList');if(!box)return;
 if(advDirty&&!force)return;
 const adv=advData();
 const secs=[
  ['network','key','adv_net','adv_net_sub'],
  ['dns','layers','adv_dns','adv_dns_sub'],
  ['sniffer','shield','adv_sniffer','adv_sniffer_sub'],
  ['probe','speed','adv_probe','adv_probe_sub'],
  ['subscription','subs','adv_sub','adv_sub_sub'],
  ['ntp','clock','adv_ntp','adv_ntp_sub'],
  ['extraRules','rules','adv_rules','adv_rules_sub'],
  ['override','code','adv_ov','adv_ov_sub']
 ];
 box.innerHTML=secs.map(([id,ico,tk,sk])=>{
  const cfg=adv[id]||{};
  const open=advOpen===id;
  const on=!!cfg.enabled;
  return '<div class="adv-item'+(open?' open':'')+(on?' on':'')+'">'
   +'<button type="button" class="adv-row" data-do="toggleAdv" data-arg="'+id+'" aria-expanded="'+open+'">'
   +'<i class="adv-ico">'+icon(ico,18)+'</i>'
   +'<span class="adv-title-box"><strong>'+esc(t(tk))+'</strong><small>'+esc(t(sk))+'</small></span>'
   +'<span class="tag'+(on?' green':'')+'">'+esc(t(on?'adv_on':'adv_off'))+'</span>'
   +'<i class="adv-chev">'+icon('chevron',16)+'</i></button>'
   +(open?'<div class="adv-body">'+advBodyHtml(id,cfg)+'</div>':'')
   +'</div>';
 }).join('');
}
function collectAdvSection(sec){
 const enabled=!!$('adv_en_'+sec)?.checked;
 if(sec==='network')return {enabled,allowLan:!!$('adv_allowLan')?.checked,ipv6:!!$('adv_ipv6')?.checked,tcpConcurrent:!!$('adv_tcpConc')?.checked,findProcessMode:$('adv_fpm')?.value||'always',logLevel:$('adv_logLvl')?.value||'warning',keepAliveIdle:Number($('adv_kaIdle')?.value||15),keepAliveInterval:Number($('adv_kaInt')?.value||15)};
 if(sec==='dns')return {enabled,enhancedMode:$('adv_dnsMode')?.value||'fake-ip',fakeIpRange:$('adv_fakeRange')?.value||'198.18.0.1/16',nameservers:$('adv_ns')?.value||'',fallback:$('adv_fb')?.value||'',fakeIpFilter:$('adv_flt')?.value||''};
 if(sec==='ntp')return {enabled,server:$('adv_ntpSrv')?.value||'time.apple.com',port:Number($('adv_ntpPort')?.value||123),interval:Number($('adv_ntpInt')?.value||30),writeToSystem:!!$('adv_ntpWrite')?.checked};
 if(sec==='sniffer')return {enabled,sniffHttp:!!$('adv_snHttp')?.checked,sniffTls:!!$('adv_snTls')?.checked,sniffQuic:!!$('adv_snQuic')?.checked,blockQuic:!!$('adv_snBlockQuic')?.checked,skipDomains:$('adv_snSkip')?.value||''};
 if(sec==='probe')return {enabled,concurrency:Number($('adv_prConc')?.value||10),timeoutMs:Number($('adv_prTo')?.value||3500),autoFastDeltaMs:Number($('adv_prDelta')?.value||35),failThreshold:Number($('adv_prFail')?.value||2),cooldownSec:Number($('adv_prCool')?.value||90)};
 if(sec==='subscription')return {enabled,userAgent:$('adv_subUa')?.value||'auto',customUa:$('adv_subCua')?.value||'',refreshHours:Number($('adv_subHours')?.value??6),excludeKeywords:$('adv_subExcl')?.value||'',stripPrefixes:$('adv_subStrip')?.value||''};
 if(sec==='extraRules')return {enabled,prepend:$('adv_pre')?.value||'',append:$('adv_app')?.value||''};
 return {enabled,content:$('adv_ovTxt')?.value||''};
}
const COMMON_APP_FLAGS=['--remote-debugging-port=0','--remote-debugging-port=9222','--disable-gpu','--disable-extensions'];
function flagTokens(str){return String(str||'').trim().split(/\s+/).filter(Boolean);}
function flagChipsHtml(inputId,currentVal){
 const cur=new Set(flagTokens(currentVal));
 return '<div class="flag-chips">'+COMMON_APP_FLAGS.map(f=>'<button type="button" class="flag-chip'+(cur.has(f)?' active':'')+'" data-do="toggleFlagChip" data-target="'+esc(inputId)+'" data-arg="'+esc(f)+'">'+(cur.has(f)?'✓ ':'+ ')+esc(f)+'</button>').join('')+'</div>';
}
let lastCmdPreview=null;
function drawApps(){
 const ah=state.appHost||{apps:[],env:{},tools:[]};
 const apps=ah.apps||[];
 const list=$('appHostList');if(!list)return;
 list.innerHTML=apps.map(a=>{
   const badges=(macDesktop?'<span class="tag">macOS</span>':'<span class="tag '+(a.hosted?'green':'')+'">'+(a.hosted?t('apps_hosted'):t('apps_plain'))+'</span>')
     +(a.injectEnv?'<span class="tag">'+t('apps_env')+'</span>':'')
     +(a.injectEnv&&a.includeAllProxy?'<span class="tag amber">ALL_PROXY</span>':'')
     +(a.chromium?'<span class="tag">Chromium '+t('apps_flags')+'</span>':'');
   const hostBtn=a.hasShortcut?'<button data-do="toggleHostApp" data-arg="'+esc(a.id)+'" data-act="'+(a.hosted?'0':'1')+'">'+(a.hosted?t('apps_restore'):t('apps_host'))+'</button>':'';
   const cmdBtn=macDesktop?'':'<button data-do="previewCmd" data-arg="'+esc(a.id)+'">'+t('app_cmd_btn')+'</button>';
   const bindBtn=state.nodes.length?'<button data-do="pickRuleExit" data-target="proc:'+esc(a.exeName)+'" title="'+t('pin_node')+'">'+t('pin_node')+'</button>':'';
   const argsBar=a.extraArgs?'<button type="button" class="app-args-bar" data-do="editApp" data-arg="'+esc(a.id)+'" title="'+esc(a.extraArgs)+'"><b>'+esc(t('app_args_tag'))+'</b><span>'+esc(a.extraArgs)+'</span></button>':'';
   return '<div class="app-card '+(a.hosted?'hosted':'')+'"><div class="row"><strong style="font-size:15px">'+esc(a.name)+'</strong><span class="small right">'+esc(a.exeName)+'</span></div><div class="row">'+badges+'</div>'+argsBar+'<div class="row"><button class="primary" data-do="launchApp" data-arg="'+esc(a.id)+'">'+t('apps_run')+'</button>'+hostBtn+cmdBtn+bindBtn+'<button class="bare right" data-do="editApp" data-arg="'+esc(a.id)+'">'+t('apps_flags')+'</button><button class="bare" data-do="removeApp" data-arg="'+esc(a.id)+'">'+t('remove')+'</button></div></div>';
 }).join('')||empty('apps',t('apps_empty'),macDesktop?t('apps_mac_hint'):t('apps_hint'),'<button class="primary" data-do="scanApps">'+t('apps_available')+'</button>');
 const env=ah.env||{};
 if($('envSwitch'))$('envSwitch').setAttribute('aria-checked',String(!!env.enabled));
 if($('envAutoClear'))$('envAutoClear').checked=env.autoClear??true;
 if($('envAllProxy'))$('envAllProxy').checked=!!env.includeAllProxy;
 if($('envNoProxy')&&document.activeElement!==$('envNoProxy'))$('envNoProxy').value=env.noProxy||'localhost,127.0.0.1,::1';
 const tg=$('toolSyncGrid');
 if(tg)tg.innerHTML=(ah.tools||[]).map(tool=>{
   const dis=!tool.installed&&!tool.enabled;
   const kind=['git','npm'].includes(tool.id)?tool.id:'ide';
   const name=kind==='ide'?tool.name.replace(/ 原生设置$/,''):t('tool_'+kind);
   return '<div class="tool-card '+(tool.enabled?'on':'')+'"><div class="row"><div style="flex:1;min-width:0"><strong>'+esc(name)+'</strong><br><small>'+esc(tool.installed?t('tool_'+kind+'_desc'):t('apps_missing'))+'</small></div><button class="ch-toggle" role="switch" aria-checked="'+!!tool.enabled+'" data-do="toggleTool" data-arg="'+esc(tool.id)+'" '+(dis?'disabled':'')+'><i></i></button></div></div>';
 }).join('');
}
function drawAppScan(){
 const box=$('appScanBox'),list=$('appScanList');if(!box||!list)return;
 const q=($('appScanQuery')?.value||'').trim().toLowerCase();
 const rows=scannedApps.filter(x=>!q||(x.name+' '+x.exeName+' '+x.source).toLowerCase().includes(q));
 list.innerHTML=rows.map((x,idx)=>{
   const realIdx=scannedApps.indexOf(x);
   const hint=x.suggestedArgs?' · '+x.suggestedArgs:'';
   return '<div class="scan-item"><div><strong title="'+esc(x.name)+'">'+esc(x.name)+'</strong><small title="'+esc(x.source+' · '+x.exeName+hint)+'">'+esc(x.source)+' · '+esc(x.exeName)+(x.chromium?' · Chromium':'')+esc(hint)+'</small></div><button class="'+(x.alreadyAdded?'':'primary')+'" data-do="quickHostScan" data-arg="'+realIdx+'" '+(x.alreadyAdded?'disabled':'')+'>'+(x.alreadyAdded?t('apps_added'):t('apps_host'))+'</button></div>';
 }).join('')||'<p class="small">'+t('apps_none')+'</p>';
}
let confirmAction;
function modal(title,html,confirm){
 $('modalTitle').textContent=title;
 $('modalBody').innerHTML=html+(confirm?'<div class="row">'+btn('dismiss',t('cancel'),'right')+btn('ok',t('confirm'),'primary')+'</div>':'');
 confirmAction=confirm;
 if(!$('modal').open)$('modal').showModal();
 $('modalBody').querySelector('input')?.focus();
}
function openTakeoverDialog(mode='system'){
 const occ=state.portOccupant;
 const owner=state.systemProxyOwner||'';
 if(owner)mode='system';
 if(!occ?.stoppable||!occ.pids?.length)return toast(t('proxy_changed'),true);
 const importOpt=state.nodes.length?'':'<label class="check"><input type="checkbox" id="tkImport" checked>'+t('proxy_import')+'</label>';
 const remOpt='<label class="check"><input type="checkbox" id="tkRemember"'+(state.autoTakeover?' checked':'')+'>'+t('proxy_remember_takeover')+'</label>';
 modal(t('hero_takeover',{port:occ.port}),
   '<p>'+esc(t('proxy_stop',occ))+'</p><p class="small">'+esc(occ.names.join(' · '))+'</p>'+importOpt+remOpt,
   ()=>send('takeover',{port:occ.port,expectedApp:occ.app,expectedPids:occ.pids,expectedOwner:owner,mode,importNodes:!!$('tkImport')?.checked,rememberTakeover:!!$('tkRemember')?.checked}));
}
function choose(mode){
 const start=(extra={})=>send('start',{mode,...extra});
 if(mode==='system'){
   const owner=state.systemProxyOwner||'';
   const occ=state.portOccupant;
   if(state.autoTakeover&&(owner||occ?.stoppable)){
     $('modal').close();
     start();
     return;
   }
   if(owner==='PAC'){
     modal(modeTitle(mode),'<p>'+t('proxy_pac')+'</p><div class="row">'+btn('dismiss',t('ok_got'),'right primary')+'</div>');
     return;
   }
   if(occ?.stoppable){
     modal(modeTitle(mode),'<div class="takeover-choice"><p>'+esc(t('proxy_busy',occ))+'</p><p class="small">'+t('proxy_protected')+'</p>'
       +btn('confirmTakeover',t('proxy_takeover_now',occ),'primary')
       +btn('choose',t('ports_local'),'','local')
       +(owner?btn('forceSystemOnly',t('proxy_keep_btn'),'bare',esc(owner)):'')
       +btn('dismiss',t('cancel'),'bare')+'</div>');
     return;
   }
   if(owner){
     modal(modeTitle(mode),'<p>'+esc(owner)+'</p><p>'+t('proxy_keep')+'</p>',()=>start({force:true,expectedOwner:owner}));
     return;
   }
 }
 if(mode==='system'||mode==='tun'){
   modal(modeTitle(mode),'<p>'+esc(modeDesc(mode))+'</p>',()=>start());
 }else {$('modal').close();start()}
}
function renderPresets(){
 const active=ruleDirty?'':(state&&state.activePreset||'');
 for(const b of document.querySelectorAll('.preset-btn[data-arg]')){
  const on=!!active&&b.dataset.arg===active;
  b.classList.toggle('active',on);
  b.setAttribute('aria-pressed',on?'true':'false');
 }
 const risk=!!(state&&state.cnDirectRisk);
 if($('cnRiskHome'))$('cnRiskHome').hidden=!risk;
 if($('cnRiskRules'))$('cnRiskRules').hidden=!risk;
}
function rules(){return {lines:$('raw').value,default:$('default').value}}
function updateRules(lines){
 $('raw').value=lines.join('\n');ruleDirty=true;drawRules();renderPresets();$('matched').textContent='';
}
function click(op,i){
 const lines=$('raw').value.split('\n');
 switch(op){
 case 'dismiss':$('modal').close();break;
 case 'ok':$('modal').close();confirmAction?.();break;
 case 'toggle':if(!state.busy){if(state.running)send('stop');else choose(state.nodes.length&&state.mode==='follow'?(state.platform?.windows?'system':'local'):state.mode);}break;
 case 'mode':
   modal(t('hero_mode'),Object.entries(modes).map(([k,glyph])=>btn('choose',icon(glyph)+'<span>'+modeTitle(k)+'<small>'+modeDesc(k)+'</small></span>','option '+(state.mode===k?'active':''),k)).join(''));break;
 case 'serviceCheck':
   if(!state.running){serviceResult=null;showServiceCheck();break}
   serviceChecking=true;showServiceCheck();send('serviceCheck',{service:$('checkService').value});break;
 case 'reviewGroup':$('modal').close();click('pickGroup',i);go('nodes');break;
 case 'usageChartMode':
   usageChartType=i==='bar'?'bar':'area';
   prefSet('hw_usage_chart_type',usageChartType);
   if(usageData)usagePlot(usageData);
   break;
 case 'pastRoute':showRoute(usageData?.details?.[Number(i)],true);break;
 case 'liveRoute':showRoute(visibleConnections[Number(i)],false);break;
 case 'liveConnections':trafficTab='live';go('connections');break;
 case 'trafficTab':setTrafficTab(i);break;
 case 'usageZoom':zoomUsage(Number(i));break;
 case 'usageBack':if(usageZoomBack){const prev=usageZoomBack;usageZoomBack=null;setUsagePeriod(prev.range,prev.window)}break;
 case 'usageOnlyPick':scopePickedRow();resetUsage();break;
 case 'usageDrill':changeDimension('address');break;
 case 'usageDrop':clearUsageScope(i);break;
 case 'usageReset':clearUsageScope();break;
 case 'usageBy':changeDimension(i);break;
 case 'usageApply':applyUsage();break;
 case 'usageClear':case 'usagePick':{
   usageNode=op==='usageClear'||usageNode===i?'':i;
   const row=usageData?.rows.find(r=>r.id===usageNode);
   usagePickLabel=row?usageName(row):'';refreshUsage();break;
 }
 case 'usageNext':case 'usagePrev':usagePage+=op==='usageNext'?1:-1;drawUsage();break;
 case 'portDialog':openPortDialog();break;
 case 'portReset':$('editPort').value='7890';validatePortDialog();$('editPort').select();break;
 case 'portSave':
   if(state.busy||!validatePortDialog())break;
   send('settings',{portOnly:true,port:Number($('editPort').value),portMode:$('editPolicy').value,startupMode:$('editStartup').value,autoTakeover:!!$('autoTakeover')?.checked});
   $('modal').close();break;
 case 'takeoverModal':openTakeoverDialog(state.mode==='local'?'local':'system');break;
 case 'forceSystemOnly':$('modal').close();send('start',{mode:'system',force:!!i,expectedOwner:i});break;
 case 'confirmTakeover':openTakeoverDialog('system');break;
 case 'choose':choose(i);break;
 case 'system':case 'tun':choose(state.running&&state.mode===op?'local':op);break;
 case 'automatic':
   if(!state.automatic&&state.nodes.length<2)return toast(t('sw_need_nodes'),true);
   if(settingsDirty)return toast(t('ports_busy'),true);
   send('settings',{port:state.preferredPort,target:state.target,auto:state.auto,automatic:!state.automatic,autoFast:!!state.autoFast,fallback:state.fallback??true});break;
 case 'copy':if(macDesktop){host.postMessage('copy');toast(t('hero_copy_tip'));break}navigator.clipboard.writeText('127.0.0.1:'+state.port).then(()=>toast(t('hero_copy_tip')),()=>toast(t('copy_fail'),true));break;
 case 'theme':changeTheme(document.documentElement.dataset.theme==='dark'?'light':'dark');break;

 case 'bypassAdd':{
   const val=($('bypassInput')?.value||'').trim();
   if(!val)return toast(t('pattern_required'),true);
   $('bypassInput').value='';
   send('bypass',{action:'add',value:val});break;
 }
 case 'bypassDel':send('bypass',{action:'remove',index:Number(i)});break;
 case 'bypassPresetCn':send('bypass',{action:'preset_cn'});break;
 case 'bypassPresetGame':send('bypass',{action:'preset_game'});break;
 case 'bypassImportSys':send('bypass',{action:'import_system'});break;
 case 'bypassReset':send('bypass',{action:'reset'});break;
 case 'bypassBulk':{
   const cur=(state.bypass||[]).join('\n');
   modal(t('bypass_bulk_title'),
     '<label class="small">'+esc(t('bypass_bulk_hint'))+'</label><textarea id="bypassBulkTxt" rows="9">'+esc(cur)+'</textarea>',
     ()=>send('bypass',{action:'replace',text:$('bypassBulkTxt').value}));
   break;
 }
 case 'openAppearance':go('settings');$('appearanceCard')?.scrollIntoView({behavior:'smooth',block:'nearest'});break;
 case 'setStyle':updateAppearance({style:i});break;
 case 'setFont':updateAppearance({font:i});break;
 case 'setBg':
   if(i==='custom'&&!state.appearance?.hasBg){$('bgFile').click();break;}
   updateAppearance({bgPreset:i});break;
 case 'pickBg':$('bgFile').click();break;
 case 'clearBg':
   wallpaperUri='';
   state.appearance={...defaultAppearance(),...(state.appearance||{}),hasBg:false,bgPreset:state.appearance?.bgPreset==='custom'?'none':state.appearance?.bgPreset};
   applyAppearance();send('appearance',{clearBg:true});break;
 case 'resetAppearance':
   wallpaperUri='';state.appearance={...defaultAppearance(),lang:getLang()};applyAppearance();send('appearance',{reset:true});break;
 case 'toggleAdv':
   advOpen=(advOpen===i?'':i);advDirty=false;drawAdvanced(true);break;
 case 'saveAdv':
   advDirty=false;send('advanced',{section:i,data:collectAdvSection(i)});break;
 case 'resetAdv':
   advDirty=false;send('advanced',{reset:true});break;
 case 'setProbePreset':
   if(i&&$('target')){
    $('target').value=String(i);
    settingsDirty=true;if($('settingsDirtyBadge'))$('settingsDirtyBadge').hidden=false;
    toast(t('set_target')+' → '+String(i));
   }
   break;
 case 'advTpl':{
   const el=$('adv_ovTxt');
   if(el){
     el.value='tcp-concurrent: true\nunified-delay: true\nsniffer:\n  enable: true\nhosts:\n  example.local: 127.0.0.1\n';
     advDirty=true;
   }
   break;
 }
 case 'hide':host?.postMessage(tray?'hide':'minimize');break;
 case 'resolver':{
   const port=Number($('dnsPort').value),mode=$('dnsMode').value;
   if(!Number.isInteger(port)||port<1||port>65535)return toast(t('ports_invalid'),true);
   const doh=$('dnsDoh').value.trim();
   const apply=()=>send('resolver',{mode,port,doh});
   if(state.running)modal(t('dns_apply'),'<p>'+t('dns_restart')+'</p>',apply);
   else apply();
   break;
 }
 case 'engineM':case 'engineR':{
   const engine=op==='engineR'?'rust':'mihomo';
   const apply=()=>send('engine',{engine});
   if(state.running)modal(t('core_change'),'<p>'+t('core_confirm')+'</p>',apply);
   else apply();
   break;
 }
 case 'web':
   if(browserMode)modal(t('set_web_quit'),'<p>'+t('web_quit_hint')+'</p>',()=>send('quit'));
   else send('web');
   break;
 case 'geoDat':send('geoUpdate',{format:'dat'});break;
 case 'scanClients':$('clientScanList').innerHTML='<p class="small">'+t('sub_scan')+'</p>';send('scanClients');break;
 case 'getClientUrl':send('getClientUrl',{id:i,fill:true});break;
 case 'importClientNodes':send('importClient',{id:i,saveUrl:false});break;
 case 'importClientSub':send('importClient',{id:i,saveUrl:true});break;
 case 'selectSource':send('selectSource',{id:i});break;
 case 'renameSource':{
   const sub=(state.sources||[]).find(s=>s.id===i);
   if(sub)modal(t('sub_rename'),'<input id="entry" maxlength="48" value="'+esc(sub.name||sub.domain||'')+'">',()=>send('renameSource',{id:sub.id,name:$('entry').value}));
   break;
 }
 case 'copySourceUrl':send('getSourceUrl',{i:Number(i)});break;
 case 'testOne':send('speed',{indices:[Number(i)]});break;
 case 'pickRegion':$('speedArea').value=String(i||'');drawNodes();break;
 case 'density':compactNodes=!compactNodes;prefSet('hw_compact_nodes',compactNodes?'1':'0');drawNodes();break;
 case 'toggleRail':
   railCollapsed=!railCollapsed;prefSet('hw_rail_collapsed',railCollapsed?'1':'0');applyRailState();
   setTimeout(()=>{plot();if(page==='connections'&&!chMonCollapsed)drawChannelPlot();if(page==='connections'&&trafficTab==='history'&&usageData)usagePlot(usageData);},230);
   break;
 case 'toggleChannelsBox':channelsCollapsed=!channelsCollapsed;prefSet('hw_ch_collapsed',channelsCollapsed?'1':'0');drawChannels();break;
 case 'toggleChMonitor':
   chMonCollapsed=!chMonCollapsed;
   if(!chMonCollapsed){
     const chs=state.channels||[];
     const st=chLatest[selectedMonCh];
     const curHot=st&&(st.downRate>0||st.upRate>0||st.count>0||st.down>0||st.up>0);
     if(!curHot){
       const hot=chs.find(c=>{const x=chLatest[c.id];return x&&(x.downRate>0||x.upRate>0||x.count>0||x.down>0||x.up>0);});
       if(hot){selectedMonCh=hot.id;prefSet('hw_ch_mon_sel',selectedMonCh);}
     }
   }
   prefSet('hw_ch_chart_collapsed',chMonCollapsed?'1':'0');drawChannelMonitor();break;
 case 'editChDomains':{
   const cid=String(i||selectedMonCh||'');
   const ch=(state.channels||[]).find(c=>c.id===cid);
   if(!ch)break;
   const hint=t(ch.preset?'ch_extra':'ch_domains');
   modal(t('grp_edit_doms')+' · '+chDisplayName(ch),
     '<label class="small">'+esc(hint)+'</label><textarea id="editChDoms" rows="5" placeholder="daily-cloudcode-pa.googleapis.com">'+esc(ch.domains||'')+'</textarea>',
     ()=>send('channel',{action:'update',id:ch.id,domains:$('editChDoms').value}));
   break;
 }
 case 'selectMonCh':{
   const cid=String(i||'');
   if(!chMonCollapsed&&selectedMonCh===cid){chMonCollapsed=true;}
   else{selectedMonCh=cid;chMonCollapsed=false;}
   prefSet('hw_ch_mon_sel',selectedMonCh);prefSet('hw_ch_chart_collapsed',chMonCollapsed?'1':'0');
   drawChannelMonitor();break;
 }
 case 'filterByCh':{
   const cid=String(i||selectedMonCh||'');
   connFilterCh=(connFilterCh===cid)?'':cid;
   drawChannelMonitor();setTrafficTab('live');break;
 }
 case 'clearChFilter':connFilterCh='';drawChannelMonitor();drawConnections();break;
 case 'openChannelsCfg':activeGroup=selectedMonCh;prefSet('hw_active_grp',activeGroup);channelsCollapsed=false;prefSet('hw_ch_collapsed','0');go('nodes');break;
 case 'inspectChannel':
   selectedMonCh=String(i||'');prefSet('hw_ch_mon_sel',selectedMonCh);
   chMonCollapsed=false;prefSet('hw_ch_chart_collapsed','0');
   trafficTab='channels';go('connections');break;
 case 'quickPolicy':{
   if(state.busy||state.mode==='follow')break;
   const next=String(i||'');
   if(!actions.includes(next)||state.default===next)break;
   const curLines=ruleDirty?$('raw').value:(state.lines||'');
   send('rules',{lines:curLines,default:next});
   break;
 }
 case 'speed':{
   if(state.testing){send('speed',{cancel:true});break}
   const region=$('speedArea').value;
   send('speed',activeGroup||region||$('query').value.trim()?{region,indices:filtered().map(n=>n.i)}:{});
   break;
 }
 case 'restore':case 'importSystem':case 'geoUpdate':send(op);break;
 case 'addRuleSource':{
   modal(t('rs_add'),
     '<label class="small">'+t('rs_name')+'</label><input id="rsName" maxlength="40" placeholder="'+t('rs_example')+'">'
     +'<label class="small">'+t('rs_url')+'</label><input id="rsUrl" type="url" placeholder="https://...">'
     +'<label class="small">'+t('rs_action')+'</label><select id="rsExit">'+exitOptionsHtml('DIRECT',true)+'</select>'
     +'<label class="check"><input type="checkbox" id="rsAuto" checked>'+t('geo_auto')+'</label>',
     ()=>send('ruleSource',{action:'add',name:$('rsName').value,url:$('rsUrl').value,exit:$('rsExit').value,auto:$('rsAuto').checked}));
   break;
 }
 case 'rsToggle':send('ruleSource',{action:'toggle',id:i});break;
 case 'rsAuto':send('ruleSource',{action:'auto',id:i});break;
 case 'rsRefresh':send('ruleSource',{action:'refresh',id:i});break;
 case 'rsRemove':modal(t('rs_remove'),'<p>'+t('rs_remove_note')+'</p>',()=>send('ruleSource',{action:'remove',id:i}));break;
 case 'rotate':send('rotate',{scope:'main',revision:state.routeRevision});break;
 case 'rotateChannel':send('rotate',{scope:'channel',id:i,revision:state.routeRevision});break;
 case 'diagnose':
   modal(t('hero_diag'),'<p>'+t('diag_wait')+'</p>');
   send('diagnose');break;
 case 'diagFix':
   $('modal').close();
   if(i==='start')choose(state.mode);
   else if(i==='restore')send('restore');
   else if(i==='rotate')send('rotate',{scope:'main',revision:state.routeRevision});
   else if(i==='speed')click('speed');
   else if(i==='preset_cn')send('rulePreset',{preset:'cn_smart'});
   else if(i==='go_subs')go('subs');
   break;
 case 'runClinic':{
   const raw=($('clinicInput')?.value||'').trim();
   if(!raw){toast(t('clinic_ph'),true);break;}
   clinicLoading=true;drawClinic();
   send('clinic',{target:raw});break;
 }
 case 'clinicQuick':{
   const raw=String(i||'').trim();
   if($('clinicInput'))$('clinicInput').value=raw;
   if(page!=='clinic')go('clinic');
   clinicLoading=true;drawClinic();
   send('clinic',{target:raw});break;
 }
 case 'refreshIncidents':requestIncidents();break;
 case 'incMode':{
   const next=i==='raw'?'raw':'grouped';
   if(incidentViewMode!==next){
    incidentViewMode=next;
    lastIncidentSig='';
    drawIncidents(true);
    requestIncidents();
   }
   break;
 }
 case 'toggleIncident':{
   const id=String(i||'');
   if(!id)break;
   if(expandedIncidents.has(id))expandedIncidents.delete(id);
   else expandedIncidents.add(id);
   drawIncidents(true);
   break;
 }
 case 'incViewRawHost':{
   const host=String(i||'').trim();
   incFilterHost=host;
   if($('incFilterHost'))$('incFilterHost').value=host;
   incidentViewMode='raw';
   lastIncidentSig='';
   drawIncidents(true);
   requestIncidents();
   break;
 }
 case 'incClearFilters':{
   incFilterSev='';incFilterRec='';incFilterExit='';incFilterHost='';
   if($('incFilterHost'))$('incFilterHost').value='';
   drawIncidents(true);
   break;
 }
 case 'aiSmart':send('channel',{action:'aiSmart',id:'ai'});break;
 case 'clinicAct':{
   const act=((clinicReport&&clinicReport.verdict&&clinicReport.verdict.actions)||[])[Number(i)];
   if(!act)break;
   if(clinicReport.revision!=null&&clinicReport.revision!==state.routeRevision){toast(t('service_changed'),true);break}
   if(act.kind==='ai_smart'){send('channel',{action:'aiSmart',id:act.id||'ai'});}
   else if(act.kind==='switch_node'){send('select',{i:Number(act.index)});toast(t('node_changed'));}
   else if(act.kind==='bind_node'){send('quickRule',{action:'N'+act.index,target:act.host});toast(act.host+' · '+t('node_changed'));}
   else if(act.kind==='rule_proxy'){send('quickRule',{action:'PROXY',target:act.host});toast(act.host+' · '+actTitle('PROXY'));}
   else if(act.kind==='rule_direct'){send('quickRule',{action:'DIRECT',target:act.host});toast(act.host+' · '+actTitle('DIRECT'));}
   else if(act.kind==='remove_bypass'){send('bypass',{action:'remove',value:act.value});toast(t('bypass_removed'));}
   else if(act.kind==='rotate_ip'){
     const id=clinicReport.steps.find(st=>st.id==='routing')?.channel;
     send('rotate',{scope:id?'channel':'main',id,revision:state.routeRevision});
   }
   else if(act.kind==='preset_cn'){ruleDirty=false;send('rulePreset',{preset:'cn_smart'});}
   else if(act.kind==='start_system'){choose('system');}
   else if(act.kind==='resume'){send('resume');}
   scheduleClinicRetest();
   break;
 }
 case 'clinicTempFix':{
   if(!clinicReport?.host)break;
   const act=String(i||'DIRECT').toUpperCase();
   send('tempRule',{action:act,target:clinicReport.host,minutes:15});
   scheduleClinicRetest();
   break;
 }
 case 'clinicCopyReport':copySanitizedClinicReport();break;
 case 'clinicClearDiff':clinicPrevReport=null;drawClinic();break;
 case 'dedupeRules':{
   const seen=new Set();let removed=0;
   const kept=[];
   for(const raw of $('raw').value.split('\n')){
    const line=raw.trim();
    if(!line||line.startsWith('#')){kept.push(raw);continue;}
    const m=line.match(/^(\S+)\s+(.+)$/);
    if(!m||!actionLabel(m[1])){kept.push(raw);continue;}
    const key=m[1].toUpperCase()+'|'+m[2].trim().toLowerCase();
    if(seen.has(key)){removed++;continue;}
    seen.add(key);kept.push(raw);
   }
   if(removed){updateRules(kept);toast(t('lint_deduped',{n:removed}));}
   break;
 }
 case 'scenePick':if(i)send('scene',{action:'preview',id:String(i)});break;
 case 'sceneApply':if(i){send('scene',{action:'apply',id:String(i)});$('modal').close();}break;
 case 'sceneClear':send('scene',{action:'clear'});$('modal').close();break;
 case 'homeLayoutModal':openHomeLayoutModal();break;
 case 'homeLayoutMove':{
   const [sec,dir]=String(i||'').split(':');
   moveHomeLayoutSection(sec,Number(dir)||0);
   break;
 }
 case 'homeLayoutSave':saveHomeLayoutFromModal();$('modal').close();break;
 case 'homeLayoutReset':send('homeLayout',{reset:true});$('modal').close();break;
 case 'quickServiceCheck':{
   if(i&&$('checkService')){$('checkService').value=String(i);go('clinic');click('serviceCheck');}
   break;
 }
 case 'ensureCnDirect':
   ruleDirty=false;send('rulePreset',{preset:'ensure_cn'});break;
 case 'applyPreset':
   modal(t('preset_use'),'<p>'+t('preset_confirm')+'</p>',()=>{ruleDirty=false;send('rulePreset',{preset:i})});
   break;
 case 'scanApps':
   toast(macDesktop?t('scan_apps'):t('scan_shortcuts'));
   send('appHost',{action:'scan'});break;
 case 'closeScan':$('appScanBox').hidden=true;break;
 case 'quickHostScan':{
   const item=scannedApps[Number(i)];
   if(!item)break;
   const hasLnk=!!item.shortcut;
   send('appHost',{
     action:'add',name:item.name,path:hasLnk?item.shortcut:item.exe,
     chromium:item.chromium,injectEnv:true,includeAllProxy:false,
     extraArgs:item.suggestedArgs||'',autoHost:true,createDesktopLnk:!hasLnk
   });
   item.alreadyAdded=true;drawAppScan();
   break;
 }
 case 'toggleFlagChip':{
   const targetId=i&&i.target;const flag=i&&i.arg;
   const inp=targetId?$(targetId):null;
   if(!inp||!flag)break;
   const toks=flagTokens(inp.value);
   const idx=toks.indexOf(flag);
   if(idx>=0)toks.splice(idx,1);else toks.push(flag);
   inp.value=toks.join(' ');
   const chips=inp.parentElement?.querySelectorAll('.flag-chip[data-target="'+targetId+'"]')||[];
   const cur=new Set(toks);
   for(const chip of chips){
     const f=chip.dataset.arg||'';const on=cur.has(f);
     chip.classList.toggle('active',on);
     chip.textContent=(on?'✓ ':'+ ')+f;
   }
   break;
 }
 case 'addAppModal':{
   const routeOpts='<option value="NONE">'+t('no_rule')+'</option>'+exitOptionsHtml('',false);
   modal(t('app_add'),
     (macDesktop?'<label class="small">'+t('app_path')+'</label><input id="ahPath" placeholder="/Applications/Example.app">':'<label class="small">'+t('exe_path')+'</label><input id="ahPath" placeholder="'+t('path_hint')+'">')
     +'<label class="small">'+t('app_name')+'</label><input id="ahName" maxlength="60" placeholder="Antigravity">'
     +'<label class="check"><input type="checkbox" id="ahEnv" checked>'+t('app_env')+'</label>'
     +'<label class="check"><input type="checkbox" id="ahAllProxy">'+t('app_all_proxy')+'</label>'
     +'<label class="check"><input type="checkbox" id="ahChrome" checked>'+t('app_flags')+'</label>'
     +(macDesktop?'':'<label class="check"><input type="checkbox" id="ahDesk" checked>'+t('app_shortcut')+'</label>')
     +'<label class="small">'+t('app_extra')+'</label><input id="ahExtra" maxlength="600" placeholder="--remote-debugging-port=0">'
     +'<p class="small">'+esc(t('app_extra_hint'))+'</p>'+flagChipsHtml('ahExtra','')
     +'<label class="small">'+t('app_route')+'</label><select id="ahRoute">'+routeOpts+'</select>',
     ()=>send('appHost',{action:'add',path:$('ahPath').value,name:$('ahName').value,injectEnv:$('ahEnv').checked,includeAllProxy:!!$('ahAllProxy')?.checked,chromium:$('ahChrome').checked,extraArgs:$('ahExtra').value,autoHost:true,createDesktopLnk:!!$('ahDesk')?.checked,routeExit:$('ahRoute').value}));
   const pathEl=$('ahPath'),extraEl=$('ahExtra');
   let autoFilledAg=false;
   if(pathEl&&extraEl){
     pathEl.oninput=()=>{
       if(/antigravity/i.test(pathEl.value)&&!extraEl.value.trim()&&!autoFilledAg){
         autoFilledAg=true;
         extraEl.value='--remote-debugging-port=0';
         const chip=document.querySelector('.flag-chip[data-target="ahExtra"][data-arg="--remote-debugging-port=0"]');
         if(chip){chip.classList.add('active');chip.textContent='✓ --remote-debugging-port=0';}
       }
     };
   }
   break;
 }
 case 'toggleHostApp':
   if(i&&i.target)send('appHost',{action:'host',id:i.target,enabled:i.action==='1'});break;
 case 'launchApp':send('appHost',{action:'launch',id:i});break;
 case 'previewCmd':send('appHost',{action:'cmdPreview',id:i});break;
 case 'copyAppCmd':{
   if(!lastCmdPreview?.script)break;
   navigator.clipboard.writeText(lastCmdPreview.script).then(()=>toast(t('app_cmd_copied')),()=>toast(t('copy_fail'),true));
   break;
 }
 case 'exportAppCmd':{
   if(!lastCmdPreview?.id)break;
   send('appHost',{action:'exportCmd',id:lastCmdPreview.id});
   $('modal').close();
   break;
 }
 case 'editApp':{
   const a=((state.appHost||{}).apps||[]).find(x=>x.id===i);if(!a)break;
   modal(t('apps_flags')+' · '+a.name,
     '<label class="check"><input type="checkbox" id="eaEnv" '+(a.injectEnv?'checked':'')+'>'+t('app_env')+'</label>'
     +'<label class="check"><input type="checkbox" id="eaAllProxy" '+(a.includeAllProxy?'checked':'')+'>'+t('app_all_proxy')+'</label>'
     +'<label class="check"><input type="checkbox" id="eaChrome" '+(a.chromium?'checked':'')+'>'+t('app_flags')+'</label>'
     +'<label class="small">'+t('app_no_proxy')+'</label><input id="eaNoProxy" value="'+esc(a.noProxy)+'">'
     +'<label class="small">'+t('app_extra')+'</label><input id="eaExtra" maxlength="600" value="'+esc(a.extraArgs)+'" placeholder="--remote-debugging-port=0">'
     +'<p class="small">'+esc(t('app_extra_hint'))+'</p>'+flagChipsHtml('eaExtra',a.extraArgs),
     ()=>send('appHost',{action:'update',id:a.id,injectEnv:$('eaEnv').checked,includeAllProxy:!!$('eaAllProxy')?.checked,chromium:$('eaChrome').checked,noProxy:$('eaNoProxy').value,extraArgs:$('eaExtra').value}));
   break;
 }
 case 'removeApp':
   modal(t('app_remove'),macDesktop?'<p>'+t('app_remove_note')+'</p>':'<p>'+t('shortcut_remove')+'</p>',()=>send('appHost',{action:'remove',id:i}));break;
 case 'toggleEnv':{
   const cur=!!((state.appHost||{}).env||{}).enabled;
   send('appHost',{action:'env',enabled:!cur,autoClear:$('envAutoClear').checked,includeAllProxy:!!$('envAllProxy')?.checked,noProxy:$('envNoProxy').value});break;
 }
 case 'copyEnvCmd':{
   const p=state.port||state.preferredPort||7890;
   const np=($('envNoProxy')?.value||'localhost,127.0.0.1,::1').trim()||'localhost,127.0.0.1,::1';
   let cmd='$env:HTTP_PROXY="http://127.0.0.1:'+p+'"; $env:HTTPS_PROXY="http://127.0.0.1:'+p+'"; $env:NO_PROXY="'+np+'"';
   if($('envAllProxy')?.checked)cmd+='; $env:ALL_PROXY="socks5h://127.0.0.1:'+p+'"';
   navigator.clipboard.writeText(cmd).then(()=>toast(t('cmd_copy')),()=>toast(t('copy_fail'),true));
   break;
 }
 case 'toggleTool':{
   const t=((state.appHost||{}).tools||[]).find(x=>x.id===i);if(!t)break;
   send('appHost',{action:'tool',id:t.id,enabled:!t.enabled});break;
 }
 case 'fast':case 'lowest':{
   const indices=filtered().filter(n=>n.d>0).map(n=>n.i);
   if(!indices.length)return toast(t('need_test'),true);
   selectInScope({indices,strategy:op==='fast'?'smart':'latency'});break;
 }
 case 'select':selectInScope({i},'');break;
 case 'undoSelection':send('undoSelection',{revision:state.routeRevision});break;
 case 'startSaved':
   if(state.running&&state.mode==='follow')modal(t('switch_local'),'<p>'+esc(t('switch_local_note'))+'</p>',()=>choose('local'));
   else if(!state.running)choose('local');
   break;
 case 'refresh':case 'pin':send(op,{i});break;
 case 'checkUpdate':
  if($('updateStatus'))$('updateStatus').textContent=t('set_update_checking');
  send('checkUpdate');break;
 case 'openRelease':send('openRelease',{url:i});break;
 case 'exportBackup':send('exportBackup',{includeNodes:!!$('backupIncNodes')?.checked});break;
 case 'importBackupBtn':$('backupFile')?.click();break;
 case 'rename':modal(t('node_alias'),'<input id="entry" maxlength="90" value="'+esc(state.nodes[i].name)+'">',()=>send('rename',{i,name:$('entry').value}));break;
 case 'remove':modal(t('nodes_remove'),'<p>'+esc(state.nodes[i].name)+' '+t('node_delete')+'</p>',()=>send('remove',{i}));break;
 case 'fetch':
   if(!$('url').value.trim())return toast(t('sub_url_required'),true);
   send('import',{url:$('url').value,remember:$('remember').checked,allowInsecure:!!$('allowInsecure')?.checked});break;
 case 'import':send('import',{text:$('text').value,allowInsecure:!!$('allowInsecure')?.checked});break;
 case 'file':$('file').click();break;
 case 'source':send('source',{i,auto:!state.sources[i].auto});break;
 case 'forget':modal(t('sub_remove'),'<p>'+t('sub_remove_hint')+'</p>',()=>send('source',{i,remove:true}));break;
 case 'pause':pause=!pause;if(pause)stopDetails();else refreshTraffic();frozen=pause?data:null;$('pause').textContent=pause?t('conn_resume'):t('conn_pause');drawConnections();break;
 case 'clear':logs=[];drawLogs();break;
 case 'addRule':
   if(!$('pattern').value.trim())return toast(t('domain_required'),true);
   updateRules([...lines.filter(x=>x.trim()),$('action').value+' '+$('pattern').value.trim()]);$('pattern').value='';break;
 case 'preview':send('preview',{...rules(),host:$('pattern').value});break;
 case 'edit':modal(t('edit_rule'),'<input id="entry" value="'+esc(lines[i])+'">',()=>{lines[i]=$('entry').value;updateRules(lines)});break;
 case 'up':case 'down':{
   const j=i+(op==='up'?-1:1);
   if(j>=0&&j<lines.length){[lines[i],lines[j]]=[lines[j],lines[i]];updateRules(lines)}break;
 }
 case 'disable':lines[i]=/^\s*#/.test(lines[i])?lines[i].replace(/^\s*#\s*/,''):'# '+lines[i];updateRules(lines);break;
 case 'delete':lines.splice(i,1);updateRules(lines);break;
 case 'ruleSet':send('ruleSet',{text:$('ruleSetInput').value,action:$('action').value});break;
 case 'saveRules':send('rules',rules());break;
 case 'unblockAutostart':send('autostart',{unblock:true});break;
 case 'openGlobe':go('connections');setTrafficTab('globe');break;
 case 'globePause':
  if(globeInst){
   globeInst.setPaused(!globeInst.paused);
   if($('globePauseBtn'))$('globePauseBtn').textContent=t(globeInst.paused?'globe_resume':'globe_pause');
  }
  break;
 case 'globeReset':globeSelItem=null;globeInst?.resetView();renderGlobeDetail();break;
 case 'globeToggleHud':
  if($('globeStage')){
   const hid=$('globeStage').classList.toggle('hud-hidden');
   if($('globeHudBtn'))$('globeHudBtn').setAttribute('aria-pressed',String(!hid));
  }
  break;
 case 'globeFocusRoute':{
  const rt=lastGlobeSum?.topRoutes?.find(x=>x.key===i);
  if(rt&&globeInst){
   globeInst.focusHub(rt.focusCode,rt.arcKey);
   globeSelItem={kind:'route',key:rt.key,route:rt};
   renderGlobeHud(lastGlobeSum);
   renderGlobeDetail();
  }
  break;
 }
 case 'globeFocusHub':{
  const hb=lastGlobeSum?.topHubs?.find(x=>x.code===i);
  if(hb&&globeInst){
   globeInst.focusHub(hb.code,'hub:'+hb.code);
   globeSelItem={kind:'hub',key:'hub:'+hb.code,hub:hb};
   renderGlobeHud(lastGlobeSum);
   renderGlobeDetail();
  }
  break;
 }
 case 'globeFilterApp':{
  if($('globeApp')){
   $('globeApp').value=$('globeApp').value===i?'':String(i||'');
   updateGlobeData();
  }
  break;
 }
 case 'globeLowPower':
  if(globeInst){
   globeInst.setLowPower(!globeInst.lowPower);
   if($('globeLowBtn'))$('globeLowBtn').setAttribute('aria-pressed',String(globeInst.lowPower));
  }
  break;
 case 'globeFullscreen':
  if($('globeCard')){
   const fs=$('globeCard').classList.toggle('is-fullscreen');
   if($('globeFullBtn'))$('globeFullBtn').textContent=t(fs?'globe_exit_full':'globe_full');
   setTimeout(()=>globeInst?.resize(),60);
  }
  break;
 case 'togglePrivacy':send('extensions',{privacy:!extOn('privacy')});break;
 case 'toggleExt':if(i)send('extensions',{[i]:!extOn(i)});break;
 case 'resetExt':send('extensions',{reset:true});break;
 case 'openCmdPalette':openCmdPalette();break;
 case 'closeCmdPalette':closeCmdPalette();break;
 case 'openTempPause':openTempPauseModal();break;
 case 'tempPauseDo':send('tempPause',{minutes:Number(i)||15});$('modal').close();break;
 case 'cancelTempPause':send('cancelTempPause');break;
 case 'tempRuleModal':if(i)openTempRuleModal(i);break;
 case 'tempRuleDo':
  if($('trTarget'))send('tempRule',{action:$('trAction').value,target:$('trTarget').value,minutes:Number($('trMin').value)||15});
  $('modal').close();break;
 case 'cancelTempRule':send('cancelTempRule',i==='ALL'?{all:true}:{id:i});break;
 case 'cancelTempNode':send('cancelTempNode');break;
 case 'nodeDetail':openNodeDetailModal(Number(i));break;
 case 'tempNodeDo':{
  const parts=String(i||'').split(':');
  const idx=Number(parts[0]),mins=Number(parts[1])||15;
  if(Number.isInteger(idx)&&idx>=0){send('tempNode',{index:idx,minutes:mins});$('modal').close();}
  break;
 }
 case 'selectNodeFromDetail':
  if(Number.isInteger(Number(i))){selectInScope({i:Number(i)});$('modal').close();}
  break;
 case 'cleanNodesModal':openCleanNodesModal();break;
 case 'pruneNodesDo':{
  const rmDup=!!$('cnDup')?.checked,rmFail=!!$('cnFail')?.checked,rmInfo=!!$('cnInfo')?.checked;
  if(!rmDup&&!rmFail&&!rmInfo){toast(t('clean_nodes_none'),true);break;}
  send('pruneNodes',{removeDuplicates:rmDup,removeFailed:rmFail,removeInfo:rmInfo});
  $('modal').close();
  break;
 }
 case 'createSnapshot':send('snapshot',{action:'create',reason:'manual'});break;
 case 'diffSnapshot':if(i)send('snapshot',{action:'diff',id:i});break;
 case 'restoreSnapshot':if(i)modal(t('snap_restore_title'),'<p>'+esc(t('snap_restore_hint'))+'</p>',()=>send('snapshot',{action:'restore',id:i}));break;
 case 'deleteSnapshot':if(i)send('snapshot',{action:'delete',id:i});break;
 case 'retryPort':case 'saveSettings':send('settings',{retryPort:op==='retryPort',portMode:$('portMode').value,speedRegion:$('autoRegion').value,port:$('port').value,target:$('target').value,auto:$('auto').checked,automatic:$('automatic').checked,autoFast:$('autoFast').checked,fallback:$('fallback').checked,autoTakeover:!!$('setAutoTakeover')?.checked});break;
 case 'quickRule':
   if(i&&i.action&&i.target)send('quickRule',{action:i.action,target:i.target});break;
 case 'pickRuleExit':
   if(i&&i.target){
     const defExit=state.regions?.length?('REGION:'+state.regions[0].code):(state.nodes.length?'N0':'PROXY');
     modal(t('pin_node'),
       '<p><strong>'+esc(i.target)+'</strong> · '+t('quick_note')+'</p>'
       +'<label class="small">'+t('pick_target')+'</label><select id="quickExitSel">'+exitOptionsHtml(defExit,false)+'</select>',
       ()=>send('quickRule',{action:$('quickExitSel').value,target:i.target}));
   }
   break;
 case 'fillChTpl':{
   const tpl=channelTemplates[Number(i)];
   if(tpl&&$('chName')&&$('chDoms')){$('chName').value=t(tpl[0]);$('chDoms').value=tpl[1];}
   break;
 }
 case 'pickGroup':{
   activeGroup=String(i||'');
   prefSet('hw_active_grp',activeGroup);
   if(activeGroup&&channelsCollapsed){channelsCollapsed=false;prefSet('hw_ch_collapsed','0');}
   drawChannels();drawNodes();break;
 }
 case 'setGroupPolicy':{
   const ch=(state.channels||[]).find(c=>c.id===activeGroup);
   if(!ch)break;
   const val=String(i||'PROXY');
   if(val==='REGION:AI')send('channel',{action:'aiSmart',id:ch.id});
   else if(val==='PROXY')send('channel',{action:'update',id:ch.id,exit:'PROXY',enabled:false});
   else send('channel',{action:'update',id:ch.id,exit:val,enabled:true});
   break;
 }
 case 'toggleChannel':{
   const ch=(state.channels||[]).find(c=>c.id===i);
   if(ch)send('channel',{action:'update',id:ch.id,enabled:!ch.enabled});
   break;
 }
 case 'removeChannel':
   modal(t('ch_remove'),'<p>'+t('ch_remove_note')+'</p>',()=>send('channel',{action:'remove',id:i}));break;
 case 'addChannel':{
   const chips=channelTemplates.map(([name],idx)=>'<button type="button" class="tpl-chip" data-do="fillChTpl" data-arg="'+idx+'">'+esc(t(name))+'</button>').join('');
   const defExit=state.regions?.length?('REGION:'+state.regions[0].code):(state.nodes.length?'N0':'PROXY');
   modal(t('ch_create'),
     '<label class="small">'+t('ch_tpl')+'</label><div class="tpl-chips">'+chips+'</div>'
     +'<label class="small">'+t('ch_name')+'</label><input id="chName" maxlength="40" placeholder="'+t('ch_example')+'">'
     +'<label class="small">'+t('ch_domains')+'</label><textarea id="chDoms" rows="3" placeholder="youtube.com\ngooglevideo.com"></textarea>'
     +'<label class="small">'+t('pick_target')+'</label><select id="chExit">'+exitOptionsHtml(defExit,false)+'</select>',
     ()=>send('channel',{action:'add',name:$('chName').value,domains:$('chDoms').value,exit:$('chExit').value}));
   break;
 }
 }
}
document.addEventListener('click',e=>{
 const b=e.target.closest('button,g[data-do=usageZoom]');
 if(b){
  if(b.disabled)return;
  if(b.dataset.page)go(b.dataset.page);
  if(b.dataset.do){
    const arg=(b.dataset.do==='quickRule'||b.dataset.do==='pickRuleExit'||b.dataset.do==='toggleHostApp'||b.dataset.do==='toggleFlagChip')?{action:b.dataset.act,target:b.dataset.target??b.dataset.arg,arg:b.dataset.arg}:(b.dataset.arg??b.dataset.ch??(['choose','forceSystemOnly'].includes(b.dataset.do)?b.dataset.i:Number(b.dataset.i)));
    click(b.dataset.do,arg);
  }
  return;
 }
 const incRow=e.target.closest('.inc-row[data-inc-toggle]');
 if(incRow){
  click('toggleIncident',incRow.dataset.incToggle);
  return;
 }
 const subCard=e.target.closest('.sub-card[data-do=selectSource]');
 if(subCard&&!state.busy){
  if(!subCard.classList.contains('active'))click('selectSource',subCard.dataset.arg);
  return;
 }
 const card=e.target.closest('.node[data-select-node]');
 if(card&&!state.busy){
  const idx=Number(card.dataset.selectNode);
  selectInScope({i:idx});
 }
});
function checkView(){
 const placeholders=value=>(String(value).match(/\{\w+\}/g)||[]).sort().join();
 for(const lang of Object.keys(LANGUAGES)){
   const pack=I18N[lang];
   for(const [key,source] of Object.entries(I18N.zh)){
     if(!pack[key]||placeholders(source)!==placeholders(pack[key]))throw Error('i18n '+lang+' '+key);
   }
   for(const code of Object.keys(I18N.zh.regions))if(!pack.regions[code])throw Error('region '+lang+' '+code);
 }
 for(const p of nav){
   go(p);if($(p).hidden||$('scroll').scrollWidth>$('scroll').clientWidth+2)throw Error('layout '+p);
 }
 if($('engineM').getAttribute('aria-pressed')!==String(state.engine!=='rust'))throw Error('engine selector');
 const original=state;
 state={...state,engine:'rust',dnsMode:'fake-ip',dnsPort:1053};
 go('settings');render();
 stats({at:Date.now()/1000,up:0,down:0,count:0,rows:[],native:{activeTcp:7,activeUdp:3,udpDrops:0,failedDials:0,rejected:0,activeLeases:8,hits:3,upstreamErrors:0}});
 if($('dnsSettings').hidden||$('nativeMetrics').children.length!==8||$('dnsMode').value!=='fake-ip')throw Error('Rust metrics');
 $('dnsPort').value='5300';$('dnsDoh').value='https://dns.example/dns-query';render();
 if($('dnsDoh').value!=='https://dns.example/dns-query'||$('dnsPort').value!=='5300'||$('scroll').scrollWidth>$('scroll').clientWidth+2)throw Error('DNS layout');
 state={...state,delays:{},portMode:'inherit',inheritedPort:18888,portShifted:true,portTarget:18888,speedRegion:'JP',
   nodes:['香港','日本'].map((name,i)=>({name,type:'http',server:'192.0.2.'+(i+1),port:8181})),
   regions:[{code:'JP',label:'日本',indices:[1]}]};
 render();
 if($('autoRegion').value!=='JP'||!$('portHint').textContent.includes('18888'))throw Error('settings inheritance');
 go('nodes');$('speedArea').value='JP';$('query').value='192.0.2.2';drawNodes();
 if(filtered().length!==1||filtered()[0].i!==1||$('speedButton').getAttribute('aria-label')!==t('nodes_probe_scope',{n:1})||!$('speedButton').querySelector('svg'))throw Error('scope');
 const single=$('nodeGrid').querySelector('[data-do="testOne"]');
 if(single.dataset.i!=='1'||!single.querySelector('svg')||single.disabled||!single.getAttribute('aria-label'))throw Error('single probe');
 state.testing=true;state.speedDone=0;state.speedTotal=1;render();
 const pill=$('nodeDelay1');updateDelay({index:1,delay:42,speedDone:1});
 if(!pill||pill!==$('nodeDelay1')||pill.textContent!=='42 ms')throw Error('live delay');
 if(!$('nodeSig1')?.querySelector('svg')||$('probeBar').hidden||!$('regionChips').querySelector('[data-do="pickRegion"]'))throw Error('clash ui');
 click('density');if(!$('nodeGrid').classList.contains('compact'))throw Error('compact toggle');click('density');
 if($('speedButton').getAttribute('aria-label')!==t('nodes_probe_stop')||!$('nodeGrid').querySelector('[data-do="testOne"]').disabled||$('dnsApply').disabled)throw Error('background probe');
 $('query').value='';$('speedArea').value='';
 state=original;render();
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
 for(const st of ['aurora','cyber','harbor']){
   state.appearance={...defaultAppearance(),style:st,bgPreset:'mesh'};applyAppearance();
   if(document.documentElement.dataset.style!==st||!document.body.classList.contains('has-bg'))throw Error('style '+st);
 }
 wallpaperUri='data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
 state.appearance={...defaultAppearance(),bgPreset:'custom',hasBg:true};applyAppearance();
 if(document.body.dataset.bg!=='custom')throw Error('custom bg');
 wallpaperUri='';state.appearance=defaultAppearance();applyAppearance();
 state.appearance={...defaultAppearance(),lang:'en'};applyAppearance();paintTheme();
 if(getLang()!=='en'||$('headerLang').value!=='en'||$('langMode').value!=='en')throw Error('i18n en');
 state.appearance=defaultAppearance();applyAppearance();paintTheme();
 trafficTab='channels';
 const prevChs=state.channels,prevChCol=chMonCollapsed,prevChSel=selectedMonCh,prevChFilt=connFilterCh;
 chMonCollapsed=false;selectedMonCh='gemini';connFilterCh='';
 state={...state,channels:[
   {id:'gemini',name:'Gemini',preset:'gemini',domains:'',exit:'PROXY',enabled:true},
   {id:'chatgpt',name:'ChatGPT',preset:'openai',domains:'',exit:'PROXY',enabled:false}
 ]};
 const nowSec=Date.now()/1000;
 go('connections');
 stats({at:nowSec-1,up:100,down:400,count:1,rows:[{id:'1',app:'app.exe',dest:'gemini.google.com:443',net:'TCP',out:'HK',rule:'DOMAIN-SUFFIX',up:100,down:400,channels:['gemini']}],channels:{gemini:{up:100,down:400,upRate:100,downRate:400,count:1,exits:['HK']},chatgpt:{up:0,down:0,upRate:0,downRate:0,count:0,exits:[]}}});
 stats({at:nowSec,up:300,down:1200,count:2,rows:[{id:'1',app:'app.exe',dest:'gemini.google.com:443',net:'TCP',out:'HK',rule:'DOMAIN-SUFFIX',up:200,down:1000,channels:['gemini']},{id:'2',app:'app.exe',dest:'example.org:443',net:'TCP',out:'DIRECT',rule:'MATCH',up:100,down:200,channels:[]}],channels:{gemini:{up:200,down:1000,upRate:100,downRate:600,count:1,exits:['HK']},chatgpt:{up:0,down:0,upRate:0,downRate:0,count:0,exits:[]}}});
 if(!$('chPlot').querySelector('svg')||$('chMonGrid').querySelectorAll('.ch-mon-tile').length!==2)throw Error('channel monitor chart');
 click('filterByCh','gemini');
 if($('connectionsList').querySelectorAll('tr').length!==1||$('connChChip').hidden)throw Error('channel conn filter');
 click('clearChFilter');
 if($('connectionsList').querySelectorAll('tr').length!==2||!$('connChChip').hidden)throw Error('channel filter clear');
 click('toggleChMonitor');
 if(!$('chMonDetail').hidden||$('chMonBody').hidden||$('chMonGrid').querySelectorAll('.ch-mon-tile').length!==2||!$('chMonCard').classList.contains('is-collapsed'))throw Error('channel monitor collapse');
 click('selectMonCh','gemini');
 if($('chMonDetail').hidden||$('chMonCard').classList.contains('is-collapsed'))throw Error('channel monitor expand');
 click('selectMonCh','gemini');
 if(!$('chMonDetail').hidden)throw Error('channel monitor accordion');
 click('toggleChMonitor');
 if($('scroll').scrollWidth>$('scroll').clientWidth+2)throw Error('channel monitor overflow');
 state.channels=prevChs;chMonCollapsed=prevChCol;selectedMonCh=prevChSel;connFilterCh=prevChFilt;
 go('clinic');
 clinicReport={target:{url:'https://example.org',host:'example.org',port:443},steps:[{id:'local_net',ok:true,status:'ok',ms:18,title:'本地 Wi-Fi',detail:'ok'},{id:'direct',ok:false,status:'reset',ms:40,title:'直连',detail:'reset'}],verdict:{level:'warn',code:'direct_reset_use_proxy',title:'走直连被重置',summary:'建议改走代理',actions:[{kind:'rule_proxy',host:'example.org',label:'强制走代理'}]}};
 const cNow=Math.floor(Date.now()/1000);
 incidentsList=[
  {id:'g|example.org:443|MATCH|DIRECT|tls_handshake|direct_reset|1|N1|'+(cNow-18),ts:cNow,firstTs:cNow-18,count:5,grouped:true,host:'example.org',port:443,rule:'MATCH',exit:'DIRECT',stage:'tls_handshake',reason:'direct_reset',errorCode:'ERR_CONNECTION_RESET',reasonText:'直连握手被重置',recovered:true,recoveredBy:'JP-01',elapsedMs:88,severity:'recovered',severityLevel:'ok'},
  {id:'g|api.example.org:443|MATCH|N0|tls_handshake|reset|0||'+(cNow-25),ts:cNow-2,firstTs:cNow-25,count:7,grouped:true,host:'api.example.org',port:443,rule:'MATCH',exit:'HK-01',stage:'tls_handshake',reason:'reset',errorCode:'ERR_CONNECTION_RESET',reasonText:'连接被重置（ERR_CONNECTION_RESET）',recovered:false,recoveredBy:'',elapsedMs:164,severity:'persistent',severityLevel:'warn'},
 ];
 drawClinic();drawClinicHealth(true);drawIncidents(true);
 if($('clinicHealthGrid').children.length!==6||$('clinicResult').querySelectorAll('.clinic-step').length!==2||$('incidentList').querySelectorAll('.inc-row').length!==2||$('scroll').scrollWidth>$('scroll').clientWidth+2)throw Error('clinic layout');
 // Verify expand state persists across live count updates without collapsing
 click('toggleIncident',incidentsList[1].id);
 if(!$('incidentList').querySelector('.inc-item.is-open .inc-detail'))throw Error('incident expand');
 incidentsList=[incidentsList[0],{...incidentsList[1],count:8,ts:cNow}];
 drawIncidents();
 if(!$('incidentList').querySelector('.inc-item.is-open .inc-detail')||!$('incidentList').textContent.includes('×8'))throw Error('incident preserve expand');
 expandedIncidents.clear();clinicReport=null;incidentsList=[];drawClinic();drawClinicHealth(true);drawIncidents(true);
 trafficTab='history';
 const savedAi={state,activeGroup,channelsCollapsed};
 channelsCollapsed=false;
 for(const lang of Object.keys(LANGUAGES))for(const theme of ['light','dark']){
   state={...savedAi.state,theme,appearance:{...defaultAppearance(),lang},active:0,mode:'local',
    running:true,default:'PROXY',delays:{0:68,1:-1},probeIssues:{1:'unsupported'},
    nodeHealth:{0:{ok:6,total:10,loss:40},1:{ok:0,total:10,loss:100}},
    nodes:[{name:'HK 01',type:'http'},{name:'JP 01',type:'http'}],
    regions:[{code:'HK',label:'香港',indices:[0]},{code:'JP',label:'日本',indices:[1]}],
    channels:['ai','gemini','openai','claude','copilot'].map(preset=>({preset,id:preset,name:preset,enabled:false,exit:'PROXY'}))};
   activeGroup='ai';applyAppearance();paintTheme();go('nodes');
   if(getLang()!==lang||$('headerLang').value!==lang||$('langMode').value!==lang||
      document.documentElement.lang!==(lang==='zh'?'zh-CN':lang)||$('title').textContent!==t('nav_nodes')||
      Object.entries(trayLabels()).some(([k,v])=>!v||k===v))throw Error('language '+lang);
   for(const op of ['addChannel','addRuleSource','addAppModal']){
     click(op);
     if(!$('modal').open||$('modalBody').scrollWidth>$('modalBody').clientWidth+2)throw Error('dialog '+op+' '+lang);
     $('modal').close();
   }
   const overflow=el=>el.scrollWidth>el.clientWidth+2;
   const rate=i=>$('nodeDelay'+i).parentElement.querySelector('.stab-pill');
   if(!$('nodeDelay0').classList.contains('ok')||!$('nodeSig0').querySelector('.ok')||
      $('nodeDelay1').textContent!==t('probe_skipped')||overflow($('nodeGrid')))throw Error('probe layout '+lang+theme);
   if(!compactNodes&&(rate(0).textContent!=='60%'||rate(1).textContent!=='0%'))throw Error('probe rate');
   for(const [issue,label] of [['tls',t('probe_tls')],['http_403','HTTP 403'],['timeout',t('nodes_timeout')],['failed',t('probe_fail')]]){
     updateDelay({index:0,delay:-1,issue,speedDone:1});
     if($('nodeDelay0').textContent!==label||$('heroDelay').textContent!==label||overflow($('nodeGrid')))throw Error('probe '+issue);
   }
   updateDelay({index:0,delay:220,health:{ok:7,total:10,loss:30},speedDone:1});
   if(!$('heroDelay').classList.contains('warn')||!$('nodeDelay0').classList.contains('warn'))throw Error('probe warn tier');
   updateDelay({index:0,delay:1280,health:{ok:7,total:10,loss:30},speedDone:1});
   if(rate(0).textContent!=='70%')throw Error('probe rate update');
   if(!$('heroDelay').classList.contains('slow')||state.probeIssues[0]||$('nodeDelay0').title!==t('probe_ok'))throw Error('probe recovery');
   go('connections');
   for(const tab of ['live','channels','history']){
     setTrafficTab(tab);
     if(overflow($('scroll'))||overflow($('trafficTabs'))||
        [$('connLive'),$('chMonCard'),$('usageCard')].filter(el=>!el.hidden).length!==1)
       throw Error('traffic tabs '+tab+lang+theme);
   }
   const oldUsage=usageData,oldPick=usageNode,oldBy=usageBy,graph=$('usageGraph').checked;
   usageData={rows:[{id:'test',name:'Long node '.repeat(12),up:12000,down:6800000}],points:[[0,0],[12000,6800000]],step:30,start:0,end:60};
   usageNode='test';
   usageData.apps=[{id:'app',name:'Long application '.repeat(10)}];usageData.unidentified=128;
   usageData.details=[{app:'Long application '.repeat(10),host:'subdomain.'.repeat(22)+'example',service:'cloudcode',node:'Long exit '.repeat(12),exit:'test',up:12000,down:6800000}];
   for(usageBy of ['service','app','address','node']){
    $('usageGraph').checked=true;drawUsage();
    if($('usageDetails').hidden||overflow($('usageDetails'))||overflow($('usageCard')))throw Error('destination details '+lang+theme+usageBy);
   }
   showRoute(usageData.details[0],true);
   if(!$('modalBody').textContent.includes(t('not_recorded'))||overflow($('modalBody')))throw Error('history route '+lang+theme);
   $('modal').close();
   if(!$('usageChart').querySelector('g[data-do=usageZoom]')||overflow($('usageCard'))||overflow($('usageRows')))throw Error('traffic chart '+lang+theme);
   $('usageGraph').checked=false;drawUsage();
   if(!$('usageChart').hidden||!$('usageRows').querySelector('button'))throw Error('traffic list');
   $('usageGraph').checked=graph;usageNode=oldPick;usageBy=oldBy;usageData=oldUsage;drawUsage();
   state.platform={...state.platform,windows:true};state.autoTakeover=false;
   go('home');render();openPortDialog();
   if(!$('autoTakeover')||$('autoTakeover').checked)throw Error('auto takeover default');
   if(!$('modal').open||overflow($('modal'))||overflow($('modalBody'))||overflow($('scroll')))throw Error('port layout '+lang+theme);
   $('editPort').value='65536';
   if(validatePortDialog())throw Error('port validation');
   click('portReset');
   if($('editPort').value!=='7890'||!validatePortDialog())throw Error('reset port');
   $('modal').close();
   state.portOccupant={app:'Proxy',port:7890,stoppable:true,names:['Proxy'],pids:[123]};
   state.systemProxyOwner='127.0.0.1:7890';
   choose('system');
   if(!$('modalBody').querySelector('[data-do=confirmTakeover]')||overflow($('modalBody')))throw Error('system choices');
   click('confirmTakeover');
   if(!$('modalBody').querySelector('[data-do=ok]')||!$('tkRemember')||overflow($('modalBody')))throw Error('takeover confirmation');
   $('modal').close();
   state.sources=[
    {id:'s1',name:'DemoSub.net',domain:'sub.example.org',hasUrl:true,updated:Math.floor(Date.now()/1000)-600,count:24,preview:'HK-01 · SG-02 · JP-03',auto:true,active:true,usage:{upload:100*1073741824,download:512*1073741824,total:1650*1073741824,expire:0}},
    {id:'s2',name:'BackupSub.net',domain:'b.example.org',hasUrl:true,updated:Math.floor(Date.now()/1000)-600,count:12,preview:'US-01 · JP-02',auto:true,active:false}
   ];
   go('subs');render();
   if(!$('sourceList').querySelector('.sub-card.active')||overflow($('scroll'))||overflow($('sourceList')))throw Error('sub cards '+lang+theme);
   const inactiveSub=$('sourceList').querySelector('.sub-card:not(.active)');
   if(!inactiveSub)throw Error('inactive sub card');
   let switchedId='';const origSend=send;send=(op,extra)=>{if(op==='selectSource')switchedId=extra?.id||''};
   try{inactiveSub.querySelector('.sub-card-title').click();}finally{send=origSend;}
   if(switchedId!=='s2')throw Error('sub card click did not switch');
   state.sources=[];go('nodes');
   for(const ch of state.channels){
    activeGroup=ch.id;drawChannels();
    if($('aiHint').hidden||!$('channelGrid').querySelector('.ai-policy')||overflow($('scroll'))||overflow($('aiHint'))||overflow($('channelGrid')))throw Error('AI group '+lang+theme+ch.id);
   }
   Object.assign(state.channels[0],{enabled:true,exit:'REGION:AI'});activeGroup='ai';drawChannels();
   if(!$('aiHint').hidden||!$('channelGrid').querySelector('.ai-policy.active')||overflow($('scroll')))throw Error('AI policy');
   clinicReport={steps:[],verdict:{code:'ai_region_hk',actions:[{kind:'ai_smart'}]}};
   go('clinic');drawClinic();
   if(!$('clinicResult').textContent.includes(t('ai_fix'))||overflow($('scroll'))||overflow(document.querySelector('.clinic-samples'))||overflow($('clinicResult')))throw Error('AI clinic '+lang+theme);
 }
 clinicReport=null;state=savedAi.state;activeGroup=savedAi.activeGroup;channelsCollapsed=savedAi.channelsCollapsed;
 applyAppearance();paintTheme();drawChannels();drawClinic();
 const prevRisk=state.cnDirectRisk;
 state.cnDirectRisk=true;renderPresets();
 if($('cnRiskHome').hidden||$('cnRiskRules').hidden)throw Error('cnRisk banner');
 state.cnDirectRisk=prevRisk;renderPresets();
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
 if(m.trayAction)handleTrayAction(m);
 switch(m.event){
 case 'state':
   if(page==='connections'&&state.running&&!m.running)refreshTraffic();
   if(state.started!==m.started||state.routeRevision!==m.routeRevision)serviceResult=null;
   state=m;render();
   if(testing&&!window.checkScheduled){window.checkScheduled=true;setTimeout(checkView,650)}
   break;
 case 'serviceCheck':serviceChecking=false;serviceResult=m;showServiceCheck();break;
 case 'usage':acceptUsage(m);break;
 case 'stats':stats(m);break;
 case 'wallpaper':wallpaperUri=m.data||'';applyAppearance();break;
 case 'delay':updateDelay(m);break;
 case 'notice':
   logs.unshift(m);logs.length=Math.min(logs.length,300);drawLogs();
   if(!testing&&(m.kind==='error'||logs.length>1))toast(m.translations?.[getLang()]??m.message,m.kind==='error');break;
 case 'imported':
   for(const k of ['text','url','file'])$(k).value='';
   $('filename').textContent='';go('nodes');break;
 case 'clientUrl':
   if(m.url){
     if(m.fill&&$('url'))$('url').value=m.url;
     navigator.clipboard?.writeText(m.url).catch(()=>{});
     toast(t('sub_url_copied'));
   }
   break;
 case 'sourceUrl':
   if(m.url){
     navigator.clipboard?.writeText(m.url).catch(()=>{});
     toast(t('sub_url_copied'));
   }
   break;
 case 'ruleSet':{
   const existing=$('raw').value.trimEnd().split('\n').filter(Boolean);
   updateRules([...new Set([...existing,...m.lines])]);
   $('ruleSetInput').value='';
   $('matched').textContent=t('rules_checked',{n:m.lines.length});
   break;
 }
 case 'preview':$('matched').textContent=m.text;if(m.line)highlightRuleLine(m.line);break;
 case 'scenePreview':showScenePreviewModal(m);break;
 case 'diagnose':showDiagnose(m);break;
 case 'clinic':clinicLoading=false;clinicReport=m.failed?null:m;drawClinic();break;
 case 'incidents':{
  if(typeof m.grouped==='boolean'&&m.grouped!==(incidentViewMode==='grouped'))break;
  incidentsList=m.rows||[];
  if(m.capacity)incidentsCapacity=m.capacity;
  if(page==='clinic'){drawIncidents();drawClinicHealth();}
  break;
 }
 case 'appScan':scannedApps=m.items||[];$('appScanBox').hidden=false;drawAppScan();break;
 case 'appCmdPreview':{
   lastCmdPreview={id:m.id,script:m.script||'',fileName:m.fileName||''};
   modal(t('app_cmd_title')+(m.fileName?' · '+m.fileName:''),
     '<p class="small">'+esc(t('app_cmd_desc'))+'</p>'
     +'<pre class="cmd-preview">'+esc(m.script||'')+'</pre>'
     +'<div class="row wrap">'
     +'<button type="button" data-do="copyAppCmd">'+esc(t('app_cmd_copy'))+'</button>'
     +'<button type="button" class="primary" data-do="exportAppCmd">'+esc(t('app_cmd_save'))+'</button>'
     +'<button type="button" class="bare right" data-do="dismiss">'+esc(t('cancel'))+'</button></div>');
   break;
 }
 case 'clientScan':drawClientScan(m.items||[]);break;
 case 'updateInfo':renderUpdateInfo(m);break;
 case 'snapshotDiff':showSnapshotDiff(m);break;
 case 'ruleLint':break;
 case 'backupData':{
  const blob=new Blob([m.content||'{}'],{type:'application/json;charset=utf-8'});
  const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);
  a.download=m.filename||'harborwing-backup.json';
  document.body.appendChild(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(a.href),1500);
  break;
 }
 }
});
function renderUpdateInfo(m){
 const el=$('updateStatus');if(!el)return;
 const parts=[];
 if(m.hasStableUpdate){
  parts.push('<span class="tag green">'+esc(t('set_update_new_stable',{ver:m.latestStable}))+'</span><button data-do="openRelease" data-arg="'+esc(m.stableUrl)+'">'+esc(t('set_update_open'))+'</button>');
 }
 if(m.hasBetaUpdate&&m.latestBeta!==m.latestStable){
  parts.push('<span class="tag amber">'+esc(t('set_update_new_beta',{ver:m.latestBeta}))+'</span><button data-do="openRelease" data-arg="'+esc(m.betaUrl)+'">'+esc(t('set_update_open'))+'</button>');
 }
 if(!parts.length){
  el.innerHTML='<span class="tag green">'+esc(t('set_update_latest'))+' ('+esc(m.current||'')+')</span>';
 }else{
  el.innerHTML='<span class="update-links">'+parts.join('')+'</span>';
 }
}
$('backupFile')?.addEventListener('change',e=>{
 const f=e.target.files?.[0];e.target.value='';if(!f)return;
 const r=new FileReader();
 r.onload=()=>send('importBackup',{content:String(r.result||'')});
 r.readAsText(f,'utf-8');
});
function drawClientScan(items){
 const box=$('clientScanList');if(!box)return;
 if(!items.length){
   box.innerHTML='<p class="small">'+t('scan_empty')+'</p>';
   return;
 }
 box.innerHTML=items.map(it=>{
   const urlBtn=it.hasUrl?'<button data-do="getClientUrl" data-arg="'+esc(it.id)+'">'+esc(t('sub_get_url'))+'</button>':'';
   const subBtn='<button class="primary" data-do="'+(it.hasUrl?'importClientSub':'importClientNodes')+'" data-arg="'+esc(it.id)+'">'+esc(t('sub_import_profile'))+'</button>';
   const meta=t('nodes_count',{n:it.count})+' · '+(it.domain||t('local_config'));
   return '<div class="item wrap"><span class="tag green">'+esc(it.app)+'</span><span><strong>'+esc(it.name)+'</strong><br><small>'+esc(meta)+'</small></span><div class="row wrap right">'+urlBtn+subBtn+'</div></div>';
 }).join('');
}
function showDiagnose(r){
 const rows=(r.items||[]).map(it=>{
   const fixBtn=it.fix?'<button class="primary" data-do="diagFix" data-arg="'+esc(it.fix.op)+'">'+esc(it.fix.label)+'</button>':'';
   return '<div class="diag-row '+esc(it.status)+'"><i class="diag-dot"></i><div><strong>'+esc(it.name)+'</strong><small>'+esc(it.detail)+'</small></div>'+fixBtn+'</div>';
 }).join('');
 modal(t('diag_title')+' · '+(r.time||''),'<div class="diag-banner '+esc(r.overall||'ok')+'">'+esc(r.summary||'')+'</div><div class="diag-list">'+rows+'</div><div class="row"><button data-do="diagnose">'+t('diag_again')+'</button><button data-do="dismiss" class="right primary">'+t('done')+'</button></div>');
}
// === Extensions (F01), Privacy (E02), 3D Globe (E04/E05), FloatBar (E06), TempOps (B06), Snapshots (B05), Command Palette (E03) ===
const DEFAULT_EXT={globe:true,miniGlobe:false,privacy:false,commandPalette:true,floatBar:false};
let globeInst=null,miniGlobeInst=null,lastFloatOn=false,globeSelItem=null,lastGlobeSum=null;
let cmdItems=[],cmdSelIdx=0;
function extOn(k){return state.extensions&&k in state.extensions?!!state.extensions[k]:!!DEFAULT_EXT[k];}
function privMask(s,kind='text'){
 if(!extOn('privacy'))return String(s||'');
 const str=String(s||'');if(!str||str==='—')return str;
 return kind==='host'?'•••.•••':(kind==='node'?'••••••':'••••');
}
function applyExtensions(){
 const priv=extOn('privacy');
 document.body.classList.toggle('privacy-on',priv);
 if($('privacyBtn'))$('privacyBtn').setAttribute('aria-pressed',String(priv));
 if($('cmdBtn'))$('cmdBtn').hidden=!extOn('commandPalette');
 if($('globeTabBtn'))$('globeTabBtn').hidden=!extOn('globe');
 if(!extOn('globe')&&page==='connections'&&trafficTab==='globe')setTrafficTab('history');
 if($('miniGlobeCard'))$('miniGlobeCard').hidden=!extOn('miniGlobe');
 if(extOn('miniGlobe')&&page==='home'){ensureMiniGlobe();updateGlobeData();}
 const wantFloat=!!(extOn('floatBar')&&!browserMode&&!testing&&state.platform?.windows);
 if(wantFloat!==lastFloatOn){
  lastFloatOn=wantFloat;
  host?.postMessage(wantFloat?'floatBar:on':'floatBar:off');
  if(wantFloat)pushFloatBarStats();
 }
 syncGlobeLifecycle();
}
function pushFloatBarStats(){
 if(!lastFloatOn||browserMode||testing)return;
 const [dv,du]=display(liveRates.down||0,true),[uv,uu]=display(liveRates.up||0,true);
 const curDelay=state.running&&state.mode!=='follow'?Number(state.delays?.[state.active]||-1):-1;
 const night=document.documentElement.dataset.theme!=='light';
 host?.postMessage('floatStats:'+JSON.stringify({
  running:!!state.running,mode:state.mode||'off',down:dv+' '+du,up:uv+' '+uu,delay:curDelay,night
 }));
}
function drawExtensions(){
 const box=$('extList');if(!box)return;
 const defs=[
  ['globe','ext_globe_t','ext_globe_d','ext_globe_r',true],
  ['miniGlobe','ext_mini_t','ext_mini_d','ext_mini_r',true],
  ['privacy','ext_privacy_title','ext_privacy_d','ext_privacy_r',true],
  ['commandPalette','ext_cmd_t','ext_cmd_d','ext_cmd_r',true],
  ['floatBar','ext_float_t','ext_float_d','ext_float_r',!!(state.platform?.windows&&!browserMode)]
 ];
 box.innerHTML=defs.filter(x=>x[4]).map(([k,tk,dk,rk])=>{
  const on=extOn(k);
  return '<div class="ext-row"><div class="ext-meta"><strong>'+esc(t(tk))+'</strong><small>'+esc(t(dk))+' · '+esc(t(rk))+'</small></div>'
   +'<button class="ch-toggle" role="switch" aria-checked="'+on+'" data-do="toggleExt" data-arg="'+k+'"><i></i></button></div>';
 }).join('');
}
function ensureGlobe(){
 if(globeInst||!$('globeCanvas')||!window.HarborGlobe)return;
 globeInst=new window.HarborGlobe($('globeCanvas'),{
  mode:'full',
  getLang:()=>getLang(),
  getPrivacy:()=>extOn('privacy'),
  onHover:(item,mx,my)=>{
   const tip=$('globeTooltip');if(!tip)return;
   if(!item){tip.hidden=true;return;}
   if(item.kind==='arc'){
    const a=item.arc;
    const lbl=(a.type==='direct'?t('globe_leg_direct'):t('globe_leg_proxy'))+' · '+globeInst.hubName(a.from)+' → '+globeInst.hubName(a.to);
    const apps=[...a.apps].slice(0,3).map(x=>privMask(x,'app')).join(', ');
    tip.innerHTML='<strong>'+esc(lbl)+'</strong><br>'+esc(t('usage_count',{n:a.count}))+' · '+esc(fmt(a.bytes))+(apps?'<br><small>'+esc(apps)+'</small>':'');
   }else{
    const h=item.hub;
    tip.innerHTML='<strong>'+esc(globeInst.hubName(h.code))+'</strong><br>'+esc(t('usage_count',{n:h.count}))+' · '+esc(fmt(h.bytes));
   }
   tip.hidden=false;
   const st=$('globeStage');
   const left=Math.min((st?.clientWidth||400)-265,Math.max(8,mx+14));
   const top=Math.min((st?.clientHeight||360)-80,Math.max(8,my+14));
   tip.style.left=left+'px';tip.style.top=top+'px';
  },
  onSelect:item=>{globeSelItem=item;renderGlobeDetail();}
 });
}
function ensureMiniGlobe(){
 if(miniGlobeInst||!$('miniGlobeCanvas')||!window.HarborGlobe)return;
 miniGlobeInst=new window.HarborGlobe($('miniGlobeCanvas'),{
  mode:'mini',getLang:()=>getLang(),getPrivacy:()=>extOn('privacy')
 });
}
function syncGlobeLifecycle(){
 const hidden=document.hidden;
 globeInst?.setActive(!hidden&&page==='connections'&&trafficTab==='globe'&&extOn('globe'));
 miniGlobeInst?.setActive(!hidden&&page==='home'&&extOn('miniGlobe'));
}
function updateGlobeData(){
 const snap=frozen||data;
 const activeNode=state.nodes?.[state.active]?.name||'';
 const opts={
  route:$('globeRoute')?.value||'all',
  net:$('globeNet')?.value||'',
  app:$('globeApp')?.value||'',
  exit:$('globeExit')?.value||'',
  activeNodeName:activeNode
 };
 if(globeInst){
  const sum=globeInst.updateData(snap.rows||[],opts);
  lastGlobeSum=sum;
  if($('globeStatsBadge'))$('globeStatsBadge').textContent=t('globe_badge',{proxy:sum.proxyCount,direct:sum.directCount,hubs:sum.hubCount});
  renderGlobeHud(sum);
  renderGlobeDetail();
 }
 if(miniGlobeInst&&extOn('miniGlobe')){
  const sum=miniGlobeInst.updateData(snap.rows||[],{activeNodeName:activeNode});
  if($('miniGlobeStats'))$('miniGlobeStats').textContent=t('globe_badge',{proxy:sum.proxyCount,direct:sum.directCount,hubs:sum.hubCount});
 }
}
function renderGlobeHud(sum){
 const left=$('globeHudLeft'), right=$('globeHudRight');
 if(!left||!right||!sum||!globeInst)return;
 const [dv,du]=display(liveRates.down||0,true),[uv,uu]=display(liveRates.up||0,true);
 const totC=Math.max(1,sum.proxyCount+sum.directCount);
 const pPct=Math.round((sum.proxyCount/totC)*100), dPct=100-pPct;
 const activeNode=state.nodes?.[state.active]?.name||'';
 const curDelay=state.running&&state.mode!=='follow'?Number(state.delays?.[state.active]||-1):-1;
 const maxR=Math.max(1,...(sum.topRoutes||[]).map(x=>x.bytes||x.count));
 const routeRows=(sum.topRoutes||[]).map(rt=>{
  const lbl=rt.type==='direct'
   ?(globeInst.hubName('HOME')+' → '+globeInst.hubName(rt.dest))
   :(globeInst.hubName(rt.exit)+' → '+globeInst.hubName(rt.dest));
  const act=globeSelItem&&globeSelItem.key===rt.key?' active':'';
  const pct=Math.max(8,Math.round(((rt.bytes||rt.count)/maxR)*100));
  return '<button type="button" class="ghud-row'+act+'" data-do="globeFocusRoute" data-arg="'+esc(rt.key)+'">'
   +'<span class="ghud-main"><i class="gl-dot '+(rt.type==='direct'?'direct':'proxy')+'" style="margin-right:5px"></i>'+esc(lbl)
   +'<div class="ghud-meter'+(rt.type==='direct'?' direct':'')+'"><i style="width:'+pct+'%"></i></div></span>'
   +'<small>'+rt.count+' · '+esc(fmt(rt.bytes))+'</small></button>';
 }).join('')||'<p class="small">'+esc(t('conn_empty_title'))+'</p>';

 left.innerHTML='<div class="ghud-card">'
  +'<div class="ghud-title"><span>'+esc(t('globe_hud_live'))+'</span><span>'+(curDelay>0?curDelay+' ms':'—')+'</span></div>'
  +'<div class="ghud-rates"><div class="ghud-kpi"><small>↓ '+esc(t('traffic_down'))+'</small><b>'+esc(dv+' '+du)+'</b></div><div class="ghud-kpi"><small>↑ '+esc(t('traffic_up'))+'</small><b>'+esc(uv+' '+uu)+'</b></div></div>'
  +(activeNode?'<div class="small" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">'+esc(t('node')+': '+privMask(activeNode,'node'))+'</div>':'')
  +'<div class="ghud-bar"><i class="proxy" style="width:'+pPct+'%"></i><i class="direct" style="width:'+dPct+'%"></i></div>'
  +'<div class="ghud-title"><span>'+esc(t('globe_leg_proxy')+' '+pPct+'%')+'</span><span>'+esc(t('globe_leg_direct')+' '+dPct+'%')+'</span></div>'
  +'</div>'
  +'<div class="ghud-card"><div class="ghud-title"><span>'+esc(t('globe_hud_routes'))+'</span><span>'+sum.arcCount+'</span></div>'+routeRows+'</div>';

 const maxH=Math.max(1,...(sum.topHubs||[]).map(x=>x.bytes||x.count));
 const hubRows=(sum.topHubs||[]).map(hb=>{
  const act=globeSelItem&&globeSelItem.key==='hub:'+hb.code?' active':'';
  const pct=Math.max(8,Math.round(((hb.bytes||hb.count)/maxH)*100));
  return '<button type="button" class="ghud-row'+act+'" data-do="globeFocusHub" data-arg="'+esc(hb.code)+'">'
   +'<span class="ghud-main"><i class="gl-dot '+(hb.kind==='exit'?'proxy':hb.code==='UNKNOWN'?'unknown':'direct')+'" style="margin-right:5px"></i>'+esc(globeInst.hubName(hb.code))
   +'<div class="ghud-meter'+(hb.kind==='exit'?'':' direct')+'"><i style="width:'+pct+'%"></i></div></span>'
   +'<small>'+hb.count+' · '+esc(fmt(hb.bytes))+'</small></button>';
 }).join('')||'<p class="small">'+esc(t('conn_empty_title'))+'</p>';

 const curApp=$('globeApp')?.value||'';
 const appRows=(sum.topApps||[]).map(ap=>{
  const act=curApp&&curApp===ap.app?' active':'';
  return '<button type="button" class="ghud-row'+act+'" data-do="globeFilterApp" data-arg="'+esc(ap.app)+'">'
   +'<span class="ghud-main">'+esc(privMask(ap.app,'app'))+'</span>'
   +'<small>'+ap.count+' · '+esc(fmt(ap.bytes))+'</small></button>';
 }).join('')||'<p class="small">—</p>';

 const feedRows=(sum.recentFlows||[]).slice(0,4).map(fl=>'<div class="ghud-feed-line"><i class="gl-dot '+(fl.type==='direct'?'direct':'proxy')+'"></i><span>'+esc(privMask(fl.app,'app')+' → '+globeInst.hubName(fl.destCode)+' ('+privMask(fl.dest,'host')+')')+'</span></div>').join('');

 right.innerHTML='<div class="ghud-card"><div class="ghud-title"><span>'+esc(t('globe_hud_regions'))+'</span><span>'+sum.hubCount+'</span></div>'+hubRows+'</div>'
  +'<div class="ghud-card"><div class="ghud-title"><span>'+esc(t('globe_hud_apps'))+'</span><span>'+(sum.topApps||[]).length+'</span></div>'+appRows+'</div>'
  +(feedRows?'<div class="ghud-card"><div class="ghud-title"><span>'+esc(t('globe_hud_feed'))+'</span></div><div class="ghud-feed">'+feedRows+'</div></div>':'');
}
function renderGlobeDetail(){
 const box=$('globeDetail');if(!box||!globeInst)return;
 const snap=frozen||data;
 let rows=[], title=t('globe_all_conns');
 if(globeSelItem){
  if(globeSelItem.kind==='arc'){
   rows=globeSelItem.arc.rows||[];
   title=globeInst.hubName(globeSelItem.arc.from)+' → '+globeInst.hubName(globeSelItem.arc.to);
  }else if(globeSelItem.kind==='route'){
   const rt=globeSelItem.route;
   rows=rt.rows||[];
   title=rt.type==='direct'?(globeInst.hubName('HOME')+' → '+globeInst.hubName(rt.dest)):(globeInst.hubName('HOME')+' → '+globeInst.hubName(rt.exit)+' → '+globeInst.hubName(rt.dest));
  }else{
   rows=globeSelItem.hub.rows||[];
   title=globeInst.hubName(globeSelItem.hub.code);
  }
 }else{
  rows=(snap.rows||[]).slice(0,20);
 }
 box.hidden=false;
 box.innerHTML='<div class="row wrap"><strong>'+esc(title)+'</strong><span class="tag">'+esc(t('usage_count',{n:rows.length}))+'</span>'
  +(globeSelItem?'<button class="bare right" data-do="globeReset">'+esc(t('globe_show_all'))+'</button>':'')+'</div>'
  +(rows.length?'<div class="table" style="margin-top:8px"><table><thead><tr><th>'+esc(t('conn_col_proc'))+'</th><th>'+esc(t('conn_col_dest'))+'</th><th>'+esc(t('conn_col_proto'))+'</th><th>'+esc(t('conn_col_exit'))+'</th><th>'+esc(t('conn_col_down'))+'</th><th>'+esc(t('conn_col_act'))+'</th></tr></thead><tbody>'
   +rows.slice(0,25).map(r=>'<tr><td class="cell-clip">'+esc(privMask(r.app,'app'))+'</td><td class="cell-clip">'+esc(privMask(r.dest,'host'))+'</td><td class="cell-fit"><span class="tag">'+esc(r.net)+'</span></td><td class="cell-fit"><span class="tag '+(String(r.out||'').toUpperCase()==='DIRECT'?'green':'route-node')+'">'+esc(privMask(r.out,'node'))+'</span></td><td class="cell-num">'+esc(fmt(r.down))+'</td><td class="cell-fit">'+quickBtns(connRuleTarget(r,false))+'</td></tr>').join('')
   +'</tbody></table></div>':'<p class="small">'+esc(t('conn_empty_title'))+'</p>');
}
function fmtRem(exp){
 if(!exp)return t('temp_session');
 const sec=Math.max(0,Math.floor(exp-Date.now()/1000));
 const m=Math.floor(sec/60),s=sec%60;
 return m+':'+String(s).padStart(2,'0');
}
function drawTempOps(){
 const ops=state.tempOps||{pause:null,rules:[],node:null};
 const banner=$('tempOpsBanner');
 const parts=[];
 if(ops.pause){
  parts.push('<span class="tag amber">'+esc(t('temp_paused_badge',{rem:fmtRem(ops.pause.expiresAt)}))+'</span>'
   +'<button class="primary" data-do="cancelTempPause">'+esc(t('temp_resume_now'))+'</button>');
 }
 if(ops.node){
  parts.push('<span class="tag">'+esc(t('temp_node_badge',{name:privMask(ops.node.tempName,'node'),rem:fmtRem(ops.node.expiresAt)}))+'</span>'
   +'<button class="bare" data-do="cancelTempNode">'+esc(t('temp_end_now'))+'</button>');
 }
 if(ops.rules&&ops.rules.length){
  parts.push('<span class="tag">'+esc(t('temp_rules_badge',{n:ops.rules.length}))+'</span>'
   +'<button class="bare" data-do="cancelTempRule" data-arg="ALL">'+esc(t('temp_clear_rules'))+'</button>');
 }
 if(banner){banner.hidden=!parts.length;banner.innerHTML=parts.join('');}
 const trb=$('tempRulesBar');
 if(trb){
  const list=ops.rules||[];
  trb.hidden=!list.length;
  if(list.length){
   trb.innerHTML='<strong>'+esc(t('temp_rules_title'))+'</strong>'
    +list.map(r=>'<span class="tag">'+esc(r.action+' '+privMask(r.target,'host')+' · '+fmtRem(r.expiresAt))+' <button class="bare" data-do="cancelTempRule" data-arg="'+esc(r.id)+'">✕</button></span>').join('');
  }
 }
}
function openTempPauseModal(){
 modal(t('temp_pause_title'),
  '<p class="small">'+esc(t('temp_pause_desc'))+'</p>'
  +'<div class="row wrap" style="margin-top:10px">'
  +[5,15,60,0].map(m=>'<button class="'+(m===15?'primary':'')+'" data-do="tempPauseDo" data-arg="'+m+'">'+esc(m?t('temp_min',{n:m}):t('temp_session'))+'</button>').join('')
  +'</div>');
}
function openTempRuleModal(target){
 modal(t('temp_rule_title'),
  '<p class="small">'+esc(t('temp_rule_desc'))+'</p>'
  +'<div class="field"><label>'+esc(t('rules_default'))+'</label><select id="trAction"><option value="DIRECT">'+esc(t('act_DIRECT'))+'</option><option value="PROXY">'+esc(t('act_PROXY'))+'</option><option value="BLOCK">'+esc(t('act_BLOCK'))+'</option></select></div>'
  +'<div class="field"><label>'+esc(t('conn_col_dest'))+'</label><input id="trTarget" value="'+esc(target)+'"></div>'
  +'<div class="field"><label>'+esc(t('temp_dur'))+'</label><select id="trMin"><option value="15">'+esc(t('temp_min',{n:15}))+'</option><option value="60">'+esc(t('temp_min',{n:60}))+'</option><option value="0">'+esc(t('temp_session'))+'</option></select></div>'
  +'<div class="row"><button class="right primary" data-do="tempRuleDo">'+esc(t('ports_apply'))+'</button></div>');
}
function drawSnapshots(){
 const box=$('snapshotBox');if(!box)return;
 const list=state.snapshots||[];
 if(!list.length){box.innerHTML='<p class="small">'+esc(t('snap_empty'))+'</p>';return;}
 box.innerHTML='<div class="row"><strong>'+esc(t('snap_list_title'))+'</strong><span class="small">'+esc(t('snap_list_desc'))+'</span></div>'
  +list.slice(0,8).map(s=>{
   const dt=new Date((s.ts||0)*1000).toLocaleString();
   const sum=s.summary||{};
   const meta=t('nodes_count',{n:sum.nodes||0})+' · '+t('snap_rules_n',{n:sum.rules||0})+' · :'+String(sum.port||7890);
   return '<div class="snap-row"><span><strong>'+esc(dt)+'</strong> · '+esc(meta)+'</span>'
    +'<span class="right row"><button class="bare" data-do="diffSnapshot" data-arg="'+esc(s.id)+'">'+esc(t('snap_diff'))+'</button>'
    +'<button data-do="restoreSnapshot" data-arg="'+esc(s.id)+'">'+esc(t('snap_restore'))+'</button>'
    +'<button class="bare" data-do="deleteSnapshot" data-arg="'+esc(s.id)+'">'+esc(t('ch_del'))+'</button></span></div>';
  }).join('');
}
function showSnapshotDiff(m){
 const rows=(m.changes||[]).map(c=>'<li><strong>'+esc(c.field)+'</strong>: '+esc(String(c.from))+' → '+esc(String(c.to))+'</li>').join('');
 modal(t('snap_diff_title'),
  (rows?'<ul>'+rows+'</ul>':'<p class="small">'+esc(t('snap_no_diff'))+'</p>')
  +'<div class="row"><button data-do="dismiss" class="right">'+esc(t('cancel'))+'</button><button class="primary" data-do="restoreSnapshot" data-arg="'+esc(m.id)+'">'+esc(t('snap_restore'))+'</button></div>');
}
function buildNodeSparkline(hist){
 if(!hist||!hist.length)return '<p class="small" style="margin:14px 0;text-align:center">'+esc(t('node_detail_hist_empty'))+'</p>';
 const W=420,H=74,padX=10,padY=10;
 const valid=hist.filter(v=>v>0);
 const maxV=Math.max(200,...valid);
 const minV=valid.length?Math.min(...valid):0;
 const span=Math.max(40,maxV-minV);
 const step=hist.length>1?(W-padX*2)/(hist.length-1):0;
 const pts=[];
 const dots=[];
 hist.forEach((v,idx)=>{
  const x=hist.length>1?(padX+idx*step):(W/2);
  if(v>0){
   const y=H-padY-((v-minV)/span)*(H-padY*2);
   pts.push([x,y]);
   const col=v<=150?'#34d399':(v<=300?'#fbbf24':'#f87171');
   dots.push('<circle cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="3.4" fill="'+col+'"><title>'+v+' ms</title></circle>');
  }else{
   dots.push('<line x1="'+(x-3).toFixed(1)+'" y1="'+(H-padY-3)+'" x2="'+(x+3).toFixed(1)+'" y2="'+(H-padY+3)+'" stroke="#f87171" stroke-width="1.8"/><line x1="'+(x+3).toFixed(1)+'" y1="'+(H-padY-3)+'" x2="'+(x-3).toFixed(1)+'" y2="'+(H-padY+3)+'" stroke="#f87171" stroke-width="1.8"/>');
  }
 });
 let linePath='',areaPath='';
 if(pts.length>=2){
  linePath=pts.map((p,i)=>(i?'L':'M')+p[0].toFixed(1)+' '+p[1].toFixed(1)).join(' ');
  areaPath=linePath+' L'+pts[pts.length-1][0].toFixed(1)+' '+(H-padY)+' L'+pts[0][0].toFixed(1)+' '+(H-padY)+' Z';
 }
 return '<svg class="node-spark-svg" viewBox="0 0 '+W+' '+H+'" preserveAspectRatio="none">'
  +'<line x1="'+padX+'" y1="'+(H-padY)+'" x2="'+(W-padX)+'" y2="'+(H-padY)+'" stroke="currentColor" stroke-opacity="0.12" stroke-dasharray="3 3"/>'
  +(areaPath?'<path d="'+areaPath+'" fill="rgba(56,189,248,0.14)"/>':'')
  +(linePath?'<path d="'+linePath+'" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>':'')
  +dots.join('')+'</svg>';
}
function openNodeDetailModal(idx){
 const n=state.nodes?.[idx];if(!n)return;
 const d=state.delays?.[idx];
 const h=(state.nodeHealth||{})[String(idx)];
 const hist=(h&&Array.isArray(h.history)&&h.history.length)?h.history:(d>0?[d]:(d===-1?[-1]:[]));
 const curTxt=d>0?(Math.round(d)+' ms'):(d===-1?t('timeout'):'--');
 const avgTxt=h?.avg?(h.avg+' ms'):'--';
 const jitTxt=h?.total?(h.jitter+' ms'):'--';
 const rateTxt=h?.total?(Math.round(h.ok*100/h.total)+'% ('+h.ok+'/'+h.total+')'):'--';
 const addrTxt=privMask(n.server+':'+n.port,'host');
 modal(t('node_detail_title')+' · '+privMask(n.name,'node'),
  '<div class="node-detail-kpis">'
  +'<div class="node-detail-kpi"><span>'+esc(t('node_detail_cur'))+'</span><strong>'+esc(curTxt)+'</strong></div>'
  +'<div class="node-detail-kpi"><span>'+esc(t('node_detail_avg'))+'</span><strong>'+esc(avgTxt)+'</strong></div>'
  +'<div class="node-detail-kpi"><span>'+esc(t('node_detail_jitter'))+'</span><strong>'+esc(jitTxt)+'</strong></div>'
  +'<div class="node-detail-kpi"><span>'+esc(t('node_detail_rate'))+'</span><strong>'+esc(rateTxt)+'</strong></div>'
  +'</div>'
  +'<div class="node-spark-box"><div class="node-spark-head"><span>'+esc(t('node_detail_hist'))+'</span><span>'+(hist.length?hist.length+' samples':'')+'</span></div>'+buildNodeSparkline(hist)+'</div>'
  +'<div class="node-detail-meta">'
  +'<div><span>'+esc(t('node_detail_proto'))+'</span><strong>'+esc(String(n.type||'').toUpperCase())+'</strong></div>'
  +'<div><span>'+esc(t('node_detail_addr'))+'</span><strong>'+esc(addrTxt)+'</strong></div>'
  +'<div><span>'+esc(t('node_detail_ai'))+'</span><strong>'+esc(n.aiEligible?t('node_detail_yes'):t('node_detail_no'))+'</strong></div>'
  +'<div><span>Rust</span><strong>'+esc(n.rustIssue||t('node_detail_yes'))+'</strong></div>'
  +'</div>'
  +'<div class="row wrap">'
  +'<button type="button" data-do="testOne" data-i="'+idx+'">'+esc(t('nodes_probe_one'))+'</button>'
  +'<button type="button" data-do="tempNodeDo" data-arg="'+idx+':15">'+esc(t('node_detail_temp15'))+'</button>'
  +'<button type="button" data-do="tempNodeDo" data-arg="'+idx+':60">'+esc(t('node_detail_temp60'))+'</button>'
  +'<button type="button" class="primary right" data-do="selectNodeFromDetail" data-i="'+idx+'">'+esc(t('node_detail_set_main'))+'</button>'
  +'</div>');
}
function openCleanNodesModal(){
 const list=state.nodes||[];
 const seen=new Set();
 let dupN=0,failN=0,infoN=0;
 list.forEach((n,i)=>{
  if(n.info){infoN++;return;}
  const ep=String(n.type||'').toLowerCase()+'|'+String(n.server||'').toLowerCase()+'|'+Number(n.port||0);
  if(seen.has(ep)){dupN++;return;}
  seen.add(ep);
  if(state.delays?.[i]===-1)failN++;
 });
 const total=dupN+failN+infoN;
 modal(t('clean_nodes_title'),
  '<p class="small">'+esc(t('clean_nodes_desc'))+'</p>'
  +'<div class="clean-node-list">'
  +'<label class="clean-node-item'+(dupN?'':' is-empty')+'"><input type="checkbox" id="cnDup"'+(dupN?' checked':' disabled')+'><strong>'+esc(t('clean_nodes_dup'))+'</strong><span class="tag">'+dupN+'</span></label>'
  +'<label class="clean-node-item'+(failN?'':' is-empty')+'"><input type="checkbox" id="cnFail"'+(failN?' checked':' disabled')+'><strong>'+esc(t('clean_nodes_fail'))+'</strong><span class="tag'+(failN?' amber':'')+'">'+failN+'</span></label>'
  +'<label class="clean-node-item'+(infoN?'':' is-empty')+'"><input type="checkbox" id="cnInfo"'+(infoN?' checked':' disabled')+'><strong>'+esc(t('clean_nodes_info'))+'</strong><span class="tag">'+infoN+'</span></label>'
  +'</div>'
  +'<p class="small">'+esc(total?t('clean_nodes_snap_note'):t('clean_nodes_none'))+'</p>'
  +'<div class="row"><button type="button" data-do="dismiss" class="right">'+esc(t('cancel'))+'</button><button type="button" class="primary" data-do="pruneNodesDo"'+(total?'':' disabled')+'>'+esc(t('clean_nodes_run'))+'</button></div>');
}
const SCENE_LIST=['daily','dev','ai','game','media','eco'];
let layoutDraft=null;
function drawScenes(){
 const box=$('scenePills');if(!box)return;
 const cur=state.activeScene||'';
 box.innerHTML=SCENE_LIST.map(id=>'<button type="button" class="scene-pill'+(cur===id?' active':'')+'" data-do="scenePick" data-arg="'+id+'" aria-pressed="'+(cur===id)+'">'+esc(t('scene_'+id))+'</button>').join('');
}
function showScenePreviewModal(m){
 const sid=String(m.id||'');
 const rows=(m.changes||[]).map(c=>'<li><strong>'+esc(c.field)+'</strong>: '+esc(String(c.from))+' → '+esc(String(c.to))+'</li>').join('');
 modal(t('scene_preview_title')+' · '+t('scene_'+sid),
  (rows?'<ul>'+rows+'</ul>':'<p class="small">'+esc(t('scene_preview_none'))+'</p>')
  +'<p class="small">'+esc(t('scene_preview_snap'))+'</p>'
  +'<div class="row wrap">'
  +(state.activeScene===sid?'<button type="button" class="bare" data-do="sceneClear">'+esc(t('scene_clear_btn'))+'</button>':'')
  +'<button type="button" data-do="dismiss" class="right">'+esc(t('cancel'))+'</button>'
  +'<button type="button" class="primary" data-do="sceneApply" data-arg="'+esc(sid)+'">'+esc(t('scene_apply_btn'))+'</button>'
  +'</div>');
}
function scheduleClinicRetest(){
 if(!clinicReport?.host)return;
 clinicPrevReport=clinicReport;
 const targetUrl=clinicReport.url||clinicReport.host;
 clearTimeout(clinicRetestTimer);
 toast(t('clinic_retesting'));
 clinicRetestTimer=setTimeout(()=>{
  if(page==='clinic'&&!clinicLoading){
   clinicLoading=true;drawClinic();
   send('clinic',{url:targetUrl});
  }
 },900);
}
function copySanitizedClinicReport(){
 const r=clinicReport;if(!r)return;
 const nodeNames=(state.nodes||[]).map(n=>n.name).filter(n=>n&&n.length>=2);
 const scrub=s=>{
  let out=String(s||'');
  out=out.replace(/[A-Za-z]:\\[^\s"'<>]+/g,'[PATH]');
  out=out.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g,'[IP]');
  for(const nm of nodeNames){out=out.split(nm).join('[NODE]');}
  return out;
 };
 const lines=[
  '# HarborWing Sanitized Clinic Report',
  '- Version: '+(state.appVersion||'unknown'),
  '- Mode: '+(state.mode||'unknown')+' · Engine: '+(state.engine||'rust')+' · Default: '+(state.default||'DIRECT'),
  '- Verdict: '+(r.verdict?.code||'')+' · '+scrub(r.verdict?.title||''),
  '- Summary: '+scrub(r.verdict?.summary||''),
  '',
  '## Steps',
  ...(r.steps||[]).map(st=>'- ['+(st.ok?'OK':(st.status||'ERR'))+'] '+scrub(st.title)+' ('+(st.ms||0)+' ms): '+scrub(st.detail)),
 ];
 navigator.clipboard?.writeText(lines.join('\n')).then(()=>toast(t('clinic_report_copied')),()=>toast(t('copy_fail'),true));
}
function getHomeLayout(){
 const def={order:['traffic','widgets','miniGlobe','recent'],show:{traffic:true,widgets:true,recent:true},widgets:{subUsage:true,favNodes:true,aiQuick:false,healthMini:false}};
 const src=state.homeLayout||{};
 return {
  order:Array.isArray(src.order)&&src.order.length?src.order:def.order,
  show:{...def.show,...(src.show||{})},
  widgets:{...def.widgets,...(src.widgets||{})},
 };
}
function applyHomeLayout(){
 const lay=getHomeLayout();
 const map={traffic:$('homeSecTraffic'),widgets:$('homeWidgets'),miniGlobe:$('miniGlobeCard'),recent:$('homeSecRecent')};
 lay.order.forEach((k,idx)=>{if(map[k])map[k].style.order=String(idx+1);});
 if(map.traffic)map.traffic.hidden=!lay.show.traffic;
 if(map.recent)map.recent.hidden=!lay.show.recent;
}
function drawHomeWidgets(){
 const box=$('homeWidgets');if(!box)return;
 const lay=getHomeLayout();
 const w=lay.widgets;
 const cards=[];
 if(lay.show.widgets&&w.subUsage){
  const activeSub=(state.sources||[]).find(s=>s.active)||(state.sources||[])[0];
  if(activeSub){
   const u=activeSub.usage;
   const used=u?((Number(u.upload)||0)+(Number(u.download)||0)):0;
   const total=u?(Number(u.total)||0):0;
   const pct=total>0?Math.min(100,Math.round(used*100/total)):0;
   const subIdx=(state.sources||[]).indexOf(activeSub);
   cards.push('<article class="hw-card"><div class="hw-card-head"><h4>'+esc(t('hw_sub_title'))+'</h4><span class="tag right">'+esc(privMask(activeSub.name||activeSub.domain||'','sub'))+'</span>'+(activeSub.hasUrl?'<button type="button" class="bare" data-do="refresh" data-arg="'+subIdx+'" title="'+esc(t('sub_refresh_now'))+'">↻</button>':'')+'</div>'
    +(total>0?'<div class="hw-sub-bar"><i style="width:'+pct+'%"></i></div><div class="row"><span class="small">'+esc(fmt(used)+' / '+fmt(total))+'</span><strong class="right small">'+pct+'%</strong></div>':'<p class="small">'+esc(t('nodes_count',{n:activeSub.count||state.nodes.length}))+'</p>')+'</article>');
  }else{
   cards.push('<article class="hw-card"><div class="hw-card-head"><h4>'+esc(t('hw_sub_title'))+'</h4><button type="button" class="bare right" data-page="subs">'+esc(t('nodes_go_subs'))+'</button></div><p class="small">'+esc(t('hw_sub_empty'))+'</p></article>');
  }
 }
 if(lay.show.widgets&&w.favNodes){
  const list=(state.nodes||[]).map((n,i)=>({...n,i,d:state.delays?.[i]})).sort((a,b)=>{
   if(!!a.pinned!==!!b.pinned)return a.pinned?-1:1;
   const da=a.d>0?a.d:1e9,db=b.d>0?b.d:1e9;
   return da-db||a.i-b.i;
  }).slice(0,4);
  const pills=list.map(n=>{
   const act=n.i===state.active&&state.running&&state.mode!=='follow';
   const dTxt=n.d>0?(Math.round(n.d)+' ms'):(n.d===-1?t('timeout'):'--');
   return '<button type="button" class="hw-node-pill'+(act?' active':'')+'" data-do="selectNodeFromDetail" data-i="'+n.i+'"><span>'+esc(privMask(n.name,'node'))+'</span><small>'+esc(dTxt)+'</small></button>';
  }).join('');
  cards.push('<article class="hw-card"><div class="hw-card-head"><h4>'+esc(t('hw_fav_title'))+'</h4><button type="button" class="bare right" data-page="nodes">'+esc(t('nav_nodes'))+' ↗</button></div>'+(pills?'<div class="hw-node-pills">'+pills+'</div>':'<p class="small">'+esc(t('hw_fav_empty'))+'</p>')+'</article>');
 }
 if(lay.show.widgets&&w.aiQuick){
  cards.push('<article class="hw-card"><div class="hw-card-head"><h4>'+esc(t('hw_ai_title'))+'</h4><button type="button" class="bare right" data-page="clinic">'+esc(t('nav_clinic'))+' ↗</button></div>'
   +'<div class="hw-ai-row">'
   +['chatgpt','gemini','claude'].map(s=>'<button type="button" class="q-btn" data-do="quickServiceCheck" data-arg="'+s+'">'+s.toUpperCase()+'</button>').join('')
   +'</div></article>');
 }
 if(lay.show.widgets&&w.healthMini){
  const nat=data?.native||{};
  const okN=(state.nodes||[]).filter((_,idx)=>Number(state.delays?.[idx])>0).length;
  cards.push('<article class="hw-card"><div class="hw-card-head"><h4>'+esc(t('hw_health_title'))+'</h4><button type="button" class="bare right" data-page="clinic">'+esc(t('nav_clinic'))+' ↗</button></div>'
   +'<div class="hw-health-grid">'
   +'<div><strong>'+Number(nat.recovered||0)+'</strong><span>'+esc(t('hw_health_rec'))+'</span></div>'
   +'<div><strong>'+Number(nat.suppressedTargetRetries||0)+'</strong><span>'+esc(t('hw_health_sup'))+'</span></div>'
   +'<div><strong>'+okN+'/'+(state.nodes||[]).length+'</strong><span>'+esc(t('hw_health_ok'))+'</span></div>'
   +'</div></article>');
 }
 box.hidden=!cards.length;
 box.innerHTML=cards.join('');
}
function renderHomeLayoutModalBody(){
 const lay=layoutDraft||getHomeLayout();
 const secRows=lay.order.map((sec,idx)=>'<div class="layout-row">'
  +(sec==='miniGlobe'?'<input type="checkbox" disabled'+(extOn('miniGlobe')?' checked':'')+'>':'<input type="checkbox" id="hl_sec_'+sec+'"'+(lay.show[sec]?' checked':'')+'>')
  +'<strong>'+esc(t('home_sec_'+sec))+'</strong>'
  +'<span class="right row"><button type="button" class="bare" data-do="homeLayoutMove" data-arg="'+sec+':-1"'+(idx===0?' disabled':'')+'>↑</button>'
  +'<button type="button" class="bare" data-do="homeLayoutMove" data-arg="'+sec+':1"'+(idx===lay.order.length-1?' disabled':'')+'>↓</button></span></div>').join('');
 const widRows=[['subUsage','hw_sub_title'],['favNodes','hw_fav_title'],['aiQuick','hw_ai_title'],['healthMini','hw_health_title']].map(([k,tk])=>
  '<label class="layout-row"><input type="checkbox" id="hl_w_'+k+'"'+(lay.widgets[k]?' checked':'')+'><strong>'+esc(t(tk))+'</strong></label>').join('');
 return '<p class="small">'+esc(t('home_layout_desc'))+'</p>'
  +'<strong class="small">'+esc(t('home_layout_sections'))+'</strong><div class="layout-list">'+secRows+'</div>'
  +'<strong class="small">'+esc(t('home_layout_widgets'))+'</strong><div class="layout-list">'+widRows+'</div>'
  +'<div class="row wrap"><button type="button" class="bare" data-do="homeLayoutReset">'+esc(t('home_layout_reset'))+'</button><button type="button" data-do="dismiss" class="right">'+esc(t('cancel'))+'</button><button type="button" class="primary" data-do="homeLayoutSave">'+esc(t('set_save'))+'</button></div>';
}
function openHomeLayoutModal(){
 layoutDraft=JSON.parse(JSON.stringify(getHomeLayout()));
 modal(t('home_layout_title'),renderHomeLayoutModalBody());
}
function moveHomeLayoutSection(sec,dir){
 if(!layoutDraft)return;
 const arr=layoutDraft.order,idx=arr.indexOf(sec),nxt=idx+dir;
 if(idx<0||nxt<0||nxt>=arr.length)return;
 [arr[idx],arr[nxt]]=[arr[nxt],arr[idx]];
 for(const k of ['traffic','widgets','recent'])if($('hl_sec_'+k))layoutDraft.show[k]=!!$('hl_sec_'+k).checked;
 for(const k of ['subUsage','favNodes','aiQuick','healthMini'])if($('hl_w_'+k))layoutDraft.widgets[k]=!!$('hl_w_'+k).checked;
 $('modalBody').innerHTML=renderHomeLayoutModalBody();
}
function saveHomeLayoutFromModal(){
 if(!layoutDraft)return;
 for(const k of ['traffic','widgets','recent'])if($('hl_sec_'+k))layoutDraft.show[k]=!!$('hl_sec_'+k).checked;
 for(const k of ['subUsage','favNodes','aiQuick','healthMini'])if($('hl_w_'+k))layoutDraft.widgets[k]=!!$('hl_w_'+k).checked;
 send('homeLayout',{layout:layoutDraft});
}
function buildCmdPaletteItems(q){
 const items=[];
 const push=(title,cat,run,search='')=>items.push({title,cat,run,search:search||''});
 push(t('globe_title'),t('nav_connections'),()=>{go('connections');setTrafficTab('globe');});
 push(t('globe_browser'),t('nav_connections'),()=>send('web'));
 for(const sid of SCENE_LIST)push(t('scene_label')+' · '+t('scene_'+sid),t('scene_label'),()=>send('scene',{action:'preview',id:sid}),sid+' scene changjing');
 push(t('home_customize'),t('nav_home'),()=>openHomeLayoutModal(),'layout buju kapian');
 push(t('ext_privacy_title')+' ('+(extOn('privacy')?t('state_on'):t('dns_off'))+')',t('ext_title'),()=>click('togglePrivacy'));
 push(t('ext_mini_t')+' ('+(extOn('miniGlobe')?t('state_on'):t('dns_off'))+')',t('ext_title'),()=>click('toggleExt','miniGlobe'));
 if(state.platform?.windows&&!browserMode)push(t('ext_float_t')+' ('+(extOn('floatBar')?t('state_on'):t('dns_off'))+')',t('ext_title'),()=>click('toggleExt','floatBar'));
 push(t('temp_pause_title')+' · 15 min',t('hero_mode'),()=>send('tempPause',{minutes:15}));
 push(t('temp_pause_title')+' · 60 min',t('hero_mode'),()=>send('tempPause',{minutes:60}));
 if(state.tempOps?.pause)push(t('temp_resume_now'),t('hero_mode'),()=>send('cancelTempPause'));
 push(t('mode_system'),t('hero_mode'),()=>choose('system'));
 push(t('mode_local'),t('hero_mode'),()=>send('start',{mode:'local'}));
 push(t('mode_tun'),t('hero_mode'),()=>send('start',{mode:'tun'}));
 push(t('speed_all'),t('nav_nodes'),()=>click('speed'));
 push(t('nodes_clean'),t('nav_nodes'),()=>openCleanNodesModal());
 push(t('snap_create'),t('nav_settings'),()=>send('snapshot',{action:'create',reason:'manual'}));
 for(const p of nav)push(navTitle(p),t('cmd_nav'),()=>go(p));
 for(let i=0;i<(state.nodes||[]).length;i++){
  const n=state.nodes[i],d=state.delays?.[i];
  push(privMask(n.name,'node')+(d>0?' · '+d+' ms':''),t('node'),()=>send('select',{index:i}),nodeSearchText(n));
 }
 const needle=String(q||'').trim().toLowerCase();
 return needle?items.filter(it=>(it.title+' '+it.cat+' '+it.search).toLowerCase().includes(needle)).slice(0,24):items.slice(0,20);
}
function openCmdPalette(){
 const dlg=$('cmdDialog');if(!dlg)return;
 if(!dlg.open)dlg.showModal();
 $('cmdInput').value='';cmdSelIdx=0;renderCmdPalette();$('cmdInput').focus();
}
function closeCmdPalette(){const dlg=$('cmdDialog');if(dlg?.open)dlg.close();}
function renderCmdPalette(){
 const box=$('cmdList');if(!box)return;
 cmdItems=buildCmdPaletteItems($('cmdInput')?.value||'');
 if(cmdSelIdx>=cmdItems.length)cmdSelIdx=0;
 box.innerHTML=cmdItems.map((it,idx)=>'<button type="button" class="cmd-item'+(idx===cmdSelIdx?' active':'')+'" data-cmd-idx="'+idx+'"><span>'+esc(it.title)+'</span><small>'+esc(it.cat)+'</small></button>').join('')||'<p class="small" style="padding:12px">'+esc(t('cmd_empty'))+'</p>';
 box.querySelectorAll('[data-cmd-idx]').forEach(el=>el.onclick=()=>runCmdItem(Number(el.dataset.cmdIdx)));
}
function runCmdItem(idx){
 const it=cmdItems[idx];if(!it)return;
 closeCmdPalette();it.run();
}
init();host?.postMessage('ready');
