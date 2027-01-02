/* Pure-offline 3D Global Traffic Map (E04) & Mini-Globe (E05) for HarborWing.
 * Zero external requests, zero DNS lookups, lazy RAF lifecycle (auto-pauses when hidden). */
'use strict';
(function(global){
const DEG=Math.PI/180;

// Refined offline world continent polygons ([lon, lat] rings)
const LAND=[
 // North America
 [[-168,65],[-160,71],[-142,70],[-126,70],[-112,68],[-96,63],[-82,63],[-77,54],[-64,59],[-55,52],[-60,46],[-66,44],[-71,42],[-75,38],[-76,35],[-81,31],[-80,25],[-83,29],[-90,29],[-97,26],[-97,19],[-91,18],[-87,21],[-84,11],[-79,8],[-84,10],[-92,15],[-104,19],[-109,24],[-117,32],[-122,38],[-124,42],[-124,48],[-132,55],[-148,60],[-162,56],[-168,65]],
 // Greenland
 [[-52,60],[-42,60],[-34,68],[-20,76],[-22,82],[-42,83],[-60,79],[-54,70],[-52,60]],
 // South America
 [[-79,9],[-74,11],[-63,10],[-51,1],[-42,-3],[-35,-6],[-38,-14],[-42,-23],[-49,-28],[-54,-35],[-63,-41],[-68,-54],[-74,-52],[-73,-40],[-71,-30],[-71,-18],[-81,-5],[-79,9]],
 // Europe
 [[-9,37],[-9,43],[-2,43],[-5,48],[2,51],[7,53],[10,56],[8,58],[5,61],[11,66],[20,70],[30,70],[33,67],[28,60],[22,60],[20,55],[14,54],[8,54],[12,45],[16,40],[23,37],[28,41],[38,45],[44,44],[42,52],[38,60],[55,68],[60,60],[52,50],[40,46],[30,46],[20,40],[14,41],[9,44],[3,42],[-5,36],[-9,37]],
 // UK & Ireland
 [[-6,50],[1,51],[0,54],[-2,58],[-6,57],[-6,50]],
 // Africa
 [[-17,15],[-14,26],[-6,36],[10,37],[15,32],[25,31],[33,31],[38,22],[43,12],[51,11],[42,-1],[40,-15],[34,-26],[28,-33],[18,-34],[14,-22],[12,-6],[9,4],[2,6],[-8,5],[-17,15]],
 // Madagascar
 [[44,-25],[49,-12],[50,-16],[47,-25],[44,-25]],
 // Asia Mainland
 [[28,41],[36,36],[35,31],[43,13],[56,22],[56,26],[62,25],[68,24],[73,19],[77,8],[81,15],[88,22],[92,22],[98,16],[100,13],[103,1],[104,10],[109,13],[108,21],[114,22],[119,25],[122,31],[120,36],[122,40],[126,37],[129,35],[129,40],[135,44],[141,53],[140,60],[160,60],[172,64],[178,67],[160,70],[135,72],[105,76],[75,72],[60,68],[56,55],[52,46],[46,42],[38,44],[28,41]],
 // Japan
 [[130,31],[135,34],[140,36],[141,41],[145,44],[141,45],[138,38],[131,34],[130,31]],
 // Taiwan & Philippines
 [[120,22],[122,25],[121,25],[120,22]],
 [[120,14],[122,18],[126,7],[122,6],[120,14]],
 // Indonesia
 [[96,5],[105,-6],[115,-8],[118,-2],[106,-1],[96,5]],
 // Australia
 [[114,-22],[122,-17],[131,-12],[136,-12],[142,-11],[149,-20],[153,-28],[150,-37],[140,-38],[131,-32],[115,-34],[114,-22]],
 // New Zealand
 [[167,-46],[173,-41],[178,-37],[174,-35],[172,-43],[167,-46]]
];

// Offline regional hub coordinates (separated cleanly to prevent visual clutter)
const HUBS={
 HOME:{lon:121.4,lat:31.2,zh:'本机起点',en:'Local Device'},
 CN:{lon:106.5,lat:35.8,zh:'中国大陆',en:'Mainland CN'},
 HK:{lon:114.17,lat:21.6,zh:'中国香港',en:'Hong Kong'},
 MO:{lon:113.2,lat:21.2,zh:'中国澳门',en:'Macau'},
 TW:{lon:121.8,lat:24.8,zh:'中国台湾',en:'Taiwan'},
 JP:{lon:139.69,lat:35.68,zh:'日本东京',en:'Tokyo JP'},
 KR:{lon:127.0,lat:37.57,zh:'韩国首尔',en:'Seoul KR'},
 SG:{lon:103.82,lat:1.35,zh:'新加坡',en:'Singapore'},
 IN:{lon:77.21,lat:28.61,zh:'印度',en:'India'},
 AU:{lon:151.21,lat:-33.87,zh:'悉尼 AU',en:'Sydney AU'},
 US:{lon:-122.2,lat:37.4,zh:'美西硅谷',en:'US West'},
 US_E:{lon:-75.5,lat:39.8,zh:'美东纽约',en:'US East'},
 CA:{lon:-79.38,lat:43.65,zh:'加拿大',en:'Canada'},
 BR:{lon:-46.63,lat:-23.55,zh:'巴西',en:'Brazil'},
 GB:{lon:-0.13,lat:51.51,zh:'英国伦敦',en:'London UK'},
 DE:{lon:8.68,lat:50.11,zh:'德国法兰克福',en:'Frankfurt DE'},
 FR:{lon:2.35,lat:48.86,zh:'法国巴黎',en:'Paris FR'},
 NL:{lon:4.9,lat:52.37,zh:'荷兰阿姆斯特丹',en:'Amsterdam NL'},
 EU:{lon:11.5,lat:48.5,zh:'欧洲',en:'Europe'},
 RU:{lon:37.62,lat:55.76,zh:'俄罗斯',en:'Russia'},
 UNKNOWN:{lon:168.0,lat:8.0,zh:'未知地区',en:'Unknown'}
};

// Faint ambient major internet hubs for global spatial context
const AMBIENT_HUBS=['HK','JP','SG','US','US_E','GB','DE','AU','KR'];

const EXIT_PATTERNS=[
 ['HK',/(香港|hong\s*kong|\bhk\b|🇭🇰)/i],
 ['TW',/(台湾|台灣|taiwan|台北|\btw\b|🇹🇼)/i],
 ['JP',/(日本|东京|東京|大阪|japan|tokyo|osaka|\bjp\b|🇯🇵)/i],
 ['SG',/(新加坡|狮城|singapore|\bsg\b|🇸🇬)/i],
 ['KR',/(韩国|韓國|首尔|korea|seoul|\bkr\b|🇰🇷)/i],
 ['US_E',/(纽约|华盛顿|弗吉尼亚|美东|new\s*york|virginia|ashburn|\bnyc\b)/i],
 ['US',/(美国|美國|洛杉矶|硅谷|西雅图|圣何塞|美西|usa|united\s*states|\bus\b|🇺🇸)/i],
 ['GB',/(英国|英國|伦敦|london|\buk\b|\bgb\b|🇬🇧)/i],
 ['DE',/(德国|德國|法兰克福|germany|frankfurt|\bde\b|🇩🇪)/i],
 ['FR',/(法国|法國|巴黎|france|paris|\bfr\b|🇫🇷)/i],
 ['NL',/(荷兰|荷蘭|阿姆斯特丹|netherlands|\bnl\b|🇳🇱)/i],
 ['CA',/(加拿大|多伦多|温哥华|canada|\bca\b|🇨🇦)/i],
 ['AU',/(澳大利亚|澳洲|悉尼|australia|sydney|\bau\b|🇦🇺)/i],
 ['IN',/(印度|孟买|india|\bin\b|🇮🇳)/i],
 ['RU',/(俄罗斯|莫斯科|russia|\bru\b|🇷🇺)/i],
 ['EU',/(欧洲|歐洲|瑞士|瑞典|芬兰|europe|\beu\b|🇪🇺)/i],
 ['MO',/(澳门|澳門|macau|\bmo\b|🇲🇴)/i]
];

// Finer offline service-to-region hints so global traffic splits naturally across hubs
const DEST_HINTS=[
 ['CN',/(^|\.)(baidu|bdstatic|qq|weixin|wechat|tencent|gtimg|myqcloud|taobao|tmall|alipay|aliyun|alibaba|alicdn|jd|360buyimg|bilibili|bilivideo|hdslb|douyin|douyinliving|douyincdn|iesdouyin|bytedance|bytefcdnrd|amemv|zijieapi|zjcdn|zhihu|zhimg|163|126|weibo|quark|ucweb|alipan|aliyundrive|baidupcs|115|123pan|xunlei|feishu|larkoffice|dingtalk|wps|kdocs|sapsf|mi|xiaomi|huawei|deepseek|huya|douyu|kuaishou|wegame)\.(com|cn|net|tv|org)$/i],
 ['US_E',/(^|\.)(github|githubusercontent|githubassets|openai|chatgpt|oaistatic|anthropic|claude|amazonaws|aws|azure|live|office|office365|microsoft|msftncsi|windows|reddit|redd|vercel|npmjs|pypi|docker|openrouter|perplexity|cursor)\.(com|net|org|io|ai|dev|co)$/i],
 ['US',/(^|\.)(google|googleapis|gstatic|googleusercontent|youtube|ytimg|googlevideo|gmail|android|gvt1|apple|icloud|mzstatic|cdn-apple|cloudflare|cloudfront|discord|discordapp|netflix|nflxvideo|x|twitter|twimg|steam|steampowered|steamcontent|valvesoftware|nvidia|grok|twitch)\.(com|net|org|io|ai|dev|gg|tv|co)$/i],
 ['SG',/(^|\.)(tiktok|tiktokv|tiktokcdn|telegram|t\.me|shopee|grab|lazada)\.(com|org|me|net)$/i],
 ['JP',/(^|\.)(nicovideo|pixiv|dmm|line|yahoo\.co|rakuten|amazon\.co|nintendo|playstation|sony)\.(jp|me|net|com)$/i],
 ['KR',/(^|\.)(naver|kakao|daum|coupang)\.(com|kr|net)$/i],
 ['DE',/(^|\.)(hetzner|sap|siemens|telekom|deepl)\.(com|de|net)$/i],
 ['NL',/(^|\.)(booking|philips|ripe)\.(com|nl|net)$/i],
 ['EU',/(^|\.)(spotify|huggingface|proton|wikipedia|wikimedia|cern)\.(com|org|co|me|ch|eu)$/i],
 ['GB',/(^|\.)(bbc|gov|arm|reuters)\.(co\.uk|uk|com)$/i]
];

const TLD_HUB={
 cn:'CN',hk:'HK',mo:'MO',tw:'TW',jp:'JP',kr:'KR',sg:'SG',in:'IN',au:'AU',
 us:'US',ca:'CA',br:'BR',uk:'GB',de:'DE',fr:'FR',nl:'NL',eu:'EU',ru:'RU'
};

// Precomputed deterministic starfield + subtle interior continent cyber-dots
const STARS=Array.from({length:70},(_,i)=>{
 const s1=Math.sin(i*12.9898)*43758.5453, s2=Math.sin(i*78.233)*29431.1234, s3=Math.sin(i*39.425)*14921.771;
 return [s1-Math.floor(s1), s2-Math.floor(s2), 0.5+(s3-Math.floor(s3))*1.3, (i%5)*0.2];
});

function pointInRing(lon,lat,ring){
 let inside=false;
 for(let i=0,j=ring.length-1;i<ring.length;j=i++){
  const xi=ring[i][0],yi=ring[i][1],xj=ring[j][0],yj=ring[j][1];
  const hit=((yi>lat)!==(yj>lat))&&(lon<(xj-xi)*(lat-yi)/((yj-yi)||1e-9)+xi);
  if(hit)inside=!inside;
 }
 return inside;
}

function buildLandDots(){
 const pts=[];
 for(let lat=-56;lat<=74;lat+=6){
  const step=Math.max(6,Math.round(6/Math.max(0.28,Math.cos(lat*DEG))));
  for(let lon=-176;lon<=178;lon+=step){
   for(const ring of LAND){
    if(pointInRing(lon,lat,ring)){pts.push(latLonToVec(lon,lat));break;}
   }
  }
 }
 return pts;
}

function stripHost(dest){
 const s=String(dest||'').trim();
 if(!s||s==='—')return '';
 if(s.startsWith('[')){const i=s.indexOf(']');return i>0?s.slice(1,i):s;}
 const idx=s.lastIndexOf(':');
 return idx>0&&s.indexOf(':')===idx?s.slice(0,idx):s;
}

function isPrivateOrFake(host){
 if(!host)return true;
 if(host==='localhost'||host.endsWith('.local'))return true;
 if(/^(10\.|127\.|192\.168\.|169\.254\.|198\.18\.|198\.19\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host))return true;
 if(host==='::1'||host.startsWith('fe80:')||host.startsWith('fc')||host.startsWith('fd'))return true;
 return false;
}

function inferExitCode(out){
 const s=String(out||'');
 for(const [code,re] of EXIT_PATTERNS)if(re.test(s))return code;
 return '';
}

function inferDestCode(dest,exitCode,isDirect){
 const host=stripHost(dest).toLowerCase();
 if(!host||isPrivateOrFake(host))return isDirect?'CN':'UNKNOWN';
 for(const [code,re] of DEST_HINTS)if(re.test(host))return code;
 const parts=host.split('.');
 const tld=parts.length>1?parts[parts.length-1]:'';
 if(TLD_HUB[tld])return TLD_HUB[tld];
 if(/^\d+\.\d+\.\d+\.\d+$/.test(host)||host.includes(':'))return isDirect?'UNKNOWN':(exitCode||'UNKNOWN');
 return isDirect?'CN':'UNKNOWN';
}

function latLonToVec(lon,lat){
 const la=lat*DEG, lo=lon*DEG;
 const cl=Math.cos(la);
 return [cl*Math.sin(lo), Math.sin(la), cl*Math.cos(lo)];
}

function rotateVec(v,rotY,rotX){
 const cy=Math.cos(rotY), sy=Math.sin(rotY);
 const x1=v[0]*cy+v[2]*sy;
 const z1=-v[0]*sy+v[2]*cy;
 const cx=Math.cos(rotX), sx=Math.sin(rotX);
 const y2=v[1]*cx-z1*sx;
 const z2=v[1]*sx+z1*cx;
 return [x1,y2,z2];
}

function slerpPoints(lon1,lat1,lon2,lat2,steps,lift){
 const a=latLonToVec(lon1,lat1), b=latLonToVec(lon2,lat2);
 let dot=Math.max(-1,Math.min(1,a[0]*b[0]+a[1]*b[1]+a[2]*b[2]));
 const omega=Math.acos(dot);
 const pts=[];
 for(let i=0;i<=steps;i++){
  const t=i/steps;
  let x,y,z;
  if(omega<0.001){
   x=a[0]*(1-t)+b[0]*t; y=a[1]*(1-t)+b[1]*t; z=a[2]*(1-t)+b[2]*t;
  }else{
   const so=Math.sin(omega);
   const s0=Math.sin((1-t)*omega)/so, s1=Math.sin(t*omega)/so;
   x=a[0]*s0+b[0]*s1; y=a[1]*s0+b[1]*s1; z=a[2]*s0+b[2]*s1;
  }
  const len=Math.hypot(x,y,z)||1;
  const alt=1+Math.sin(Math.PI*t)*lift;
  pts.push([(x/len)*alt,(y/len)*alt,(z/len)*alt]);
 }
 return pts;
}

const LAND_DOTS=buildLandDots();

class HarborGlobe{
 constructor(canvas,opts={}){
  this.canvas=canvas;
  this.ctx=canvas.getContext('2d');
  this.mode=opts.mode||'full';
  this.onSelect=opts.onSelect||null;
  this.onHover=opts.onHover||null;
  this.getLang=opts.getLang||(()=>'zh');
  this.getPrivacy=opts.getPrivacy||(()=>false);
  this.rotY=-122*DEG;
  this.rotX=24*DEG;
  this.targetRotY=null;
  this.targetRotX=null;
  this.velY=0;
  this.velX=0;
  this.zoom=1;
  this.paused=false;
  this.lowPower=false;
  this.active=false;
  this.dragging=false;
  this.dragMoved=false;
  this.lastX=0;this.lastY=0;
  this.pointerX=-999;this.pointerY=-999;
  this.raf=0;
  this.lastFrame=0;
  this.phase=0;
  this.arcs=[];
  this.hubs=[];
  this.selectedKey='';
  this.hoveredItem=null;
  this.screenArcs=[];
  this.screenHubs=[];
  this.landVecs=LAND.map(ring=>ring.map(([lo,la])=>latLonToVec(lo,la)));
  this._bindEvents();
 }

 _bindEvents(){
  const c=this.canvas;
  c.style.cursor='grab';
  this._onDown=e=>{
   this.dragging=true;this.dragMoved=false;
   this.targetRotY=null;this.targetRotX=null;
   this.lastX=e.clientX;this.lastY=e.clientY;
   this.velY=0;this.velX=0;
   c.style.cursor='grabbing';
   if(c.setPointerCapture)try{c.setPointerCapture(e.pointerId);}catch{}
  };
  this._onMove=e=>{
   const rect=c.getBoundingClientRect();
   this.pointerX=e.clientX-rect.left;
   this.pointerY=e.clientY-rect.top;
   if(this.dragging){
    const dx=e.clientX-this.lastX, dy=e.clientY-this.lastY;
    if(Math.abs(dx)>2||Math.abs(dy)>2)this.dragMoved=true;
    this.rotY+=dx*0.0065;
    this.rotX=Math.max(-1.15,Math.min(1.15,this.rotX+dy*0.0065));
    this.velY=dx*0.003;this.velX=dy*0.002;
    this.lastX=e.clientX;this.lastY=e.clientY;
    if(!this.raf&&this.active)this.drawFrame(performance.now());
   }else{
    this._hitTest(this.pointerX,this.pointerY);
   }
  };
  this._onUp=e=>{
   if(!this.dragging)return;
   this.dragging=false;
   c.style.cursor='grab';
   if(!this.dragMoved){
    const rect=c.getBoundingClientRect();
    const hit=this._hitTest(e.clientX-rect.left,e.clientY-rect.top);
    if(hit){
     this.selectedKey=this.selectedKey===hit.key?'':hit.key;
     if(this.onSelect)this.onSelect(this.selectedKey?hit:null);
    }else if(this.selectedKey){
     this.selectedKey='';
     if(this.onSelect)this.onSelect(null);
    }
    this.drawFrame(performance.now());
   }
  };
  this._onLeave=()=>{
   this.pointerX=-999;this.pointerY=-999;
   if(this.hoveredItem){
    this.hoveredItem=null;
    if(this.onHover)this.onHover(null,0,0);
   }
  };
  this._onWheel=e=>{
   if(this.mode==='mini')return;
   e.preventDefault();
   const factor=e.deltaY>0?0.92:1.08;
   this.zoom=Math.max(0.75,Math.min(2.3,this.zoom*factor));
   if(this.active)this.drawFrame(performance.now());
  };
  c.addEventListener('pointerdown',this._onDown);
  c.addEventListener('pointermove',this._onMove);
  c.addEventListener('pointerup',this._onUp);
  c.addEventListener('pointercancel',this._onUp);
  c.addEventListener('pointerleave',this._onLeave);
  c.addEventListener('wheel',this._onWheel,{passive:false});
 }

 destroy(){
  this.setActive(false);
  const c=this.canvas;
  c.removeEventListener('pointerdown',this._onDown);
  c.removeEventListener('pointermove',this._onMove);
  c.removeEventListener('pointerup',this._onUp);
  c.removeEventListener('pointercancel',this._onUp);
  c.removeEventListener('pointerleave',this._onLeave);
  c.removeEventListener('wheel',this._onWheel);
 }

 setPaused(v){this.paused=!!v;}
 setLowPower(v){this.lowPower=!!v;}
 resetView(){this.targetRotY=-122*DEG;this.targetRotX=24*DEG;this.zoom=1;this.velX=0;this.velY=0;this.selectedKey='';}

 focusHub(code,selectKey=''){
  const h=HUBS[code];
  if(!h)return;
  this.targetRotY=-h.lon*DEG;
  this.targetRotX=Math.max(-0.9,Math.min(0.9,h.lat*DEG*0.75));
  if(selectKey)this.selectedKey=selectKey;
  if(this.active)this.drawFrame(performance.now());
 }

 setActive(on){
  const next=!!on;
  if(next===this.active)return;
  this.active=next;
  if(!next){
   if(this.raf){cancelAnimationFrame(this.raf);this.raf=0;}
   return;
  }
  this.resize();
  this.lastFrame=performance.now();
  const loop=ts=>{
   if(!this.active)return;
   const minInterval=this.lowPower?66:(this.mode==='mini'?40:16);
   if(ts-this.lastFrame>=minInterval){
    this.drawFrame(ts);
    this.lastFrame=ts;
   }
   this.raf=requestAnimationFrame(loop);
  };
  this.raf=requestAnimationFrame(loop);
 }

 resize(){
  const c=this.canvas;
  const rect=c.getBoundingClientRect();
  if(!rect.width||!rect.height)return;
  const dpr=Math.min(window.devicePixelRatio||1,this.lowPower?1.25:2);
  const w=Math.round(rect.width*dpr), h=Math.round(rect.height*dpr);
  if(c.width!==w||c.height!==h){c.width=w;c.height=h;}
 }

 updateData(rows,opts={}){
  const routeFilter=opts.route||'all';
  const appFilter=String(opts.app||'').toLowerCase();
  const exitFilter=String(opts.exit||'').toLowerCase();
  const netFilter=String(opts.net||'').toUpperCase();
  const defaultExitCode=inferExitCode(opts.activeNodeName||'')||'HK';
  const arcMap=new Map();
  const hubMap=new Map();
  const routeMap=new Map();
  const appMap=new Map();
  const recentFlows=[];
  const touchHub=(code,kind,bytes,count,row)=>{
   const h=hubMap.get(code)||{code,kind,bytes:0,count:0,rows:[],apps:new Set(),exits:new Set()};
   h.bytes+=bytes;h.count+=count;
   if(row){
    if(h.rows.length<120)h.rows.push(row);
    if(row.app)h.apps.add(row.app);
    if(row.out)h.exits.add(row.out);
   }
   if(kind==='exit'&&h.kind!=='home')h.kind='exit';
   hubMap.set(code,h);
  };
  touchHub('HOME','home',0,0,null);

  let directCount=0,proxyCount=0,unknownCount=0,totalBytes=0,directBytes=0,proxyBytes=0;
  for(const r of (rows||[])){
   const outStr=String(r.out||'');
   const outUp=outStr.toUpperCase();
   if(outUp==='REJECT'||outUp==='BLOCK')continue;
   const isDirect=outUp==='DIRECT';
   if(routeFilter==='direct'&&!isDirect)continue;
   if(routeFilter==='proxy'&&isDirect)continue;
   if(appFilter&&!String(r.app||'').toLowerCase().includes(appFilter))continue;
   if(exitFilter&&!outStr.toLowerCase().includes(exitFilter))continue;
   if(netFilter&&String(r.net||'').toUpperCase()!==netFilter)continue;

   const bytes=Number(r.up||0)+Number(r.down||0);
   totalBytes+=bytes;
   const exitCode=isDirect?'':(inferExitCode(outStr)||defaultExitCode);
   const destCode=inferDestCode(r.dest,exitCode,isDirect);
   if(isDirect){directCount++;directBytes+=bytes;}else{proxyCount++;proxyBytes+=bytes;}
   if(destCode==='UNKNOWN')unknownCount++;

   // Track app summary for right HUD
   const appName=String(r.app||'未知进程');
   const ap=appMap.get(appName)||{app:appName,count:0,bytes:0,direct:0,proxy:0,topHub:destCode};
   ap.count++;ap.bytes+=bytes;
   if(isDirect)ap.direct++;else ap.proxy++;
   appMap.set(appName,ap);

   // Track full logical route for left HUD
   const targetCode=isDirect?(destCode==='HOME'?'CN':destCode):destCode;
   const routeKey=isDirect?`direct:HOME->${targetCode}`:`proxy:HOME->${exitCode}->${targetCode}`;
   let rt=routeMap.get(routeKey);
   if(!rt){
    rt={key:routeKey,type:isDirect?'direct':'proxy',exit:exitCode,dest:targetCode,
     focusCode:isDirect?targetCode:(targetCode!=='UNKNOWN'?targetCode:exitCode),
     arcKey:isDirect?`direct:HOME->${targetCode}`:(targetCode&&targetCode!==exitCode?`proxy:${exitCode}->${targetCode}`:`proxy:HOME->${exitCode}`),
     count:0,bytes:0,rows:[]};
    routeMap.set(routeKey,rt);
   }
   rt.count++;rt.bytes+=bytes;
   if(rt.rows.length<120)rt.rows.push(r);

   if(recentFlows.length<8){
    recentFlows.push({app:appName,dest:stripHost(r.dest)||r.dest,type:isDirect?'direct':'proxy',exit:exitCode,destCode:targetCode,bytes});
   }

   const addArc=(from,to,type,hop)=>{
    if(from===to&&from==='HOME')return;
    const key=`${type}:${from}->${to}`;
    let a=arcMap.get(key);
    if(!a){
     const h1=HUBS[from]||HUBS.HOME, h2=HUBS[to]||HUBS.UNKNOWN;
     const dist=Math.hypot(h1.lon-h2.lon,h1.lat-h2.lat);
     // Give hop 2 slightly higher elevation so multi-hop proxy paths separate clearly from hop 1
     const lift=Math.min(0.42,Math.max(0.09,dist/310)+(hop===2?0.05:0));
     a={
      key,from,to,type,hop,bytes:0,count:0,rows:[],apps:new Set(),exits:new Set(),
      pts:slerpPoints(h1.lon,h1.lat,h2.lon,h2.lat,this.mode==='mini'?22:36,lift)
     };
     arcMap.set(key,a);
    }
    a.bytes+=bytes;a.count++;
    if(a.rows.length<120)a.rows.push(r);
    if(r.app)a.apps.add(r.app);
    if(r.out)a.exits.add(r.out);
   };

   if(isDirect){
    addArc('HOME',targetCode,'direct',1);
    touchHub(targetCode,'dest',bytes,1,r);
   }else{
    addArc('HOME',exitCode,'proxy',1);
    touchHub(exitCode,'exit',bytes,1,r);
    if(targetCode&&targetCode!==exitCode){
     addArc(exitCode,targetCode,'proxy',2);
     touchHub(targetCode,'dest',bytes,1,r);
    }
   }
  }

  this.arcs=[...arcMap.values()].sort((a,b)=>(b.bytes-a.bytes)||(b.count-a.count)).slice(0,28);
  this.hubs=[...hubMap.values()];
  const topRoutes=[...routeMap.values()].sort((a,b)=>(b.bytes-a.bytes)||(b.count-a.count)).slice(0,6);
  const topHubs=this.hubs.filter(h=>h.code!=='HOME').sort((a,b)=>(b.bytes-a.bytes)||(b.count-a.count)).slice(0,6);
  const topApps=[...appMap.values()].sort((a,b)=>(b.bytes-a.bytes)||(b.count-a.count)).slice(0,5);
  return {
   directCount,proxyCount,unknownCount,totalBytes,directBytes,proxyBytes,
   arcCount:this.arcs.length,hubCount:Math.max(0,this.hubs.length-1),
   topRoutes,topHubs,topApps,recentFlows
  };
 }

 _hitTest(mx,my){
  let best=null,bestDist=16;
  for(const h of this.screenHubs){
   const d=Math.hypot(mx-h.x,my-h.y);
   if(d<bestDist){bestDist=d;best=h.item;}
  }
  if(!best){
   for(const a of this.screenArcs){
    for(const [px,py] of a.pts){
     const d=Math.hypot(mx-px,my-py);
     if(d<11&&d<bestDist){bestDist=d;best=a.item;}
    }
   }
  }
  if(best!==this.hoveredItem){
   this.hoveredItem=best;
   if(this.onHover)this.onHover(best,mx,my);
  }
  return best;
 }

 hubName(code){
  const h=HUBS[code]||HUBS.UNKNOWN;
  return this.getLang().startsWith('zh')?h.zh:h.en;
 }

 drawFrame(ts){
  this.resize();
  const c=this.canvas, ctx=this.ctx;
  const w=c.width, h=c.height;
  if(!w||!h)return;
  const dpr=w/(c.getBoundingClientRect().width||w);
  ctx.save();
  ctx.clearRect(0,0,w,h);

  // Smooth camera glide when focusing a hub/route
  if(this.targetRotY!==null&&!this.dragging){
   let dy=this.targetRotY-this.rotY;
   while(dy>Math.PI)dy-=Math.PI*2;
   while(dy<-Math.PI)dy+=Math.PI*2;
   const dx=(this.targetRotX??this.rotX)-this.rotX;
   this.rotY+=dy*0.14;
   this.rotX+=dx*0.14;
   if(Math.abs(dy)<0.008&&Math.abs(dx)<0.008){this.targetRotY=null;this.targetRotX=null;}
  }else if(!this.dragging){
   if(!this.paused){
    this.rotY+=this.lowPower?0.0018:0.0026;
    this.phase=(this.phase+(this.lowPower?0.018:0.011))%1;
   }
   this.rotY+=this.velY;
   this.rotX=Math.max(-1.15,Math.min(1.15,this.rotX+this.velX));
   this.velY*=0.91;this.velX*=0.91;
  }

  const night=document.documentElement.dataset.theme!=='light';
  const cx=w/2, cy=h/2;
  const R=Math.min(w,h)*(this.mode==='mini'?0.42:0.41)*this.zoom;
  const proj=v=>{
   const rv=rotateVec(v,this.rotY,this.rotX);
   return [cx+rv[0]*R, cy-rv[1]*R, rv[2]];
  };

  // 0. Subtle deep-space starfield backdrop (full mode, dark theme, non-low-power)
  if(night&&this.mode!=='mini'&&!this.lowPower){
   for(const [sx,sy,sr,sp] of STARS){
    const alpha=0.18+0.25*Math.abs(Math.sin((this.phase+sp)*Math.PI*2));
    ctx.fillStyle=`rgba(186,230,253,${alpha.toFixed(2)})`;
    ctx.beginPath();ctx.arc(sx*w,sy*h,sr*dpr,0,Math.PI*2);ctx.fill();
   }
  }

  // 1. Atmospheric outer halo
  const halo=ctx.createRadialGradient(cx,cy,R*0.84,cx,cy,R*1.28);
  if(night){
   halo.addColorStop(0,'rgba(56,189,248,0.24)');
   halo.addColorStop(0.55,'rgba(14,165,233,0.09)');
   halo.addColorStop(1,'rgba(14,165,233,0)');
  }else{
   halo.addColorStop(0,'rgba(14,165,233,0.22)');
   halo.addColorStop(0.6,'rgba(56,189,248,0.08)');
   halo.addColorStop(1,'rgba(56,189,248,0)');
  }
  ctx.fillStyle=halo;
  ctx.beginPath();ctx.arc(cx,cy,R*1.28,0,Math.PI*2);ctx.fill();

  // 2. Ocean globe sphere
  const sphere=ctx.createRadialGradient(cx-R*0.32,cy-R*0.32,R*0.08,cx,cy,R);
  if(night){
   sphere.addColorStop(0,'#153057');
   sphere.addColorStop(0.55,'#0a1a32');
   sphere.addColorStop(1,'#040b17');
  }else{
   sphere.addColorStop(0,'#f0f9ff');
   sphere.addColorStop(0.62,'#dbeafe');
   sphere.addColorStop(1,'#bfdbfe');
  }
  ctx.fillStyle=sphere;
  ctx.beginPath();ctx.arc(cx,cy,R,0,Math.PI*2);ctx.fill();

  ctx.save();
  ctx.beginPath();ctx.arc(cx,cy,R,0,Math.PI*2);ctx.clip();

  // 3. Latitude/longitude graticule (equator slightly brighter)
  for(let lat=-60;lat<=60;lat+=30){
   ctx.lineWidth=Math.max(0.7,(lat===0?1.1:0.75)*dpr);
   ctx.strokeStyle=night?(lat===0?'rgba(56,189,248,0.22)':'rgba(148,163,184,0.10)'):(lat===0?'rgba(14,116,144,0.22)':'rgba(15,23,42,0.08)');
   ctx.beginPath();let started=false;
   for(let lon=-180;lon<=180;lon+=8){
    const [px,py,pz]=proj(latLonToVec(lon,lat));
    if(pz>=0){if(!started){ctx.moveTo(px,py);started=true;}else ctx.lineTo(px,py);}
    else started=false;
   }
   ctx.stroke();
  }
  ctx.lineWidth=Math.max(0.7,0.75*dpr);
  ctx.strokeStyle=night?'rgba(148,163,184,0.10)':'rgba(15,23,42,0.08)';
  for(let lon=-180;lon<180;lon+=30){
   ctx.beginPath();let started=false;
   for(let lat=-84;lat<=84;lat+=8){
    const [px,py,pz]=proj(latLonToVec(lon,lat));
    if(pz>=0){if(!started){ctx.moveTo(px,py);started=true;}else ctx.lineTo(px,py);}
    else started=false;
   }
   ctx.stroke();
  }

  // 4. Continents + subtle cyber-dot surface matrix
  ctx.fillStyle=night?'rgba(56,189,248,0.13)':'rgba(14,116,144,0.14)';
  ctx.strokeStyle=night?'rgba(125,211,252,0.44)':'rgba(14,116,144,0.42)';
  ctx.lineWidth=Math.max(0.9,1.0*dpr);
  for(const ring of this.landVecs){
   ctx.beginPath();let started=false,visCount=0;
   for(const v of ring){
    const [px,py,pz]=proj(v);
    if(pz>-0.08){
     visCount++;
     if(!started){ctx.moveTo(px,py);started=true;}else ctx.lineTo(px,py);
    }else if(started){
     ctx.stroke();ctx.beginPath();started=false;
    }
   }
   if(started&&visCount>2){ctx.fill();ctx.stroke();}
  }

  if(!this.lowPower){
   ctx.fillStyle=night?'rgba(125,211,252,0.28)':'rgba(14,116,144,0.24)';
   const dotR=(this.mode==='mini'?0.9:1.15)*dpr;
   for(const v of LAND_DOTS){
    const [px,py,pz]=proj(v);
    if(pz>0.08){
     ctx.fillRect(px-dotR*0.5,py-dotR*0.5,dotR,dotR);
    }
   }
  }
  ctx.restore();

  // 5. Crisp Fresnel rim
  ctx.strokeStyle=night?'rgba(56,189,248,0.38)':'rgba(14,116,144,0.30)';
  ctx.lineWidth=Math.max(1.2,1.35*dpr);
  ctx.beginPath();ctx.arc(cx,cy,R,0,Math.PI*2);ctx.stroke();

  // 5b. Ambient dim major city reference dots
  const activeSet=new Set(this.hubs.map(x=>x.code));
  if(this.mode!=='mini'){
   ctx.fillStyle=night?'rgba(148,163,184,0.32)':'rgba(71,85,105,0.28)';
   for(const code of AMBIENT_HUBS){
    if(activeSet.has(code))continue;
    const def=HUBS[code];if(!def)continue;
    const [px,py,pz]=proj(latLonToVec(def.lon,def.lat));
    if(pz>0.12){ctx.beginPath();ctx.arc(px,py,2.1*dpr,0,Math.PI*2);ctx.fill();}
   }
  }

  // 6. Traffic arcs & animated photons
  this.screenArcs=[];
  const maxBytes=Math.max(1024,...this.arcs.map(a=>a.bytes));
  for(let ai=0;ai<this.arcs.length;ai++){
   const arc=this.arcs[ai];
   const isDirect=arc.type==='direct';
   const isSel=this.selectedKey===arc.key;
   const isHov=this.hoveredItem&&this.hoveredItem.key===arc.key;
   const col=isDirect?(night?'#34d399':'#059669'):(arc.hop===2?(night?'#a78bfa':'#6366f1'):(night?'#38bdf8':'#0284c7'));
   const weight=0.35+0.65*Math.sqrt(arc.bytes/maxBytes);
   const baseW=(isSel||isHov?3.0:1.3+weight*1.45)*dpr;

   const screenPts=[];
   ctx.save();
   ctx.lineCap='round';
   ctx.strokeStyle=col;
   ctx.lineWidth=baseW;
   ctx.globalAlpha=isSel||isHov?0.98:(0.5+weight*0.38);
   if(!this.lowPower&&(isSel||isHov||weight>0.6)){
    ctx.shadowColor=col;ctx.shadowBlur=9*dpr;
   }
   ctx.beginPath();let started=false;
   for(const v of arc.pts){
    const [px,py,pz]=proj(v);
    if(pz>-0.18){
     screenPts.push([px/dpr,py/dpr]);
     if(!started){ctx.moveTo(px,py);started=true;}else ctx.lineTo(px,py);
    }else started=false;
   }
   ctx.stroke();
   ctx.restore();

   if(screenPts.length>2){
    this.screenArcs.push({item:{kind:'arc',key:arc.key,arc},pts:screenPts});
   }

   if(!this.paused&&arc.pts.length>2){
    const pulseCount=this.lowPower?1:(weight>0.7?2:1);
    for(let p=0;p<pulseCount;p++){
     const t=(this.phase+ai*0.13+p*0.5)%1;
     const idx=Math.min(arc.pts.length-1,Math.floor(t*(arc.pts.length-1)));
     const [px,py,pz]=proj(arc.pts[idx]);
     if(pz>-0.05){
      ctx.save();
      ctx.fillStyle='#ffffff';
      if(!this.lowPower){ctx.shadowColor=col;ctx.shadowBlur=10*dpr;}
      ctx.beginPath();ctx.arc(px,py,(2.1+weight*1.4)*dpr,0,Math.PI*2);ctx.fill();
      ctx.restore();
     }
    }
   }
  }

  // 7. City / Region Beacons & Collision-Free Labels
  this.screenHubs=[];
  const placedLabels=[];
  ctx.font=`600 ${Math.round((this.mode==='mini'?9.5:11)*dpr)}px "Segoe UI","Microsoft YaHei UI",sans-serif`;
  ctx.textBaseline='middle';
  for(const hub of this.hubs){
   const def=HUBS[hub.code]||HUBS.UNKNOWN;
   const [px,py,pz]=proj(latLonToVec(def.lon,def.lat));
   if(pz<-0.02)continue;
   const key='hub:'+hub.code;
   const isSel=this.selectedKey===key;
   const isHov=this.hoveredItem&&this.hoveredItem.key===key;
   const col=hub.code==='HOME'?(night?'#fbbf24':'#d97706')
     :hub.code==='UNKNOWN'?(night?'#94a3b8':'#64748b')
     :hub.kind==='exit'?(night?'#38bdf8':'#0284c7')
     :(night?'#34d399':'#059669');
   const r=(hub.code==='HOME'?4.5:(3.2+Math.min(3.5,Math.log2(hub.count+1)*1.1)))*dpr;

   if(!this.lowPower&&(hub.count>0||hub.code==='HOME')){
    const pr=r*(1.6+((this.phase*2)%1)*1.4);
    ctx.save();
    ctx.strokeStyle=col;
    ctx.globalAlpha=Math.max(0,0.55-((this.phase*2)%1)*0.55);
    ctx.lineWidth=1.2*dpr;
    ctx.beginPath();ctx.arc(px,py,pr,0,Math.PI*2);ctx.stroke();
    ctx.restore();
   }

   ctx.save();
   ctx.fillStyle=col;
   if(!this.lowPower){ctx.shadowColor=col;ctx.shadowBlur=(isSel||isHov?14:8)*dpr;}
   ctx.beginPath();ctx.arc(px,py,isSel||isHov?r*1.3:r,0,Math.PI*2);ctx.fill();
   ctx.fillStyle='#ffffff';
   ctx.beginPath();ctx.arc(px,py,r*0.42,0,Math.PI*2);ctx.fill();
   ctx.restore();

   if(this.mode!=='mini'||hub.code==='HOME'||hub.kind==='exit'){
    const lbl=this.hubName(hub.code)+(hub.count>0&&this.mode!=='mini'?' · '+hub.count:'');
    const tw=ctx.measureText(lbl).width;
    const lh=15*dpr;
    // Try right side first; if collides with placed labels, nudge vertically or flip left
    let lx=px+r+6*dpr, ly=py;
    const collides=(x,y)=>placedLabels.some(b=>x<b.x+b.w+4*dpr&&x+tw>b.x-4*dpr&&Math.abs(y-b.y)<lh);
    if(collides(lx,ly)){
     const candidates=[[px-r-6*dpr-tw,py],[lx,py-lh],[lx,py+lh],[px-r-6*dpr-tw,py-lh],[px-r-6*dpr-tw,py+lh]];
     for(const [cx2,cy2] of candidates){if(!collides(cx2,cy2)){lx=cx2;ly=cy2;break;}}
    }
    placedLabels.push({x:lx,y:ly,w:tw});
    ctx.save();
    // Subtle dark pill backing for crystal legibility over bright arcs
    ctx.fillStyle=night?'rgba(8,16,32,0.72)':'rgba(255,255,255,0.82)';
    ctx.fillRect(lx-3*dpr,ly-lh*0.48,tw+6*dpr,lh*0.96);
    ctx.fillStyle=night?'rgba(241,245,249,0.95)':'rgba(15,23,42,0.92)';
    ctx.fillText(lbl,lx,ly);
    ctx.restore();
   }
   this.screenHubs.push({x:px/dpr,y:py/dpr,item:{kind:'hub',key,hub}});
  }
  ctx.restore();
 }
}

HarborGlobe.HUBS=HUBS;
HarborGlobe.inferExitCode=inferExitCode;
HarborGlobe.inferDestCode=inferDestCode;
global.HarborGlobe=HarborGlobe;
})(window);
