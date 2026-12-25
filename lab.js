const $=id=>document.getElementById(id);
const svg=(tag,attrs,content='')=>'<'+tag+' '+Object.entries(attrs).map(([k,v])=>k+'="'+v+'"').join(' ')+'>'+content+'</'+tag+'>';
const label=(x,y,t,attrs={})=>svg('text',{x,y,'text-anchor':'middle',...attrs},t);
const box=(x,y,w,h,fill,attrs={})=>svg('rect',{x,y,width:w,height:h,rx:10,fill,...attrs});
const coords=[[78,154],[246,154],[416,154],[416,46],[593,154],[770,154],[416,279],[593,279]];
const edges=[[0,1],[1,2],[2,3],[2,4],[4,5],[2,6],[2,7],[7,5]];
function path(a,b){
 const [x,y]=coords[a],[u,v]=coords[b];
 return 'M'+x+' '+y+' L'+u+' '+v;
}
let steps=[],pos=0,playing=false,start=0;
function build(){
 const tun=$('mode').selectedIndex===2,sys=$('mode').selectedIndex===1;
 const route=$('routeMode').value,proto=$('protocol').value;
 $('protocol').disabled=route!=='PROXY';
 const names=['浏览器',tun?'TUN 虚拟网卡':sys?'系统代理设置':'手动代理入口','本地内核','域名规则','远程节点','目标网站','拒绝连接','物理网卡直连'];
 $('stations').innerHTML=names.map((n,i)=>{
  const [x,y]=coords[i];
  return svg('g',{class:'node',id:'s'+i,tabindex:0,role:'button','aria-label':n},box(x-68,y-25,136,50,'none')+label(x,y+5,n));
 }).join('');
 steps=[[0,1,'应用选择入口',tun?'应用先解析网站域名，再向目标 IP 发包。符合虚拟路由的 IP 包进入 TUN。下方 DNS 实验展示如何保留域名。':sys?'支持系统代理的浏览器读取当前用户的代理设置，再连接本地端口。图中“系统代理设置”表示配置选择，系统设置自身不转发字节。':'浏览器按手动设置连接 127.0.0.1:8765。这里只建立本机 TCP 连接，尚未访问网站。'],
 [1,2,'取出目标',tun?'用户态协议栈处理三层包，恢复连接信息。若命中 Fake-IP 映射，就能找回 store.example.org。':'浏览器发送 CONNECT store.example.org:443 HTTP/1.1。本地混合端口识别入口协议，提取主机名与端口。'],
 [2,3,'从上向下匹配','先检查用户规则，再检查默认 MATCH。本例假设已经得到 '+route+'。订阅地址不会参与这次匹配。'],
 [3,2,'选择出口',route==='PROXY'?'PROXY 指向启动时选中的节点。配置里只引用内部编号，显示名称可以重复。':route==='DIRECT'?'DIRECT 由本机拨号。不会再建立到订阅节点的连接。':'BLOCK 在规则阶段终止，无须远程拨号。']];
 if(route==='BLOCK'){
  steps.push([2,6,'拒绝本次连接','内核执行 REJECT。应用可能看到断开或代理错误，具体取决于入口协议。图中的虚线是可能的路径，本次没有到达节点或网站。']);
 }else{
  const proxy=route==='PROXY',via=proxy?4:7;
  const handshake=['本机连接 HTTP 代理，发送 CONNECT store.example.org:443，等待代理确认。此例没有给外层连接添加 TLS。','本机连接 SOCKS5 服务，协商认证，再发出 CONNECT 命令。请求可携带域名或 IP。SOCKS5 本身不提供加密。','本机先与节点建立外层 TLS 并验证节点证书，再在加密通道内发送协议认证和目的地址。'][$('protocol').selectedIndex];
  steps.push([2,via,proxy?'拨号到节点 · '+proto:'选择物理出口',proxy?handshake:'本机解析目标域名，并通过物理接口发起连接。TUN 模式下要避免再次被虚拟路由捕获。'],
  [via,5,'建立目标 TCP',proxy?'假设出口收到的是域名，节点先解析网站地址，再向网站发起 TCP 握手。若传入数值 IP，则不需要这次域名解析。':'本机向目标地址发起 TCP 握手。网站通常看到本地网络的公网出口。'],
  [5,via,'回传建连结果','简化为握手完成后的返回路径。此刻还没有发送 GET /cart，也没有收到网站的 HTTP 状态。'],
  [via,2,'隧道就绪',proxy?'节点协议将可用的字节流交给本地出口。HTTP 代理会返回 2xx，其他协议的应答过程可能不同。':'系统套接字已就绪，内核可以开始中继。'],
  [2,1,'通知入口',tun?'虚拟网卡路径使用 TCP 状态与数据包来衔接应用，没有 HTTP CONNECT 应答。':'本地 HTTP 入口返回 200 Connection Established。这个 200 属于代理。'],
  [1,0,'应用准备握手','浏览器取得可用字节流。下两步把端到端 TLS 多次往返压缩为示意。'],
  [0,1,'发起网站 TLS','浏览器发出 ClientHello。网站证书由浏览器验证。节点外层 TLS 与网站 TLS 使用不同的端点。'],
  [1,2,'网站握手完成后发送请求','浏览器在网站 TLS 内发送 GET /cart。这里省略了反向握手包。普通代理看到加密记录和长度，不能直接读取路径。'],
  [2,via,'向出口写入',proxy?'本地内核根据节点协议封装字节并写入套接字。下游堵塞时，缓冲和背压会限制上游读取速度。':'内核直接向网站套接字写入 TLS 数据。'],
  [via,5,'网站收到请求','网站终止内层 TLS，读取路径、请求头和正文，再生成响应。'],
  [5,via,'响应返回','网站把响应加密为 TLS 记录。传输层可以将一条记录拆成多个包，图中的圆点只表示流向。'],
  [via,2,'出口回送',proxy?'节点从网站套接字读取响应，按节点协议回送。回程与上传可以并行。':'响应从物理网络返回本地内核。'],
  [2,1,'交还应用',tun?'用户态协议栈生成返回方向的数据包，写回 TUN。系统将它们交给对应套接字。':'内核把响应写回浏览器与本地端口之间的连接。'],
  [1,0,'浏览器解密并渲染','浏览器校验并解密网站 TLS 记录，解析响应。后续请求可能复用连接，因此不一定重新经历全部阶段。']);
 }
 $('seek').max=steps.length-1;
 names.forEach((_,i)=>{
  const jump=()=>{const k=steps.findIndex(s=>s[1]===i||s[0]===i);if(k>=0)show(k,false)};
  $('s'+i).onclick=jump;
  $('s'+i).onkeydown=e=>{if(e.key==='Enter')jump()};
 });
 show(0,false);
}
function show(index,play){
 pos=Math.max(0,Math.min(index,steps.length-1));
 playing=play;start=performance.now();
 const [a,b,title,desc]=steps[pos];
 $('scene').classList.toggle('paused',!playing);
 $('play').textContent=playing?'暂停':pos===steps.length-1?'重播':'播放';
 $('step').textContent=(pos+1)+' / '+steps.length+'　'+title;
 $('explain').textContent=desc;
 $('seek').value=pos;
 const color=b===6?'deny':a>b?'return':'';
 $('links').innerHTML=edges.map(([i,j])=>svg('path',{d:path(i,j),class:'path'})).join('')+
 svg('path',{d:path(a,b),class:'path flow '+color,id:'activePath'});
 coords.forEach((_,i)=>$('s'+i).classList.toggle('on',i===a||i===b));
 $('packet').setAttribute('fill',b===6?'var(--orange)':a>b?'var(--blue)':'var(--sea)');
 move(.5);
}
function move(t){
 const p=$('activePath'),point=p.getPointAtLength(p.getTotalLength()*t);
 $('packet').setAttribute('cx',point.x);$('packet').setAttribute('cy',point.y);
}
function tick(now){
 if(playing){
  const t=Math.max(0,(now-start)*Number($('rate').value)/3200);
  move((t*2)%1);
  if(t>=1)show(Math.min(pos+1,steps.length-1),pos<steps.length-1);
 }
 requestAnimationFrame(tick);
}
$('play').onclick=()=>show(!playing&&pos===steps.length-1?0:pos,!playing);
$('prev').onclick=()=>show(pos-1,false);
$('next').onclick=()=>show(pos+1,false);
$('reset').onclick=()=>show(0,false);
$('seek').oninput=e=>show(Number(e.target.value),false);
for(const id of ['mode','routeMode','protocol'])$(id).onchange=build;
$('map').setAttribute('tabindex',0);
$('map').onkeydown=e=>{const act={'ArrowLeft':'prev','ArrowRight':'next',' ':'play'}[e.key];if(act){e.preventDefault();$(act).click()}};

build();requestAnimationFrame(tick);

const layers=[['节点 TLS','本机内核 ↔ 节点。保护去往节点的链路。节点解开后可以处理代理目标，但网站 TLS 仍未解密。'],['代理协议','内核和节点协商认证与目标地址。并非每个数据包都包含完整的目标字段，连接建立后可以连续转发。'],['网站 TLS','浏览器 ↔ 网站。即使节点终止了外层 TLS，内层记录仍由网站和浏览器解密。'],['GET /cart','网站应用层读取请求路径。图示为逻辑封装，TCP 分段边界与上层消息并不一一对应。']];
function layer(k){
 $('layers').innerHTML=layers.map(([name],i)=>svg('g',{id:'l'+i,tabindex:0,role:'button',style:'cursor:pointer'},box(10+i*160,8+i*18,800-i*175,164-i*36,i===k?'var(--sea)':'var(--bg)',{stroke:'var(--line)'})+label(88+i*160,95,name,{style:i===k?'fill:var(--paper)':''}))).join('');
 $('layerInfo').textContent=layers[k].join('　·　');
 layers.forEach((_,i)=>{$('l'+i).onclick=()=>layer(i);$('l'+i).onkeydown=e=>{if(e.key==='Enter')layer(i)}});
}
layer(0);
function dns(){
 const miss=$('miss').checked;
 const items=['域名查询',miss?'203.0.113.9':'198.18.0.17',miss?'仅有目标 IP':'恢复原始域名',miss?'默认 DIRECT':'规则 PROXY'];
 $('dns').innerHTML=svg('path',{d:'M95 72 H725',class:'path flow'})+items.map((t,i)=>box(8+208*i,42,176,60,'var(--bg)',{stroke:'var(--line)'})+label(96+208*i,78,t)).join('')+svg('circle',{r:6,fill:'var(--sea)'},svg('animateMotion',{path:'M95 72 H725',dur:'4s',repeatCount:'indefinite'}));
 $('dnsInfo').textContent='示例规则为 PROXY store.example.org，默认 DIRECT。'+(miss?'假设没有嗅探或其他映射，真实 IP 不会匹配域名规则，本次走默认直连。':'内核从占位 IP 找回域名，命中规则并交给远程节点。');
}
$('miss').onchange=$('walk').onclick=dns;dns();
function chart(){
 const a=Number($('a').value),b=Number($('b').value),reuse=$('reuse').checked;
 $('av').textContent=a+' ms';$('bv').textContent=b+' ms';
 const values=[reuse?0:a,reuse?0:a+15+b,reuse?0:a+b,a+b+40];
 const total=values.reduce((x,y)=>x+y);
 let x=170;
 $('timeline').innerHTML=values.map((v,i)=>{
  const y=i*54+16,w=v*555/total;
  const row=label(8,y+20,['本机到节点 TCP','CONNECT 与拨号','网站 TLS','请求与首字节'][i],{'text-anchor':'start'})+box(170,y,555,28,'var(--bg)')+box(x,y,w,28,i%2?'var(--sea)':'var(--blue)')+label(778,y+20,v+' ms');
  x+=w;return row;
 }).join('');
 $('time').textContent='估算 TTFB　'+total+' ms';
 $('formula').textContent=reuse?'A + B + 40 = '+total+' ms':'A + (A + 15 + B) + (A + B) + (A + B + 40) = 4A + 3B + 55 = '+total+' ms';
}
for(const id of ['a','b','reuse'])$(id).oninput=chart;chart();

function followMap(useLocal){
 const line=useLocal?'M90 85 L300 35 L520 85 H730':'M90 85 H730';
 const points=[[90,85,'应用'],[300,35,'工作台 :8765'],[520,85,'原代理 :7890'],[730,85,'目标站点']];
 $('followMap').innerHTML=svg('path',{d:line,class:'path flow'})+points.map(([x,y,t],i)=>box(x-76,y-23,152,46,'var(--bg)',{stroke:i===1&&useLocal?'var(--sea)':'var(--line)'})+label(x,y+5,t)).join('')+svg('circle',{r:5,fill:'var(--sea)'},svg('animateMotion',{path:line,dur:'4s',repeatCount:'indefinite'}));
 $('followText').textContent=useLocal?'现在工作台能统计该连接。最终出口仍由原代理决定，停止原代理会影响这条链路。':'应用直接使用原代理，工作台统计为零是正常现象。系统设置不会被改成 8765。';
}
$('oldPath').onclick=()=>followMap(false);
$('newPath').onclick=()=>followMap(true);
followMap(false);
