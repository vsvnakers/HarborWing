process.chdir(require('node:path').resolve(__dirname,'../docs'));
/* Offline model tests. The DOM stub checks transitions, not browser rendering. */
const fs=require('node:fs'),assert=require('node:assert/strict'),vm=require('node:vm');
const html=fs.readFileSync('index.html','utf8');
const elements={};
function stub(id){
 const obj={id,attributes:{},value:'',selectedIndex:0,checked:false,
   classList:{toggle(){}},setAttribute(key,val){this.attributes[key]=val},
   getAttribute(key){return this.attributes[key]},
   getTotalLength(){return 1},getPointAtLength(t){return {x:t,y:t}},
   click(){if(this.onclick)this.onclick();else{this.checked=!this.checked;this.oninput?.();this.onchange?.()}},
   set innerHTML(v){this.markup=v;for(const m of v.matchAll(/id="([^"]+)"/g))stub(m[1])}
 };
 elements[id]=obj;return obj;
}
for(const m of html.matchAll(/id="([^"]+)"/g))stub(m[1]);
for(const [key,v] of Object.entries({a:35,b:65,rate:1}))elements[key].value=v;
const context={document:{getElementById:id=>elements[id],body:stub('body')},performance,requestAnimationFrame(){},assert};
vm.runInNewContext(fs.readFileSync('lab.js','utf8')+`
for(let mode=0;mode<3;mode++)for(let route of ['PROXY','DIRECT','BLOCK'])for(let protocol=0;protocol<3;protocol++){
 $('mode').selectedIndex=mode;$('routeMode').value=route;$('protocol').selectedIndex=protocol;build();
 assert.equal(steps.some(s=>s[1]===4),route==='PROXY');
 assert.equal(steps.some(s=>s[1]===5),route!=='BLOCK');
 for(let i=0;i<steps.length;i++){
   show(i,false);assert.ok($('explain').textContent);
   assert.ok(!/NaN|undefined/.test($('links').markup));
 }
 $('reset').click();$('play').click();tick(start+3300);assert.equal(pos,1);
 $('play').click();assert.equal(playing,false);$('next').click();$('prev').click();assert.equal(pos,1);
}
$('newPath').click();assert.match($('followText').textContent,/统计该连接/);
$('oldPath').click();assert.match($('followText').textContent,/统计为零/);
assert.match($('time').textContent,/390/);
$('reuse').click();assert.match($('time').textContent,/140/);
$('miss').click();assert.match($('dnsInfo').textContent,/真实 IP/);
for(let k=0;k<4;k++){layer(k);assert.ok($('layerInfo').textContent)}
`,context);
console.log('PASS: 27 combinations, step controls, playback, DNS, layers, latency');
