const get=id=>document.getElementById(id);
function ipv4(s){
 const p=s.split(".");
 if(p.length!==4||p.some(x=>!/^(0|[1-9][0-9]{0,2})$/.test(x)||+x>255))return null;
 return p.reduce((a,x)=>a*256+Number(x),0);
}
function hostname(raw){
 const v=raw.trim();
 if(!v||/\s/.test(v))throw Error("请检查地址");
 const u=new URL(v.includes("://")?v:"https://"+v);
 const h=u.hostname.toLowerCase().replace(/\.$/,"");
 if(!/^https?:$/.test(u.protocol)||u.username||u.password||h.length>253||
 h.split(".").some(p=>!(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p))))throw Error("请输入域名或 IPv4 地址");
 return h;
}
function match(raw,text,defaultAction){
 const target=hostname(raw);
 let result="";
 text.split(/\r?\n/).forEach((s,i)=>{
  s=s.trim();if(!s||s.startsWith("#"))return;
  const fields=s.split(/\s+/),act=fields[0].toUpperCase(),v=fields[1];
  if(fields.length!==2||!["BLOCK","DIRECT","PROXY"].includes(act))throw Error("第 "+(i+1)+" 行格式错误");
  let ok;
  if(v.includes("/")&&!v.includes("://")){
   const [ip,mask,...rest]=v.split("/"),a=ipv4(ip),b=ipv4(target);
   if(rest.length||a===null||!/^\d{1,2}$/.test(mask)||+mask>32)throw Error("第 "+(i+1)+" 行的 IPv4 网段无效");
   const unit=2**(32-Number(mask));
   ok=b!==null&&Math.floor(a/unit)===Math.floor(b/unit);
  }else{
   const h=hostname(v.replace(/^(=|\*\.)/,""));
   ok=h===target||(!v.startsWith("=")&&ipv4(h)===null&&target.endsWith("."+h));
  }
  if(ok&&!result)result="第 "+(i+1)+" 行 · "+act;
 });
 return target+" → "+(result||"默认 · "+defaultAction);
}
function check(act){
 try{
  if(act)get("rules").value=act+" "+hostname(get("host").value)+"\n"+get("rules").value;
  get("result").textContent=match(get("host").value,get("rules").value,get("fallback").value);
 }catch(e){get("result").textContent=e.message}
}
get("check").onclick=()=>check();
document.querySelectorAll("[data-act]").forEach(btn=>btn.onclick=()=>check(btn.dataset.act));
for(const id of ["host","rules","fallback"])get(id).oninput=()=>check();
get("copy").onclick=async()=>{
 try{await navigator.clipboard.writeText(get("rules").value);get("hint").textContent="已复制，可粘贴到桌面工作台。"}
 catch{get("rules").focus();get("rules").select();get("hint").textContent="已选中，请长按并复制。"}
};
check();
