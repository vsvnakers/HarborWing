"use strict";
window.browserPanel=(()=>{
 const key="harbor-session";
 const token=location.hash.slice(1)||sessionStorage.getItem(key);
 if(location.hash){
   window.history.replaceState(null,"","/");
   sessionStorage.setItem(key,token);
 }
 let since=0,listener,stopped=false,queue=Promise.resolve(),timer,offline=false;
 const emit=data=>listener({data});
 function end(reason){
   stopped=true;
   clearTimeout(timer);
   sessionStorage.removeItem(key);
   const panel=document.createElement("article");
   panel.style.cssText="grid-column:1/-1;margin:auto;max-width:480px";
   const heading=document.createElement("h2");
   heading.textContent="HarborWing";
   const note=document.createElement("p");
   note.textContent=reason;
   panel.append(heading,note);
   for(const el of document.body.children)el.hidden=true;
   document.body.append(panel);
 }
 async function request(command){
   if(stopped)return;
   clearTimeout(timer);
   if(!token)return end("请双击 HarborWing-Web.exe，或从桌面设置打开浏览器控制台。");
   const controller=new AbortController();
   const timeout=setTimeout(()=>controller.abort(),65000);
   try{
     const response=await fetch("/api",{method:"POST",signal:controller.signal,credentials:"omit",redirect:"error",
       headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json"},
       body:JSON.stringify({...command,since})});
     if(response.status===403)return end("会话已过期，请重新打开网页控制台。");
     if(!response.ok)throw Error();
     const packet=await response.json();
     if(packet.quit)return end("已请求退出后台服务。重新启动后可继续管理。");
     if(offline){offline=false;document.getElementById("offline").hidden=true}
     for(const msg of packet.events)emit(msg);
     since=packet.serial;
   }catch{
     offline=true;
     document.getElementById("offline").hidden=false;
   }finally{clearTimeout(timeout)}
   timer=setTimeout(()=>enqueue({cmd:"poll"}),offline?3000:1000);
 }
 function enqueue(command){queue=queue.then(()=>request(command))}
 return {
   addEventListener(_,fn){listener=fn},
   postMessage(text){
     if(text==="ready")enqueue({cmd:"poll"});
     else if(text.startsWith("{"))enqueue(JSON.parse(text));
   }
 };
})();
