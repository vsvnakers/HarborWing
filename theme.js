(()=>{
 const picker=document.getElementById("theme");
 const media=window.matchMedia("(prefers-color-scheme: dark)");
 try{picker.value=localStorage.getItem("harbor-appearance")||"auto"}catch{}
 function apply(){
  const night=picker.value==="dark"||(picker.value==="auto"&&media.matches);
  document.body.classList.toggle("night",night);
  document.body.classList.toggle("dark",night);
 }
 picker.onchange=()=>{apply();try{localStorage.setItem("harbor-appearance",picker.value)}catch{}};
 if(media.addEventListener)media.addEventListener("change",apply);
 else media.addListener(apply);
 apply();
})();
