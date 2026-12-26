process.chdir(require('node:path').resolve(__dirname,'../docs'));
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const fields={host:{value:"a.example.org"},rules:{value:"BLOCK example.org"},fallback:{value:"DIRECT"},check:{},copy:{},result:{},theme:{value:"auto"}};
const classes={};
const context={URL,assert,document:{getElementById:k=>fields[k],querySelectorAll:()=>[],body:{classList:{toggle:(k,v)=>classes[k]=v}}},
 window:{matchMedia:()=>({matches:true,addEventListener(){}})}};
vm.runInNewContext(fs.readFileSync("mobile.js","utf8"),context);
assert.match(fields.result.textContent,/BLOCK/);
fields.host.value="https://other.test/page";fields.host.oninput();
assert.match(fields.result.textContent,/DIRECT/);
fields.rules.value="BLOCK 10.0.0.0/8";fields.host.value="10.1.2.3";fields.rules.oninput();
assert.match(fields.result.textContent,/BLOCK/);
vm.runInNewContext(fs.readFileSync("theme.js","utf8"),context);
assert.equal(classes.dark,true);fields.theme.value="light";fields.theme.onchange();assert.equal(classes.dark,false);
console.log("PASS: mobile matching, CIDR, system theme, light override");
