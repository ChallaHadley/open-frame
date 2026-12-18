'use strict';
const el=id=>document.getElementById(id);
const from64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const utf=s=>new TextEncoder().encode(s);
const decrypt=async(key,file,kind)=>JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt(
 {name:'AES-GCM',iv:from64(file.iv),additionalData:utf('openframe-v1/'+kind)},key,from64(file.data))));
async function derive(pass,salt){
 const pk=await crypto.subtle.importKey('raw',utf(pass),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',iterations:600000,salt:from64(salt)},pk,{name:'AES-GCM',length:256},false,['decrypt']);
}
async function read(name){
 const res=await fetch(name,{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'});
 if(!res.ok)throw Error('Unavailable');
 return res.json();
}
let active=null, timer, lastActive=Date.now(),frame;
function lock(){
 active=null;clearInterval(timer);frame?.remove();frame=null;el('inside').hidden=true;el('gate').hidden=false;
 el('pass').value='';el('msg').textContent='';el('state').textContent='Private session';
}
function expired(){return Date.now()-lastActive>15*60*1000}
async function refresh(){
 if(!active)return;
 if(expired())return lock();
 const session=active;
 try{
  const snapshot=await decrypt(session,await read('metrics.json'),'metrics');
  if(session!==active)return;
  frame.contentWindow.postMessage({type:'snapshot',snapshot},'*');
  el('state').textContent='Private session';
 }catch{if(session===active)el('state').textContent='Could not reload · last saved data';}
}
window.addEventListener('message',e=>{
 if(!frame||e.source!==frame.contentWindow)return;
 if(e.data==='touch')lastActive=Date.now();
 if(e.data==='reload'){lastActive=Date.now();refresh()}
});
el('lock').onclick=lock;
window.addEventListener('pagehide',lock);
document.addEventListener('visibilitychange',()=>{if(active&&!document.hidden)refresh()});
el('unlock').onsubmit=async e=>{
 e.preventDefault();if(window!==window.top||!crypto.subtle){el('msg').textContent='Open the HTTPS page directly in Safari.';return}
 el('go').disabled=true;el('msg').textContent='Unlocking…';
 try{
  const [app,data]=await Promise.all([read('studio.json'),read('metrics.json')]);
  const key=await derive(el('pass').value,app.salt);
  const [bundle,snapshot]=await Promise.all([decrypt(key,app,'studio'),decrypt(key,data,'metrics')]);
  el('pass').value='';lastActive=Date.now();active=key;
  frame=document.createElement('iframe');frame.title='Open Frame analytics';
  frame.setAttribute('sandbox','allow-scripts allow-downloads allow-popups allow-popups-to-escape-sandbox');
  frame.srcdoc=bundle.html.replace('/*DATA*/',()=>JSON.stringify(snapshot).replaceAll('<','\\u003c'));
  el('inside').append(frame);el('gate').hidden=true;el('inside').hidden=false;
  timer=setInterval(refresh,60000);
 }catch(err){
  el('msg').textContent=err.name==='OperationError'?'Could not unlock. Check your password.':'Unable to load the encrypted files. Try again shortly.';
  el('pass').select();
 }finally{el('go').disabled=false}
};
