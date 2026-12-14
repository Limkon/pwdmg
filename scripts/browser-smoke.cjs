'use strict';
const http=require('node:http'),path=require('node:path'),assert=require('node:assert/strict');
// Optional real-Chromium DOM smoke test. Install puppeteer-core separately and
// set CHROMIUM_BIN to an existing Chromium executable; no extension API is real.
const puppeteer=require('puppeteer-core');
const executablePath=process.env.CHROMIUM_BIN;
if (!executablePath) throw new Error('Set CHROMIUM_BIN to an existing Chromium executable');
(async()=>{
 const server=http.createServer((_req,res)=>{res.writeHead(200,{'content-type':'text/html'});res.end('<!doctype html><html><body><form id="login"><input name="username" autocomplete="username"><input name="password" type="password" autocomplete="current-password"><button type="submit">登录</button></form><script>document.querySelector("form").addEventListener("submit",e=>e.preventDefault())</script></body></html>');});
 await new Promise(r=>server.listen(0,'127.0.0.1',r)); let browser;
 try {
  browser=await puppeteer.launch({executablePath,args:['--no-sandbox','--disable-setuid-sandbox'],headless:'shell'});
  const page=await browser.newPage(); await page.goto('http://127.0.0.1:'+server.address().port+'/login');
  await page.evaluate(()=>{window.__calls=[];window.__locked=false;window.__listeners=[];window.chrome={runtime:{id:'pwdmg-smoke',onMessage:{addListener:f=>window.__listeners.push(f)},sendMessage:async m=>{window.__calls.push(m);if(m.type==='content:getState')return {ok:true,configured:true,locked:window.__locked,settings:{autoSave:true,autoPrompt:true,autoOpenPanel:false,autoFillSingle:false,confirmPasswordChange:true},entries:window.__locked?[]:[{id:'e1',host:'127.0.0.1',username:'alice',password:'saved-pass'}]};if(m.type==='site:memory')return {ok:true,memory:null};if(m.type==='credential:pending')return {ok:true,pending:null};return {ok:true,saved:true,action:'created',entry:{id:'new',host:'127.0.0.1',username:m.username}}}},storage:{onChanged:{addListener:()=>{}}}}});
  for(const f of ['src/shared/api.js','src/shared/util.js','src/content/content.js'])await page.addScriptTag({path:path.resolve(f)});
  await page.waitForFunction(()=>window.__calls.some(x=>x.type==='content:getState'));
  await page.type('input[name=username]','alice'); await page.type('input[name=password]','test-pass');
  await page.evaluate(()=>document.querySelector('form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true})));
  await new Promise(r=>setTimeout(r,200)); assert.equal(await page.evaluate(()=>window.__calls.filter(x=>x.type==='credential:capture').length),0,'synthetic submit must not capture');
  await page.click('button[type=submit]'); await page.waitForFunction(()=>window.__calls.some(x=>x.type==='credential:capture'));
  const capture=await page.evaluate(()=>window.__calls.find(x=>x.type==='credential:capture'));assert.equal(capture.password,'test-pass');
  const before=await page.evaluate(()=>window.__calls.filter(x=>x.type==='credential:capture').length);
  await page.evaluate(()=>{window.__locked=true;window.__listeners.forEach(f=>f({type:'content:rescan'}, {},()=>{}));});
  await page.waitForFunction(()=>window.__calls.filter(x=>x.type==='content:getState').length>=2);await new Promise(r=>setTimeout(r,150));
  const result=await page.evaluate(()=>new Promise(resolve=>window.__listeners.forEach(f=>f({type:'content:fill',entry:{id:'e1'}},{},resolve))));
  assert.equal(result.ok,false);assert.match(result.error,/锁定/);assert.equal(await page.evaluate(()=>window.__calls.filter(x=>x.type==='credential:capture').length),before);
  console.log('PASS Chromium '+await browser.version()+': real trusted click captures; synthetic submit rejected; locked fill rejected (mocked extension API).');
 } finally {if(browser)await browser.close();await new Promise(r=>server.close(r));}
})().catch(e=>{console.error(e);process.exit(1)});
