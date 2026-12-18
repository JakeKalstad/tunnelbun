// Mock browser regression: a denied media request must not consume a room slot.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
(async () => {
  const elements = new Map();
  const el = id => {if (!elements.has(id)) elements.set(id, {checked:false, disabled:false, textContent:'',srcObject:null}); return elements.get(id);};
  let calls = 0;
  const document = {querySelector:()=>({dataset:{room:'room',csrf:'csrf'}}),getElementById:el};
  class PC {constructor(){this.connectionState='new';} close(){}}
  const context = {document,window:{isSecureContext:true,RTCPeerConnection:PC,addEventListener(){}},RTCPeerConnection:PC,navigator:{mediaDevices:{getUserMedia:async()=>{throw Object.assign(new Error('Permission denied'),{name:'NotAllowedError'});}}},fetch:async()=>{calls++;return {ok:false,status:401,text:async()=> 'Your sign-in session is missing or expired.'};},clearTimeout(){},setTimeout(){}};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../internal/control/web/rtc-client.js'),'utf8'),context);
  el('rtc-audio').checked=true;
  await el('rtc-join').onclick();
  assert.equal(calls,0);assert.equal(el('rtc-audio').checked,false);assert.equal(el('rtc-join').disabled,false);assert.match(el('rtc-status').textContent,/Permission denied for microphone.*text only/);
  await el('rtc-join').onclick();
  assert.equal(calls,1);assert.match(el('rtc-status').textContent,/Signaling \(401\)/);assert.equal(el('rtc-join').disabled,false);
  console.log('Media permission and signaling recovery passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
