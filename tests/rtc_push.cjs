const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const handlers = {};
const shown = [];
const opened = [];
const self = {
    location: {origin:"https://tunnelbun.local:8443"},
    registration: {showNotification: async (title,options) => shown.push({title, options})},
    clients: {matchAll: async () => [], openWindow: async p => opened.push(p)},
    addEventListener: (name,fn) => handlers[name]=fn
};
vm.runInNewContext(fs.readFileSync("internal/control/web/rtc-push-sw.js","utf8"),{self,URL});
(async () => {
    let pending;
    handlers.push({data:{text:()=>"private payload https://bad.example"},waitUntil:p=>pending=p});
    await pending;
    assert.equal(shown.length,1);
    assert.equal(shown[0].title,"Tunnelbun");
    assert(!shown[0].options.body.includes("private payload"));
    handlers.notificationclick({notification:{close:()=>{}},waitUntil:p=>pending=p});
    await pending;
    assert.equal(opened[0],"/rtc");
    console.log("Generic background notification and safe click handling passed");
})().catch(e=>{console.error(e);process.exitCode=1});
