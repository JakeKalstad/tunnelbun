const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

class Element {
    constructor(tag) { this.tag = tag; this.children = []; this.dataset = {}; }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
}
const elements = {
    "rtc-directory": new Element("section"),
    "rtc-incoming": new Element("div"),
    "rtc-updates": new Element("p")
};
elements["rtc-directory"].dataset = {device:"my-device", csrf:"csrf-value"};
let callback, result, calls = 0;
const id = "a".repeat(43);
const sender = "<img src=x onerror=alert(1)>";
result = {Unread: 1, Invitations: 1, Incoming: [{ID:id, Sender:sender, Mode:"video"}, {ID:"//evil.invalid", Sender:"bad", Mode:"voice"}]};
const document = {
    hidden:false,
    getElementById:id=>elements[id],
    createElement:tag=>new Element(tag),
    addEventListener:()=>{}
};
vm.runInNewContext(fs.readFileSync("internal/control/web/rtc-directory.js","utf8"), {
    document, URLSearchParams,
    window:{setInterval: fn=>callback=fn},
    fetch: async (url, options) => {
        calls++;
        assert.equal(url, "/rtc-devices/check-in");
        assert.equal(options.body.get("device"), "my-device");
        assert.equal(options.body.get("csrf"), "csrf-value");
        return {ok:true, json:async()=>result};
    }
});
(async () => {
    await new Promise(resolve=>setImmediate(resolve));
    const incoming = elements["rtc-incoming"];
    assert.equal(incoming.children.length,1);
    const [label, link, decline] = incoming.children[0].children;
    assert.equal(label.children[0].textContent,sender);
    assert.equal(link.href,"/rtc/"+id);
    assert.equal(decline.action,"/rtc-devices/decline");
    assert.equal(decline.children.find(el=>el.name==="room_id").value,id);
    result = {Unread:0, Invitations:0, Incoming:[]};
    await callback();
    assert.equal(incoming.children.length,0);
    document.hidden=true;
    await callback();
    assert.equal(calls,2);
    console.log("Incoming RTC invitation, safe rendering and decline controls passed");
})().catch(err=>{console.error(err);process.exitCode=1});
