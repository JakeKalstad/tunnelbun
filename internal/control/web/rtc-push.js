"use strict";
const panel = document.getElementById("rtc-push");
if (panel) {
    const status = document.getElementById("push-status");
    const enable = document.getElementById("push-enable");
    const disable = document.getElementById("push-disable");
    let registration;
    const supported = window.isSecureContext && "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
    const setStatus = (text) => { status.textContent = text; };
    const keyBytes = (key) => Uint8Array.from(atob(key.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(key.length / 4) * 4, "=")), c => c.charCodeAt(0));
    const api = async (action, sub) => {
        const s = sub.toJSON();
        const response = await fetch("/rtc-push", {
            method:"POST", credentials:"same-origin", headers:{"Content-Type":"application/json"},
            body:JSON.stringify({CSRF:panel.dataset.csrf,Device:panel.dataset.device,Action:action,Subscription:{endpoint:s.endpoint,keys:s.keys}})
        });
        if (response.status === 401) {
            window.location.assign("/login?request=tunnelbun-rtc");
            throw new Error("Sign-in required");
        }
        if (!response.ok) throw new Error("Registration rejected (" + response.status + ")");
        return response.json();
    };
    if (!supported) {
        setStatus("Push is unavailable here. Use a supported HTTPS browser; on iPhone, add Tunnelbun to the Home Screen first.");
    } else {
        (async () => {
            try {
                registration = await navigator.serviceWorker.register("/rtc-push-sw.js", {scope:"/rtc"});
                // Wait for activation without requiring a controlled document.
                if (!registration.active) {
                    const worker = registration.installing || registration.waiting;
                    if (worker) await new Promise((resolve, reject) => {
                        worker.addEventListener("statechange", () => {
                            if (worker.state === "activated") resolve();
                            if (worker.state === "redundant") reject(new Error("Worker could not activate"));
                        });
                        if (worker.state === "activated") resolve();
                    });
                }
                enable.disabled = false;
                const sub = await registration.pushManager.getSubscription();
                if (sub) {
                    disable.disabled = false;
                    const result = await api("status",sub);
                    setStatus(result.Enabled ? "Notifications enabled for this device." : "Browser subscribed, but not linked to this device. Enable to link it.");
                } else setStatus("Notifications are off.");
            } catch (_) { setStatus("Push setup could not be initialized. Check trusted HTTPS and browser permissions."); }
        })();
        enable.addEventListener("click", async () => {
            enable.disabled = true;
            try {
                if (await Notification.requestPermission() !== "granted") throw new Error("Permission not granted");
                let sub = await registration.pushManager.getSubscription();
                if (sub && sub.options.applicationServerKey) {
                    const old = new Uint8Array(sub.options.applicationServerKey);
                    const current = keyBytes(panel.dataset.key);
                    if (old.length !== current.length || old.some((v,i) => v !== current[i])) {
                        await sub.unsubscribe(); sub = null;
                    }
                }
                if (!sub) sub = await registration.pushManager.subscribe({userVisibleOnly:true, applicationServerKey:keyBytes(panel.dataset.key)});
                await api("enable",sub);
                disable.disabled = false;
                setStatus("Notifications enabled for this device.");
            } catch (e) { setStatus("Could not enable notifications: " + e.message); }
            finally { enable.disabled = false; }
        });
        disable.addEventListener("click", async () => {
            disable.disabled = true;
            try {
                const sub = await registration.pushManager.getSubscription();
                if (sub) {
                    await api("disable",sub);
                    await sub.unsubscribe();
                }
                setStatus("Notifications disabled for this browser.");
            } catch (_) { setStatus("Could not fully disable notifications. Retry or revoke notification permission in browser settings."); disable.disabled = false; }
        });
    }
}
