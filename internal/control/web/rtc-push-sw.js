"use strict";
// Only a generic signal is accepted. Never cache or fetch private content in
// the background and never follow a URL supplied by a push provider.
self.addEventListener("push", event => {
    event.waitUntil(self.registration.showNotification("Tunnelbun", {
        body: "New device activity. Open Tunnelbun to check your inbox or calls.",
        icon: "/brand/bun-192.png",
        tag: "tunnelbun-activity",
        renotify: false
    }));
});
self.addEventListener("notificationclick", event => {
    event.notification.close();
    event.waitUntil((async () => {
        const windows = await self.clients.matchAll({type: "window", includeUncontrolled: true});
        for (const client of windows) {
            const url = new URL(client.url);
            if (url.origin === self.location.origin && url.pathname === "/rtc") {
                await client.focus();
                return;
            }
        }
        await self.clients.openWindow("/rtc");
    })());
});
