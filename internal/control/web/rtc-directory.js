"use strict";
// Presence reports the browser checking in, not a WireGuard handshake.
const directory = document.getElementById("rtc-directory");
if (directory) {
    const incoming = document.getElementById("rtc-incoming");
    let last = null;
    let busy = false;
    const displayInvitations = (items) => {
        if (!incoming || !Array.isArray(items)) return;
        const key = JSON.stringify(items.slice().sort((a, b) => a.ID.localeCompare(b.ID)));
        if (last === key) return;
        last = key;
        incoming.replaceChildren();
        for (const item of items) {
            if (!/^[A-Za-z0-9_-]{43}$/.test(item.ID)) continue;
            const row = document.createElement("div");
            row.className = "rtc-incoming";
            const label = document.createElement("p");
            const sender = document.createElement("strong");
            sender.textContent = item.Sender;
            label.append(sender, " · " + (item.Mode === "voice" ? "Incoming voice call" : item.Mode === "video" ? "Incoming video call" : "Live chat invitation"));
            const link = document.createElement("a");
            link.className = "button";
            link.href = "/rtc/" + item.ID;
            link.textContent = item.Mode === "voice" || item.Mode === "video" ? "View invitation" : "Open chat";
            const decline = document.createElement("form");
            decline.method = "post";
            decline.action = "/rtc-devices/decline";
            for (const [name, value] of Object.entries({csrf: directory.dataset.csrf, device: directory.dataset.device, room_id: item.ID})) {
                const field = document.createElement("input");
                field.type = "hidden";
                field.name = name;
                field.value = value;
                decline.append(field);
            }
            const button = document.createElement("button");
            button.className = "quiet";
            button.textContent = "Decline";
            decline.append(button);
            row.append(label, link, decline);
            incoming.append(row);
        }
    };
    const checkIn = async () => {
        if (document.hidden || busy) return;
        busy = true;
        const body = new URLSearchParams({
            csrf: directory.dataset.csrf,
            device: directory.dataset.device,
            heartbeat: "1"
        });
        const status = document.getElementById("rtc-updates");
        try {
            const response = await fetch("/rtc-devices/check-in", {method: "POST", body, credentials: "same-origin"});
            if (response.status === 401) {
                window.location.assign("/login?request=tunnelbun-rtc");
                return;
            }
            if (!response.ok) {
                status.textContent = "Unable to check for incoming calls. Refresh or sign in again.";
                return;
            }
            const counts = await response.json();
            displayInvitations(counts.Incoming);
            status.textContent = counts.Unread + " unread message(s), " + counts.Invitations + " waiting invitation(s). Refresh to read new messages.";
        } catch (_) {
            status.textContent = "Connection interrupted. Retrying…";
        } finally {
            busy = false;
        }
    };
    checkIn();
    window.setInterval(checkIn, 5000);
    document.addEventListener("visibilitychange", checkIn);
}
