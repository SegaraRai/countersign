// Shows Web Push notifications and keeps the subscription alive.
// A classic worker on purpose: its fetches carry same-origin cookies.

const FALLBACK = {
  title: "Countersign",
  body: "Open Countersign to review.",
  url: "/",
  tag: "countersign",
};

self.addEventListener("install", () => {
  void self.skipWaiting();
});
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {
  let data = { ...FALLBACK };
  if (event.data) {
    try {
      const parsed = event.data.json();
      if (parsed && typeof parsed === "object") {
        data = { ...data, ...parsed };
      }
    } catch {
      const text = event.data.text();
      if (text) {
        data.body = text;
      }
    }
  }
  event.waitUntil(
    self.registration.showNotification(data.title || FALLBACK.title, {
      body: data.body || "",
      tag: data.tag,
      renotify: !!data.tag,
      icon: "/icon.svg",
      badge: "/icon.svg",
      timestamp: typeof data.timestamp === "number" ? data.timestamp : undefined,
      requireInteraction: !!data.requireInteraction,
      data: { url: data.url || "/" },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || "/";
  const url = new URL(target, self.location.origin).href;
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      for (const w of windows) {
        if (new URL(w.url).origin === self.location.origin) {
          await w.focus();
          // Let the page reload its data and go there: focusing a tab that
          // already shows the URL would keep what it showed before.
          w.postMessage({ type: "open", url });
          return;
        }
      }
      await self.clients.openWindow(url);
    })(),
  );
});

// Browsers may rotate subscriptions; register the new one in place of the old.
self.addEventListener("pushsubscriptionchange", (event) => {
  event.waitUntil(
    (async () => {
      const old = event.oldSubscription;
      const sub =
        event.newSubscription ??
        (await self.registration.pushManager.subscribe(
          old ? old.options : { userVisibleOnly: true },
        ));
      await fetch("/devices/renew", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          subscription: sub.toJSON(),
          old_endpoint: old ? old.endpoint : undefined,
        }),
      });
    })(),
  );
});
