<script lang="ts">
  import { enhance, type SubmitFunction } from "$app/forms";
  import { style } from "stillwind/svelte";
  import { onMount } from "svelte";

  import Banner from "#lib/components/Banner.svelte";
  import Button from "#lib/components/Button.svelte";
  import Card from "#lib/components/Card.svelte";
  import Field from "#lib/components/Field.svelte";
  import { control } from "#lib/styles.ts";
  import type { Device } from "#lib/types.ts";

  let {
    mine,
    vapidPublicKey,
    endpoint = $bindable(),
  }: {
    /** This browser's device: the server's guess until `endpoint` is known, then the match. */
    mine: Device | undefined;
    vapidPublicKey: string | null;
    /** This browser's push endpoint; `undefined` until checked, `null` when not subscribed. */
    endpoint?: string | null;
  } = $props();

  let mounted = $state(false);
  let supported = $state(false);
  let ios = $state(false);
  let permission = $state<NotificationPermission>("default");
  let busy = $state(false);
  let problem = $state<string | null>(null);
  let placeholder = $state("e.g. MacBook Chrome");

  function defaultName(): string {
    const ua = navigator.userAgent;
    const os = /iPhone|iPad/.test(ua)
      ? "iOS"
      : /Android/.test(ua)
        ? "Android"
        : /Windows/.test(ua)
          ? "Windows"
          : /Mac/.test(ua)
            ? "macOS"
            : /Linux/.test(ua)
              ? "Linux"
              : "Device";
    const browser = /Edg\//.test(ua)
      ? "Edge"
      : /Firefox\//.test(ua)
        ? "Firefox"
        : /Chrome\//.test(ua)
          ? "Chrome"
          : /Safari\//.test(ua)
            ? "Safari"
            : "Browser";
    return `${os} ${browser}`;
  }

  function keyBytes(b64u: string): Uint8Array<ArrayBuffer> {
    const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
    const bin = atob((b64u + pad).replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }

  async function registration(): Promise<ServiceWorkerRegistration> {
    // A classic worker: unlike `type: "module"`, its fetches carry same-origin
    // cookies, which an access proxy in front of countersignd may need.
    const reg = await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;
    return reg;
  }

  onMount(() => {
    mounted = true;
    ios = /iPhone|iPad/.test(navigator.userAgent);
    supported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
    if (!supported) {
      endpoint = null;
      return;
    }
    placeholder = defaultName();
    permission = Notification.permission;
    void navigator.serviceWorker.getRegistration().then(async (reg) => {
      endpoint = (await reg?.pushManager.getSubscription())?.endpoint ?? null;
    });
  });

  const subscribe: SubmitFunction = async ({ formData, cancel }) => {
    problem = null;
    busy = true;
    if (!String(formData.get("name") ?? "").trim()) {
      formData.set("name", placeholder);
    }
    try {
      permission = await Notification.requestPermission();
      if (permission !== "granted") {
        throw new Error("Notification permission was not granted.");
      }
      const reg = await registration();
      const sub =
        (await reg.pushManager.getSubscription()) ??
        (await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: keyBytes(vapidPublicKey!),
        }));
      endpoint = sub.endpoint;
      formData.set("subscription", JSON.stringify(sub.toJSON()));
    } catch (e) {
      problem = e instanceof Error ? e.message : String(e);
      busy = false;
      cancel();
      return;
    }
    return async ({ update }) => {
      try {
        await update({ reset: false });
      } finally {
        busy = false;
      }
    };
  };

  const status = $derived.by(() => {
    if (mine) {
      return `Receiving notifications as “${mine.name}”. Rename, test or remove it in the list below.`;
    }
    if (!mounted) {
      return "Checking what this browser supports…";
    }
    if (!supported) {
      return ios
        ? "On iPhone or iPad, add Countersign to the Home Screen (Share → Add to Home Screen) and open it from there to enable notifications."
        : "This browser does not support Web Push notifications.";
    }
    if (!vapidPublicKey) {
      return "Web Push is not configured on this server; ask an administrator to add a webpush channel.";
    }
    if (permission === "denied") {
      return "Notifications are blocked for this site in your browser settings.";
    }
    return "Get notified here about requests and questions you can decide.";
  });

  const badgeState = $derived.by((): "active" | "blocked" | "idle" => {
    if (mine) {
      return "active";
    }
    if (mounted && (!supported || !vapidPublicKey || permission === "denied")) {
      return "blocked";
    }
    return "idle";
  });

  const disabled = $derived(
    busy || !mounted || !supported || !vapidPublicKey || permission === "denied",
  );
</script>

<Card title="This browser" description={status}>
  {#snippet actions()}
    <span
      data-state={badgeState}
      {...style(
        "inline-flex px-2.5 py-1 items-center gap-1.5 text-xs font-medium rounded-full border",
        {
          "data-[state=active]:": "text-good bg-good-soft border-good/25",
          "data-[state=blocked]:": "text-bad bg-bad-soft border-bad/25",
          "data-[state=idle]:": "text-muted bg-surface-subtle border-border",
        },
      )}
    >
      <span
        aria-hidden="true"
        data-state={badgeState}
        {...style("icon-sm", {
          "data-[state=active]:": "icon-lucide--bell",
          "data-[state=blocked]:": "icon-lucide--bell-off",
          "data-[state=idle]:": "icon-lucide--bell-off",
        })}
      ></span>
      {badgeState === "active"
        ? "Subscribed"
        : badgeState === "blocked"
          ? "Unavailable"
          : "Not subscribed"}
    </span>
  {/snippet}

  {#if !mine}
    {#if problem}
      <div {...style("mb-4")}><Banner>{problem}</Banner></div>
    {/if}

    <noscript>
      <div {...style("mb-4")}>
        <Banner tone="info">Enabling Web Push notifications needs JavaScript.</Banner>
      </div>
    </noscript>

    <form
      method="POST"
      action="?/subscribe"
      use:enhance={subscribe}
      {...style("flex flex-wrap items-end gap-3")}
    >
      <input type="hidden" name="subscription" value="" />
      <div {...style("min-w-56 flex-1")}>
        <Field label="Device name">
          <input name="name" maxlength="100" {placeholder} {...style(control)} />
        </Field>
      </div>
      <Button {disabled}>
        <span aria-hidden="true" {...style("icon-sm icon-lucide--bell")}></span>
        {busy ? "Enabling…" : "Enable notifications"}
      </Button>
    </form>
  {/if}
</Card>
