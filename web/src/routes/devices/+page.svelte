<script lang="ts">
  import { enhance, type SubmitFunction } from "$app/forms";
  import { invalidateAll } from "$app/navigation";
  import { style } from "stillwind/svelte";
  import { onDestroy } from "svelte";
  import { SvelteMap } from "svelte/reactivity";

  import Banner from "#lib/components/Banner.svelte";
  import Button from "#lib/components/Button.svelte";
  import ConfirmButton from "#lib/components/ConfirmButton.svelte";
  import EmptyState from "#lib/components/EmptyState.svelte";
  import Field from "#lib/components/Field.svelte";
  import PageHeader from "#lib/components/PageHeader.svelte";
  import Time from "#lib/components/Time.svelte";
  import { control, heading } from "#lib/styles.ts";

  import type { PageProps } from "./$types";
  import { THIS_DEVICE_COOKIE } from "./this-device.ts";
  import ThisDevice from "./ThisDevice.svelte";

  let { data, form }: PageProps = $props();

  /** How long Test waits before it can push again. */
  const TEST_COOLDOWN_SECONDS = 10;

  /** Push endpoint of this browser, found out by ThisDevice (`undefined` until then). */
  let endpoint = $state<string | null | undefined>(undefined);

  /**
   * This browser's device id. Until the browser has been checked, trust the
   * cookie the server read so the first render already matches; afterwards,
   * the device with this endpoint.
   */
  const thisId = $derived(
    endpoint === undefined
      ? data.thisDeviceId
      : (data.devices.find((d) => endpoint && d.endpoint === endpoint)?.id ?? null),
  );
  const isThis = (d: { id: string }) => d.id === thisId;
  const mine = $derived(data.devices.find(isThis));

  /** This browser first, the rest in server order. */
  const devices = $derived(mine ? [mine, ...data.devices.filter((d) => d !== mine)] : data.devices);

  // Remember the result for the next server render.
  $effect(() => {
    if (endpoint !== undefined) {
      const secure = location.protocol === "https:" ? "; Secure" : "";
      const value = thisId ? encodeURIComponent(thisId) : "";
      document.cookie = `${THIS_DEVICE_COOKIE}=${value}; Path=/devices; Max-Age=${thisId ? 31536000 : 0}; SameSite=Lax${secure}`;
    }
  });

  /** Seconds left before each device's Test works again. */
  const cooldown = new SvelteMap<string, number>();
  const timers = new Map<string, ReturnType<typeof setInterval>>();
  function startCooldown(id: string) {
    clearInterval(timers.get(id));
    cooldown.set(id, TEST_COOLDOWN_SECONDS);
    timers.set(
      id,
      setInterval(() => {
        const left = (cooldown.get(id) ?? 1) - 1;
        if (left > 0) {
          cooldown.set(id, left);
        } else {
          cooldown.delete(id);
          clearInterval(timers.get(id));
          timers.delete(id);
        }
      }, 1000),
    );
  }
  onDestroy(() => timers.forEach(clearInterval));

  /**
   * Keeps what was typed; removing this browser's row also drops its push
   * subscription. Checked at submit time because use:enhance keeps the
   * callback it was first given.
   */
  const submitRow: SubmitFunction = ({ action, formData }) => {
    const id = String(formData.get("id"));
    const self = id === thisId;
    if (action.search.includes("/test")) {
      startCooldown(id);
    }
    return async ({ result, update }) => {
      if (self && action.search.includes("/delete") && result.type === "success") {
        const reg = await navigator.serviceWorker?.getRegistration();
        await (await reg?.pushManager.getSubscription())?.unsubscribe();
        endpoint = null;
      }
      await update({ reset: false });
      // A failed test push is recorded too: show it on the row.
      if (result.type === "failure") {
        await invalidateAll();
      }
    };
  };

  const pageFailure = $derived(
    form && "error" in form && form.form === "subscribe" ? form.error : null,
  );
  const rowResult = (id: string) =>
    form?.form === `device:${id}`
      ? "error" in form
        ? { ok: false, text: form.error }
        : { ok: true, text: "message" in form ? form.message : "" }
      : null;
</script>

<svelte:head>
  <title>Devices · Countersign</title>
</svelte:head>

<PageHeader
  title="Devices"
  description="Browsers that get a push notification when a request or question waits for you."
/>

{#if pageFailure}
  <div {...style("mb-4")}><Banner>{pageFailure}</Banner></div>
{/if}

<ThisDevice {mine} vapidPublicKey={data.vapid_public_key} bind:endpoint />

<h2 {...style(heading, "mt-8")}>Subscribed devices ({data.devices.length})</h2>

{#if data.devices.length > 0}
  <div {...style("overflow-hidden bg-surface rounded-panel border border-border")}>
    <ul {...style("divide-y divide-border")}>
      {#each devices as d (d.id)}
        {@const result = rowResult(d.id)}
        {@const wait = cooldown.get(d.id)}
        <li {...style("p-4")}>
          <div {...style("flex mb-3 flex-wrap items-center justify-between gap-2")}>
            <div {...style("flex min-w-0 items-center gap-2")}>
              <span
                aria-hidden="true"
                {...style("icon-md icon-lucide--smartphone shrink-0 text-muted")}
              ></span>
              <span {...style("truncate text-foreground text-sm font-medium")}>{d.name}</span>
              {#if isThis(d)}
                <span
                  {...style(
                    "px-2 py-0.5 shrink-0 text-action text-xs font-medium bg-action-soft rounded-full border border-action/25",
                  )}
                >
                  This device
                </span>
              {/if}
              <span {...style("truncate font-mono text-muted text-xs")}>{d.endpoint_host}</span>
            </div>

            <div {...style("text-xs")}>
              {#if d.last_error}
                <span {...style("text-bad")}>{d.last_error}</span>
              {:else if d.last_success_at}
                <span {...style("text-good")}>
                  OK · <Time at={d.last_success_at} mode="relative" />
                </span>
              {:else}
                <span {...style("text-muted")}>
                  No pushes yet · added <Time at={d.created_at} mode="relative" />
                </span>
              {/if}
            </div>
          </div>

          <form method="POST" action="?/rename" use:enhance={submitRow}>
            <input type="hidden" name="id" value={d.id} />
            <Field label="Device name">
              <input name="name" value={d.name} maxlength="100" {...style(control)} />
            </Field>

            <div {...style("flex mt-3 flex-wrap items-center justify-between gap-2")}>
              <div {...style("flex min-w-0 flex-wrap items-center gap-2")}>
                <Button variant="secondary">
                  <span aria-hidden="true" {...style("icon-sm icon-lucide--check")}></span>
                  Save
                </Button>
                <Button
                  variant="secondary"
                  formaction="?/test"
                  disabled={wait !== undefined || !data.vapid_public_key}
                >
                  <span aria-hidden="true" {...style("icon-sm icon-lucide--send")}></span>
                  {wait !== undefined ? `Test (${wait}s)` : "Test"}
                </Button>
                {#if result}
                  <span
                    role="status"
                    data-ok={result.ok ? "" : undefined}
                    {...style("text-bad text-xs data-ok:text-good")}
                  >
                    {result.text}
                  </span>
                {/if}
              </div>

              <ConfirmButton formaction="?/delete">
                <span aria-hidden="true" {...style("icon-sm icon-lucide--trash-2")}></span>
                Remove
                {#snippet message()}
                  {#if isThis(d)}
                    Remove “{d.name}” and turn off notifications in this browser?
                  {:else}
                    Remove “{d.name}”? It stops getting notifications.
                  {/if}
                {/snippet}
              </ConfirmButton>
            </div>
          </form>
        </li>
      {/each}
    </ul>
  </div>
{:else}
  <EmptyState
    icon="bell-off"
    title="No subscribed devices"
    description="Enable notifications in this browser above to be told when something waits for you."
  />
{/if}
