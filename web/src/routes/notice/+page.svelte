<script lang="ts">
  import { style } from "stillwind/svelte";

  import Button from "#lib/components/Button.svelte";

  import type { PageProps } from "./$types";
  import { ACTION_LABELS, NOTHING, NOTICES } from "./notices.ts";

  let { data }: PageProps = $props();

  const notice = $derived(data.notice);
  const text = $derived(notice ? NOTICES[notice.kind] : NOTHING);
  /** Home, unless signing in again needs to remember where it was going. */
  const href = $derived(
    text.action === "home" || text.action === "open" ? "/" : (notice?.retry ?? "/"),
  );

  let copied = $state(false);
  async function copy() {
    if (!notice?.detail) {
      return;
    }
    await navigator.clipboard.writeText(notice.detail);
    copied = true;
    setTimeout(() => (copied = false), 2000);
  }
</script>

<svelte:head>
  <title>{text.heading} · Countersign</title>
</svelte:head>

<div {...style("flex min-h-[55vh] py-10 items-center justify-center")}>
  <div {...style("w-full max-w-md p-7 text-center bg-surface rounded-panel border border-border")}>
    <div
      data-look={text.look}
      {...style("flex mx-auto mb-4 size-12 items-center justify-center rounded-full border", {
        "data-[look=done]:": "text-good bg-good-soft border-good/25",
        "data-[look=failed]:": "text-bad bg-bad-soft border-bad/25",
        "data-[look=denied]:": "text-waiting bg-waiting-soft border-waiting/25",
        "data-[look=down]:": "text-muted bg-surface-subtle border-border",
        "data-[look=stale]:": "text-waiting bg-waiting-soft border-waiting/25",
        "data-[look=idle]:": "text-muted bg-surface-subtle border-border",
      })}
    >
      <span
        aria-hidden="true"
        data-look={text.look}
        {...style("icon-lg", {
          "data-[look=done]:": "icon-lucide--log-out",
          "data-[look=failed]:": "icon-lucide--circle-alert",
          "data-[look=denied]:": "icon-lucide--shield-x",
          "data-[look=down]:": "icon-lucide--cloud-off",
          "data-[look=stale]:": "icon-lucide--triangle-alert",
          "data-[look=idle]:": "icon-lucide--info",
        })}
      ></span>
    </div>

    <h1 {...style("text-foreground text-lg font-semibold")}>{text.heading}</h1>
    <p {...style("mt-2 text-foreground-secondary text-sm leading-relaxed")}>{text.body}</p>

    {#if notice?.detail && text.detail}
      <div {...style("mt-5 text-left")}>
        <p
          {...style("mb-1.5 text-[0.6875rem] text-muted font-semibold tracking-[0.08em] uppercase")}
        >
          {text.detail}
        </p>
        <div {...style("flex items-start gap-2")}>
          <code
            {...style(
              "block min-w-0 px-3 py-2 flex-1 font-mono text-foreground text-xs break-all bg-code rounded-control border border-border select-all",
            )}>{notice.detail}</code
          >
          {#if text.copy}
            <Button variant="ghost" type="button" aria-label="Copy" onclick={copy}>
              <span
                aria-hidden="true"
                data-copied={copied}
                {...style("icon-md", {
                  "data-[copied=false]:": "icon-lucide--copy",
                  "data-[copied=true]:": "icon-lucide--check text-good",
                })}
              ></span>
            </Button>
          {/if}
        </div>
      </div>
    {/if}

    {#if text.action}
      <div {...style("flex mt-7 justify-center")}>
        <!-- Signing in is Rust's, not a page: leave the app for it. -->
        <a
          {href}
          data-sveltekit-reload
          {...style(
            "inline-flex h-10 px-4 items-center justify-center gap-1.5 text-action-foreground text-sm font-semibold bg-action rounded-control shadow-xs transition-colors",
            {
              "hover:": "bg-action-hover",
              "focus-visible:": "outline-2 outline-action outline-offset-2",
            },
          )}
        >
          <span
            aria-hidden="true"
            data-action={text.action}
            {...style("icon-sm", {
              "data-[action=sign-in]:": "icon-lucide--log-in",
              "data-[action=retry]:": "icon-lucide--rotate-cw",
              "data-[action=switch-account]:": "icon-lucide--user-round",
              "data-[action=home]:": "icon-lucide--chevron-left",
              "data-[action=open]:": "icon-lucide--arrow-right",
            })}
          ></span>
          {ACTION_LABELS[text.action]}
        </a>
      </div>
    {/if}
  </div>
</div>
