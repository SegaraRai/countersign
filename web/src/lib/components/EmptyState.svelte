<script lang="ts">
  import { style } from "stillwind/svelte";

  let {
    title,
    description,
    icon = "check",
  }: {
    title: string;
    description?: string;
    /** `check` says all is done (green); the others only that nothing is here yet. */
    icon?: "check" | "bell-off";
  } = $props();
</script>

<div
  {...style(
    "flex px-6 py-10 flex-col items-center justify-center text-center bg-surface rounded-panel border border-border",
  )}
>
  <span
    aria-hidden="true"
    data-icon={icon}
    {...style("flex mb-3 size-9 items-center justify-center rounded-full border", {
      "data-[icon=check]:": "text-good bg-good-soft border-good/20",
      "data-[icon=bell-off]:": "text-muted bg-surface-subtle border-border",
    })}
  >
    <span
      data-icon={icon}
      {...style("icon-md", {
        "data-[icon=check]:": "icon-lucide--check",
        "data-[icon=bell-off]:": "icon-lucide--bell-off",
      })}
    ></span>
  </span>
  <p {...style("text-foreground text-sm font-medium")}>{title}</p>
  {#if description}
    <p {...style("mt-1 max-w-sm text-muted text-xs leading-relaxed")}>{description}</p>
  {/if}
</div>
