<script lang="ts">
  import { style } from "stillwind/svelte";
  import type { Snippet } from "svelte";

  import Button from "./Button.svelte";

  /**
   * A button that asks in a modal `<dialog>` before submitting its form.
   * Opening and cancelling use Invoker Commands (`commandfor`), so it works
   * without JavaScript; the dialog's confirm button is the real submitter,
   * carrying `name`, `value` and `formaction`.
   */
  let {
    variant = "danger",
    size = "md",
    name,
    value,
    formaction,
    disabled = false,
    title,
    children,
    message,
    confirmLabel = children,
  }: {
    /** Look of the trigger; the confirm button is always `danger`. */
    variant?: "danger" | "ghost" | "secondary";
    size?: "sm" | "md";
    name?: string;
    value?: string;
    formaction?: string;
    disabled?: boolean;
    title?: string;
    /** Label of the trigger button. */
    children: Snippet;
    /** Question shown in the dialog. */
    message: Snippet;
    /** Label of the submit button in the dialog; defaults to the trigger's label. */
    confirmLabel?: Snippet;
  } = $props();

  const id = $props.id();
</script>

<Button {variant} {size} {disabled} {title} type="button" commandfor={id} command="show-modal">
  {@render children()}
</Button>

<dialog
  {id}
  closedby="any"
  aria-labelledby="{id}-message"
  {...style(
    "m-auto w-[calc(100%-2rem)] max-w-sm p-5 text-left text-foreground whitespace-normal bg-surface rounded-panel border border-border shadow-lg",
    { "backdrop:": "bg-black/50" },
  )}
>
  <p id="{id}-message" {...style("text-sm leading-relaxed")}>{@render message()}</p>
  <div {...style("flex mt-5 justify-end gap-2")}>
    <Button variant="secondary" type="button" commandfor={id} command="close">Cancel</Button>
    <!-- Close on click so the dialog does not linger while use:enhance keeps the page. -->
    <Button
      variant="danger"
      {name}
      {value}
      {formaction}
      {disabled}
      onclick={(e) => (e.currentTarget as HTMLElement).closest("dialog")?.close()}
    >
      {@render confirmLabel()}
    </Button>
  </div>
</dialog>
