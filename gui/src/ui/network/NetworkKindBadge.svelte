<script lang="ts">
  import Icon from "../Icon.svelte";
  import type { NetworkKind } from "../../types";

  const {
    kind,
    size = 14,
    showLabel = false,
    tooltip,
  }: {
    kind: NetworkKind;
    size?: number;
    showLabel?: boolean;
    tooltip?: string;
  } = $props();

  const title = $derived(
    tooltip ??
      (kind === "closed"
        ? "Closed network — role-based authority on the roster."
        : kind === "silent" ? "Silent network · connect on demand" : "Open network — any member can add to the roster."),
  );
</script>

<span class="kind-badge" data-kind={kind} {title}>
  <Icon name={kind === "closed" ? "lock" : kind === "silent" ? "silent" : "globe"} {size} />
  {#if showLabel}
    <span class="kind-label">{kind}</span>
  {/if}
</span>

<style>
  .kind-badge {
    display: inline-flex;
    align-items: center;
    gap: 0.25rem;
    line-height: 0;
    color: #94a3b8;
  }
  .kind-badge[data-kind="closed"] {
    color: var(--cyan);
  }
  .kind-label {
    font-size: 0.65rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    line-height: 1;
    color: inherit;
  }
</style>
