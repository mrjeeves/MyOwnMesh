<script module lang="ts">
  const paths = {
    plus: "M12 5v14M5 12h14",
    close: "M6 6l12 12M6 18 18 6",
    menu: "M3 5h18M3 12h18M3 19h18",
    next: "m9 6 6 6-6 6",
    map: "M9 5a3 3 0 1 0 6 0 3 3 0 1 0-6 0ZM2 18a3 3 0 1 0 6 0 3 3 0 1 0-6 0Zm14 0a3 3 0 1 0 6 0 3 3 0 1 0-6 0ZM6.5 15.4l4-7.8m3 0 4 7.8M8 18h8",
    approvals: "M12 2 3 6v5q0 7 9 11 9-4 9-11V6l-9-4ZM8 12l3 3 5-6",
    shield: "M12 2 3 6v5q0 7 9 11 9-4 9-11V6l-9-4ZM8 11h8m-4-4v8",
    services: "M4 3h16q1 0 1 1v5q0 1-1 1H4q-1 0-1-1V4q0-1 1-1Zm0 11h16q1 0 1 1v5q0 1-1 1H4q-1 0-1-1v-5q0-1 1-1ZM7 6.5h.5M7 17.5h.5",
    updates: "M3 7v5h5M3 12a9 9 0 1 1 3 6.7M12 7v10m-4-4 4 4 4-4",
    diagnostics: "M2 12h5l3-9 4 18 3-9h5",
    identity: "M4 4h16q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V6q0-2 2-2Zm4 17h8m-4-3v3",
    lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 4v3",
    globe: "M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0ZM2 12h20M12 2c-6 5-6 15 0 20 6-5 6-15 0-20Z",
    silent: "M3 3l18 18M9 5.5A6 6 0 0 1 18 10v3M6 8v5l-2 4h12m-6 3q2 3 4 0",
    roster: "M5 8a4 4 0 1 0 8 0 4 4 0 1 0-8 0ZM2 20v-1q0-4 7-4t7 4v1M16 4a4 4 0 0 1 0 8m2 3q4 1 4 5",
    settings: "M3 6h4m5 0h9M3 18h9m5 0h4M7 6a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0ZM12 18a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0Z",
    copy: "M9 9h12v12H9zM5 15H3V3h12v2",
    connections: "M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2m3 6a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2",
    governance: "M12 3v18m-5 0h10M3 6h18M6 6l-4 8a5 5 0 0 0 8 0L6 6Zm12 0-4 8a5 5 0 0 0 8 0l-4-8Z",
    fit: "M3 9V3h6m6 0h6v6m0 6v6h-6m-6 0H3v-6",
    search: "M3 10a7 7 0 1 0 14 0 7 7 0 1 0-14 0Zm12 5 6 6",
    check: "m4 12 5 5L20 6",
  };
  export type IconName = keyof typeof paths;
</script>

<script lang="ts">
  let { name, size = 17 }: { name: IconName; size?: number } = $props();
</script>

<svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true"
  fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
  <path d={paths[name]} />
</svg>
