<script lang="ts">
  import Icon from "./Icon.svelte";
  import { cipherTypeIconName } from "./format";
  import { siteIcons, type IconRequest } from "./site-icons";

  let { url, kind }: { url: string | null; kind: number } = $props();

  // Set only once the request is allowed, so a new `url` never reaches the
  // <img> before its turn.
  let src = $state<string | null>(null);
  let request: IconRequest | null = null;

  $effect(() => {
    const wanted = url;
    src = null;
    if (!wanted || siteIcons.isMissing(wanted)) return;
    const current = siteIcons.request(wanted, () => (src = wanted));
    request = current;
    return () => current.cancel();
  });

  function onError() {
    request?.finish(false);
    src = null;
  }
</script>

{#if src}
  <img {src} alt="" onload={() => request?.finish(true)} onerror={onError} />
{:else}
  <span class="icon-fallback">
    <Icon name={cipherTypeIconName(kind)} size={16} />
  </span>
{/if}
