<script lang="ts">
	import { cn } from '#lib/utils/cn';

	let { class: className }: { class?: string } = $props();
</script>

<div class={cn('bg-surface-overlay animate-pulse rounded', className)} aria-hidden="true"></div>
