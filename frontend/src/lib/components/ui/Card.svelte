<script lang="ts">
	import type { Snippet } from 'svelte';
	import { cn } from '#lib/utils/cn';

	let {
		class: className,
		title,
		description,
		actions,
		children
	}: {
		class?: string;
		title?: string;
		description?: string;
		actions?: Snippet;
		children: Snippet;
	} = $props();
</script>

<section class={cn('border-border-subtle bg-surface-raised rounded-md border', className)}>
	{#if title || actions}
		<header class="border-border-subtle flex items-center justify-between gap-4 border-b px-4 py-3">
			<div class="min-w-0">
				{#if title}
					<h2 class="text-content-primary truncate text-sm font-semibold">{title}</h2>
				{/if}
				{#if description}
					<p class="text-content-secondary mt-0.5 truncate text-xs">{description}</p>
				{/if}
			</div>
			{#if actions}
				<div class="flex shrink-0 items-center gap-2">{@render actions()}</div>
			{/if}
		</header>
	{/if}
	<div class="p-4">{@render children()}</div>
</section>
