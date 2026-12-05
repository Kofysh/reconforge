<script lang="ts">
	import type { Component } from 'svelte';
	import Skeleton from './Skeleton.svelte';

	let {
		label,
		value,
		icon,
		loading = false,
		hint
	}: {
		label: string;
		value?: number;
		icon?: Component;
		loading?: boolean;
		hint?: string;
	} = $props();
</script>

<div class="border-border-subtle bg-surface-raised rounded-md border p-4">
	<div class="flex items-center justify-between gap-2">
		<p class="text-content-secondary text-xs font-medium tracking-wide uppercase">{label}</p>
		{#if icon}
			{@const Icon = icon}
			<Icon class="text-content-muted h-4 w-4" aria-hidden="true" />
		{/if}
	</div>
	{#if loading}
		<Skeleton class="mt-2 h-8 w-16" />
	{:else}
		<p class="tabular text-content-primary mt-2 font-mono text-2xl font-semibold">
			{value ?? '—'}
		</p>
	{/if}
	{#if hint}
		<p class="text-content-muted mt-1 text-xs">{hint}</p>
	{/if}
</div>
