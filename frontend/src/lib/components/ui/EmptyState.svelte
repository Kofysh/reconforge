<script lang="ts">
	import type { Component } from 'svelte';
	import type { Snippet } from 'svelte';

	/**
	 * État vide explicite.
	 *
	 * Un tableau vide n'est pas une erreur : c'est une information. L'afficher
	 * clairement, avec l'action suivante, évite de laisser croire à une panne.
	 */
	let {
		icon,
		title,
		description,
		action
	}: {
		icon?: Component;
		title: string;
		description?: string;
		action?: Snippet;
	} = $props();
</script>

<div class="flex flex-col items-center justify-center gap-3 px-6 py-12 text-center">
	{#if icon}
		{@const Icon = icon}
		<Icon class="text-content-muted h-8 w-8" aria-hidden="true" />
	{/if}
	<div>
		<p class="text-content-primary text-sm font-medium">{title}</p>
		{#if description}
			<p class="text-content-secondary mt-1 max-w-md text-xs">{description}</p>
		{/if}
	</div>
	{#if action}
		<div class="mt-1">{@render action()}</div>
	{/if}
</div>
