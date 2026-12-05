<script lang="ts">
	import { page } from '$app/state';
	import { resolve } from '$app/paths';
	import { cn } from '#lib/utils/cn';
	import Activity from '@lucide/svelte/icons/activity';
	import LayoutDashboard from '@lucide/svelte/icons/layout-dashboard';
	import Network from '@lucide/svelte/icons/network';
	import Radar from '@lucide/svelte/icons/radar';
	import Server from '@lucide/svelte/icons/server';
	import Settings from '@lucide/svelte/icons/settings';
	import PanelLeft from '@lucide/svelte/icons/panel-left';

	let { collapsed = $bindable(false) }: { collapsed?: boolean } = $props();

	// Les chemins sont des identifiants de route littéraux : `resolve` les
	// vérifie à la compilation et applique la base configurée.
	const items = [
		{ href: '/', label: "Vue d'ensemble", icon: LayoutDashboard },
		{ href: '/scans', label: 'Scans', icon: Activity },
		{ href: '/assets', label: 'Actifs', icon: Server },
		{ href: '/map', label: 'Cartographie', icon: Network },
		{ href: '/settings', label: 'Paramètres', icon: Settings }
	] as const;

	/** Une entrée est active si la route courante lui appartient. */
	function isActive(href: string): boolean {
		return href === '/' ? page.url.pathname === '/' : page.url.pathname.startsWith(href);
	}
</script>

<aside
	class={cn(
		'border-border-subtle bg-surface-raised flex shrink-0 flex-col border-r transition-[width] duration-150',
		collapsed ? 'w-14' : 'w-56'
	)}
>
	<div class="border-border-subtle flex h-14 items-center gap-2 border-b px-3">
		<Radar class="text-accent h-5 w-5 shrink-0" aria-hidden="true" />
		{#if !collapsed}
			<span class="truncate text-sm font-semibold tracking-tight">ReconForge</span>
		{/if}
	</div>

	<nav class="flex flex-1 flex-col gap-0.5 p-2" aria-label="Navigation principale">
		{#each items as item (item.href)}
			{@const Icon = item.icon}
			{@const active = isActive(item.href)}
			<a
				href={resolve(item.href)}
				aria-current={active ? 'page' : undefined}
				title={collapsed ? item.label : undefined}
				class={cn(
					'flex h-9 items-center gap-3 rounded-md px-2.5 text-sm transition-colors duration-150',
					active
						? 'bg-accent-muted text-accent font-medium'
						: 'text-content-secondary hover:bg-surface-hover hover:text-content-primary'
				)}
			>
				<Icon class="h-4 w-4 shrink-0" aria-hidden="true" />
				{#if !collapsed}<span class="truncate">{item.label}</span>{/if}
			</a>
		{/each}
	</nav>

	<div class="border-border-subtle border-t p-2">
		<button
			type="button"
			onclick={() => (collapsed = !collapsed)}
			aria-label={collapsed ? 'Déplier le menu' : 'Replier le menu'}
			class="text-content-secondary hover:bg-surface-hover hover:text-content-primary flex h-9 w-full items-center gap-3 rounded-md px-2.5 text-sm transition-colors duration-150"
		>
			<PanelLeft class="h-4 w-4 shrink-0" aria-hidden="true" />
			{#if !collapsed}<span>Replier</span>{/if}
		</button>
	</div>
</aside>
