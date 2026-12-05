<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { healthQuery } from '#lib/api/queries';
	import { cn } from '#lib/utils/cn';
	import ChevronRight from '@lucide/svelte/icons/chevron-right';

	const health = healthQuery();

	/**
	 * Fil d'Ariane.
	 *
	 * L'arborescence ne dépasse jamais trois niveaux : la racine, une section,
	 * et éventuellement l'identifiant d'un élément. Les liens sont écrits
	 * explicitement plutôt que construits à partir du chemin : `resolve` vérifie
	 * alors chaque route à la compilation, et une route renommée casse le build
	 * au lieu de produire un lien mort.
	 */
	const section = $derived(page.url.pathname.split('/').filter(Boolean)[0] ?? null);
	const detail = $derived(page.url.pathname.split('/').filter(Boolean)[1] ?? null);

	const sectionLabels: Record<string, string> = {
		scans: 'Scans',
		assets: 'Actifs',
		map: 'Cartographie',
		settings: 'Paramètres'
	};
	const sectionLabel = $derived(section ? (sectionLabels[section] ?? section) : null);

	/** L'indicateur reflète l'état réel du serveur, sans supposition. */
	const status = $derived(
		health.isPending ? 'checking' : health.isError ? 'offline' : (health.data?.status ?? 'offline')
	);
	const statusLabel: Record<string, string> = {
		checking: 'Vérification…',
		ok: 'Connecté',
		degraded: 'Dégradé',
		offline: 'Déconnecté'
	};
</script>

{#snippet separator()}
	<ChevronRight class="text-content-muted h-3.5 w-3.5 shrink-0" aria-hidden="true" />
{/snippet}

{#snippet current(label: string)}
	<span class="text-content-primary truncate font-medium" aria-current="page">{label}</span>
{/snippet}

<header
	class="border-border-subtle bg-surface-base flex h-14 shrink-0 items-center justify-between gap-4 border-b px-4"
>
	<nav aria-label="Fil d'Ariane" class="flex min-w-0 items-center gap-1 text-sm">
		{#if section === null}
			{@render current("Vue d'ensemble")}
		{:else}
			<a
				href={resolve('/')}
				class="text-content-secondary hover:text-content-primary truncate transition-colors"
			>
				Vue d'ensemble
			</a>
			{@render separator()}

			{#if detail === null}
				{@render current(sectionLabel ?? '')}
			{:else if section === 'scans'}
				<a
					href={resolve('/scans')}
					class="text-content-secondary hover:text-content-primary truncate transition-colors"
				>
					Scans
				</a>
				{@render separator()}
				{@render current(detail)}
			{:else if section === 'assets'}
				<a
					href={resolve('/assets')}
					class="text-content-secondary hover:text-content-primary truncate transition-colors"
				>
					Actifs
				</a>
				{@render separator()}
				{@render current(detail)}
			{:else}
				{@render current(detail)}
			{/if}
		{/if}
	</nav>

	<div class="flex shrink-0 items-center gap-2" title={`Serveur : ${statusLabel[status]}`}>
		<span
			class={cn(
				'h-2 w-2 rounded-full',
				status === 'ok' && 'bg-success',
				status === 'degraded' && 'bg-warning',
				status === 'offline' && 'bg-danger',
				status === 'checking' && 'bg-content-muted'
			)}
			aria-hidden="true"
		></span>
		<span class="text-content-secondary text-xs">{statusLabel[status]}</span>
	</div>
</header>
