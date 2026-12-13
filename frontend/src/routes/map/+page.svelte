<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { assetsQuery } from '#lib/api/queries';
	import Card from '#lib/components/ui/Card.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import Skeleton from '#lib/components/ui/Skeleton.svelte';
	import NetworkGraph from '#lib/features/map/NetworkGraph.svelte';
	import Network from '@lucide/svelte/icons/network';

	const assets = assetsQuery();

	let search = $state('');
	const filtered = $derived(
		(assets.data ?? []).filter((asset) => {
			const needle = search.trim().toLowerCase();
			const matchesSearch =
				needle === '' ||
				asset.address.includes(needle) ||
				(asset.hostname ?? '').toLowerCase().includes(needle) ||
				(asset.os_detail ?? '').toLowerCase().includes(needle) ||
				(asset.subnet ?? '').includes(needle);
			return asset.open_ports > 0 && matchesSearch;
		})
	);
	const scopeCount = $derived(new Set(filtered.map((asset) => asset.subnet ?? '')).size);
	const identifiedCount = $derived(filtered.filter((asset) => asset.os_family).length);
</script>

<div class="flex flex-col gap-6">
	<div>
		<h1 class="text-lg font-semibold">Cartographie</h1>
		<p class="text-content-secondary mt-1 text-sm">
			Appareils avec port ouvert lors de leur dernier scan, regroupés par périmètre autorisé. Le
			logo indique un système identifié dans une bannière.
		</p>
	</div>
	<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
		<div class="border-border-subtle bg-surface-raised rounded-md border p-3">
			<p class="text-content-secondary text-xs">Appareils visibles</p>
			<p class="mt-1 text-xl font-semibold text-emerald-300">
				{assets.isError ? '—' : filtered.length}
			</p>
		</div>
		<div class="border-border-subtle bg-surface-raised rounded-md border p-3">
			<p class="text-content-secondary text-xs">Périmètres</p>
			<p class="mt-1 text-xl font-semibold text-sky-300">
				{assets.isError ? '—' : scopeCount}
			</p>
		</div>
		<div class="border-border-subtle bg-surface-raised rounded-md border p-3">
			<p class="text-content-secondary text-xs">Systèmes identifiés</p>
			<p class="mt-1 text-xl font-semibold text-white">
				{assets.isError ? '—' : identifiedCount}
			</p>
		</div>
	</div>

	<Card title="Carte réseau" description={`${filtered.length} appareil(s) actif(s)`}>
		{#snippet actions()}
			<input
				bind:value={search}
				placeholder="Filtrer…"
				aria-label="Filtrer la carte"
				class="border-border-strong bg-surface-base h-8 w-40 rounded-md border px-2 text-xs"
			/>
		{/snippet}

		{#if assets.isPending}
			<Skeleton class="h-[32rem] w-full" />
		{:else if assets.isError}
			<p class="text-danger text-sm" role="alert">
				Impossible de charger la carte. Vérifiez la connexion au serveur et réessayez.
			</p>
		{:else if filtered.length === 0}
			<EmptyState
				icon={Network}
				title={search.trim()
					? 'Aucun appareil ne correspond au filtre'
					: 'Aucun appareil avec port ouvert'}
				description={search.trim()
					? 'Essayez un autre terme de recherche.'
					: 'Lancez un scan pour afficher les machines qui répondent sur au moins un port.'}
			/>
		{:else}
			<NetworkGraph
				assets={filtered}
				onselect={(id) => goto(resolve('/assets/[id]', { id: String(id) }))}
			/>
		{/if}

		<div
			class="border-border-subtle mt-4 flex flex-wrap items-center gap-x-6 gap-y-2 border-t pt-3"
		>
			<span class="text-content-secondary flex items-center gap-2 text-xs">
				<span class="bg-accent h-3 w-3 rounded-sm" aria-hidden="true"></span>
				Périmètre autorisé
			</span>
			<span class="text-content-secondary text-xs">Logo de l'OS sur l'appareil identifié</span>
			<span class="text-content-secondary text-xs">Icône générique si l'OS est inconnu</span>
		</div>

		<p
			class="border-border-subtle bg-surface-base text-content-muted mt-3 rounded-md border px-3 py-2 text-xs"
		>
			<span class="text-content-secondary font-medium">
				Regroupement logique, pas une topologie physique.
			</span>
			Chaque machine est reliée au périmètre autorisé dans lequel elle a été observée. Un scan TCP connect
			ne peut pas révéler les liens entre machines : aucun n'est donc tracé.
		</p>
	</Card>
</div>
