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
	let onlyWithOpenPorts = $state(false);

	const filtered = $derived(
		(assets.data ?? []).filter((asset) => {
			const needle = search.trim().toLowerCase();
			const matchesSearch =
				needle === '' || asset.address.includes(needle) || (asset.subnet ?? '').includes(needle);
			return matchesSearch && (!onlyWithOpenPorts || asset.open_ports > 0);
		})
	);
</script>

<div class="flex flex-col gap-6">
	<div>
		<h1 class="text-lg font-semibold">Cartographie</h1>
		<p class="text-content-secondary mt-1 text-sm">
			Actifs regroupés selon le périmètre autorisé dans lequel ils ont été observés.
		</p>
	</div>

	<Card title="Topologie" description={`${filtered.length} actif(s)`}>
		{#snippet actions()}
			<input
				bind:value={search}
				placeholder="Filtrer…"
				aria-label="Filtrer la carte"
				class="border-border-strong bg-surface-base h-8 w-40 rounded-md border px-2 text-xs"
			/>
			<label class="text-content-secondary flex items-center gap-1.5 text-xs">
				<input type="checkbox" bind:checked={onlyWithOpenPorts} class="accent-accent" />
				Ports ouverts uniquement
			</label>
		{/snippet}

		{#if assets.isPending}
			<Skeleton class="h-[32rem] w-full" />
		{:else if filtered.length === 0}
			<EmptyState
				icon={Network}
				title={assets.data?.length === 0
					? "Rien à cartographier pour l'instant"
					: 'Aucun actif ne correspond au filtre'}
				description={assets.data?.length === 0
					? "Lancez d'abord un scan : les machines découvertes apparaîtront ici."
					: 'Essayez un autre terme de recherche.'}
			/>
		{:else}
			{#key filtered.length}
				<NetworkGraph
					assets={filtered}
					onselect={(id) => goto(resolve('/assets/[id]', { id: String(id) }))}
				/>
			{/key}
		{/if}

		<div
			class="border-border-subtle mt-4 flex flex-wrap items-center gap-x-6 gap-y-2 border-t pt-3"
		>
			<span class="text-content-secondary flex items-center gap-2 text-xs">
				<span class="bg-accent h-3 w-3 rounded-sm" aria-hidden="true"></span>
				Périmètre autorisé
			</span>
			<span class="text-content-secondary flex items-center gap-2 text-xs">
				<span class="bg-state-open h-3 w-3 rounded-full" aria-hidden="true"></span>
				Machine avec des ports ouverts
			</span>
			<span class="text-content-secondary flex items-center gap-2 text-xs">
				<span class="bg-state-closed h-3 w-3 rounded-full" aria-hidden="true"></span>
				Machine sans port ouvert
			</span>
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
