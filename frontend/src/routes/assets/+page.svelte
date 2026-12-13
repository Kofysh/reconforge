<script lang="ts">
	import { resolve } from '$app/paths';
	import { apiFetch } from '#lib/api/auth';
	import { assetsQuery } from '#lib/api/queries';
	import Card from '#lib/components/ui/Card.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import Skeleton from '#lib/components/ui/Skeleton.svelte';
	import { formatTimestamp } from '#lib/utils/format';
	import Button from '#lib/components/ui/Button.svelte';
	import { sortAssets, type AssetSortKey } from '#lib/features/assets/sortAssets';
	import Download from '@lucide/svelte/icons/download';
	import Search from '@lucide/svelte/icons/search';
	import Server from '@lucide/svelte/icons/server';

	const assets = assetsQuery();

	let search = $state('');
	let sortKey = $state<AssetSortKey>('address');
	let ascending = $state(true);

	// Le filtre préserve l'ordre de l'API, dont le tri par adresse dépend.
	const rows = $derived.by(() => {
		const needle = search.trim().toLowerCase();
		const filtered = (assets.data ?? []).filter(
			(asset) =>
				asset.open_ports > 0 &&
				(needle === '' ||
					asset.address.includes(needle) ||
					(asset.hostname ?? '').toLowerCase().includes(needle) ||
					(asset.os_detail ?? '').toLowerCase().includes(needle) ||
					(asset.subnet ?? '').includes(needle))
		);
		return sortAssets(filtered, sortKey, ascending);
	});

	function toggleSort(key: typeof sortKey) {
		if (sortKey === key) {
			ascending = !ascending;
		} else {
			sortKey = key;
			ascending = true;
		}
	}

	// Clés stables pour les squelettes de chargement.
	const placeholders = [0, 1, 2, 3, 4];

	let exporting = $state(false);
	let exportError = $state<string | null>(null);

	/**
	 * Télécharge l'inventaire au format CSV.
	 *
	 * Le fichier est récupéré puis offert au navigateur plutôt que d'être visé
	 * par un lien : le point d'entrée appartient à l'API, pas au routeur
	 * client, et cette voie permet en outre de signaler un échec à
	 * l'utilisateur au lieu d'ouvrir une page d'erreur.
	 */
	async function exportCsv() {
		exporting = true;
		exportError = null;
		try {
			const response = await apiFetch('/api/v1/assets/export.csv');
			if (!response.ok) throw new Error(`HTTP ${response.status}`);
			const blob = await response.blob();
			const url = URL.createObjectURL(blob);
			const link = document.createElement('a');
			link.href = url;
			link.download = 'reconforge-assets.csv';
			link.click();
			// Libération immédiate : sans cela, le blob resterait en mémoire
			// jusqu'au déchargement de la page.
			URL.revokeObjectURL(url);
		} catch {
			exportError = "L'export a échoué. Le serveur est-il toujours démarré ?";
		} finally {
			exporting = false;
		}
	}

	const columns: { key: typeof sortKey | null; label: string }[] = [
		{ key: 'address', label: 'Adresse' },
		{ key: null, label: "Nom d'hôte" },
		{ key: null, label: 'MAC' },
		{ key: null, label: 'Constructeur' },
		{ key: null, label: 'Système' },
		{ key: null, label: 'Périmètre' },
		{ key: 'open_ports', label: 'Ports ouverts' },
		{ key: null, label: 'Première observation' },
		{ key: 'last_seen_at', label: 'Dernière observation' }
	];
</script>

<div class="flex flex-col gap-6">
	<div>
		<h1 class="text-lg font-semibold">Actifs</h1>
		<p class="text-content-secondary mt-1 text-sm">
			Machines dont le dernier scan a trouvé au moins un port ouvert parmi les ports choisis.
		</p>
	</div>

	<Card title="Inventaire" description={`${rows.length} actif(s)`}>
		{#snippet actions()}
			<div class="relative">
				<Search
					class="text-content-muted pointer-events-none absolute top-1/2 left-2 h-3.5 w-3.5 -translate-y-1/2"
					aria-hidden="true"
				/>
				<input
					bind:value={search}
					placeholder="Filtrer…"
					aria-label="Filtrer les actifs"
					class="border-border-strong bg-surface-base h-8 w-48 rounded-md border pr-2 pl-7 text-xs"
				/>
			</div>
			<Button size="sm" onclick={exportCsv} disabled={exporting}>
				<Download class="h-3.5 w-3.5" aria-hidden="true" />
				{exporting ? 'Export…' : 'CSV'}
			</Button>
		{/snippet}

		{#if exportError}
			<p class="border-danger bg-danger-bg text-danger mb-3 rounded-md border px-3 py-2 text-xs">
				{exportError}
			</p>
		{/if}

		{#if assets.isPending}
			<div class="flex flex-col gap-2">
				{#each placeholders as key (key)}
					<Skeleton class="h-9 w-full" />
				{/each}
			</div>
		{:else if assets.isError}
			<p class="text-danger text-sm">
				Impossible de charger l'inventaire. Le serveur est-il démarré ?
			</p>
		{:else if rows.length === 0}
			<EmptyState
				icon={Server}
				title={search.trim()
					? 'Aucun appareil ne correspond au filtre'
					: 'Aucun appareil avec port ouvert'}
				description={search.trim()
					? 'Essayez un autre terme de recherche.'
					: "Les machines sans port ouvert restent dans l'historique des scans, mais ne figurent pas dans cet inventaire."}
			/>
		{:else}
			<div class="overflow-x-auto">
				<table class="w-full text-left text-sm">
					<thead class="border-border-subtle text-content-secondary border-b text-xs">
						<tr>
							{#each columns as column (column.label)}
								<th scope="col" class="py-2 pr-4 font-medium">
									{#if column.key}
										<button
											type="button"
											onclick={() => toggleSort(column.key!)}
											class="hover:text-content-primary transition-colors"
											aria-label={`Trier par ${column.label.toLowerCase()}`}
										>
											{column.label}
											{#if sortKey === column.key}{ascending ? ' ↑' : ' ↓'}{/if}
										</button>
									{:else}
										{column.label}
									{/if}
								</th>
							{/each}
						</tr>
					</thead>
					<tbody class="divide-border-subtle divide-y">
						{#each rows as asset (asset.id)}
							<tr class="hover:bg-surface-hover transition-colors">
								<td class="py-2 pr-4">
									<a
										href={resolve('/assets/[id]', { id: String(asset.id) })}
										class="hover:text-accent font-mono text-xs"
									>
										{asset.address}
									</a>
								</td>
								<td class="text-content-secondary py-2 pr-4 text-xs">{asset.hostname ?? '—'}</td>
								<td class="text-content-secondary py-2 pr-4 font-mono text-xs">
									{asset.mac ?? '—'}
								</td>
								<td class="text-content-secondary py-2 pr-4 text-xs">{asset.vendor ?? '—'}</td>
								<td class="text-content-secondary py-2 pr-4 text-xs">{asset.os_detail ?? '—'}</td>
								<td class="text-content-secondary py-2 pr-4 font-mono text-xs">
									{asset.subnet ?? '—'}
								</td>
								<td class="py-2 pr-4">
									<span
										class="inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium {asset.open_ports >
										0
											? 'bg-success-bg text-success'
											: 'bg-surface-muted text-content-muted'}"
									>
										{asset.open_ports}
									</span>
								</td>
								<td class="text-content-muted py-2 pr-4 text-xs">
									{formatTimestamp(asset.first_seen_at)}
								</td>
								<td class="text-content-muted py-2 text-xs">
									{formatTimestamp(asset.last_seen_at)}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
			<p class="text-content-muted mt-3 text-xs">
				Les adresses MAC ne sont connues que pour les machines du même segment de couche 2. Le
				système est celui qu'une bannière a nommé, pas une empreinte de la pile TCP.
			</p>
		{/if}
	</Card>
</div>
