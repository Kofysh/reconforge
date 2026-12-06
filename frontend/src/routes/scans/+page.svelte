<script lang="ts">
	import { resolve } from '$app/paths';
	import { scansQuery } from '#lib/api/queries';
	import Card from '#lib/components/ui/Card.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import Skeleton from '#lib/components/ui/Skeleton.svelte';
	import StateBadge from '#lib/components/ui/StateBadge.svelte';
	import NewScanForm from '#lib/features/scans/NewScanForm.svelte';
	import { formatDuration, formatTimestamp, progressPercent } from '#lib/utils/format';
	import { stateLabel } from '#lib/utils/labels';
	import Activity from '@lucide/svelte/icons/activity';
	import Search from '@lucide/svelte/icons/search';

	const scans = scansQuery();

	let search = $state('');
	let stateFilter = $state<string>('all');

	const states = ['all', 'pending', 'running', 'completed', 'failed', 'cancelled'];

	// Clés stables pour les squelettes de chargement.
	const placeholders = [0, 1, 2, 3];

	// Valeur dérivée plutôt qu'effet : filtrer est un calcul, pas une
	// synchronisation avec l'extérieur.
	const filtered = $derived(
		(scans.data ?? []).filter((scan) => {
			const matchesState = stateFilter === 'all' || scan.state === stateFilter;
			const needle = search.trim().toLowerCase();
			const matchesSearch =
				needle === '' ||
				scan.target.toLowerCase().includes(needle) ||
				scan.ports.toLowerCase().includes(needle);
			return matchesState && matchesSearch;
		})
	);

	// Rafraîchit tant qu'un scan est en cours, puis cesse.
	const hasActive = $derived(
		(scans.data ?? []).some((scan) => scan.state === 'pending' || scan.state === 'running')
	);

	$effect(() => {
		if (!hasActive) return;
		const timer = setInterval(() => scans.refetch(), 2000);
		return () => clearInterval(timer);
	});
</script>

<div class="flex flex-col gap-6">
	<div>
		<h1 class="text-lg font-semibold">Scans</h1>
		<p class="text-content-secondary mt-1 text-sm">
			Une cible doit se trouver entièrement dans un périmètre autorisé.
		</p>
	</div>

	<Card title="Nouveau scan">
		<NewScanForm />
	</Card>

	<Card title="Historique" description={`${filtered.length} scan(s)`}>
		{#snippet actions()}
			<div class="relative">
				<Search
					class="text-content-muted pointer-events-none absolute top-1/2 left-2 h-3.5 w-3.5 -translate-y-1/2"
					aria-hidden="true"
				/>
				<input
					bind:value={search}
					placeholder="Filtrer…"
					aria-label="Filtrer les scans"
					class="border-border-strong bg-surface-base h-8 w-44 rounded-md border pr-2 pl-7 text-xs"
				/>
			</div>
			<select
				bind:value={stateFilter}
				aria-label="Filtrer par état"
				class="border-border-strong bg-surface-base h-8 rounded-md border px-2 text-xs"
			>
				{#each states as state (state)}
					<option value={state}>{state === 'all' ? 'Tous les états' : stateLabel(state)}</option>
				{/each}
			</select>
		{/snippet}

		{#if scans.isPending}
			<div class="flex flex-col gap-2">
				{#each placeholders as key (key)}
					<Skeleton class="h-10 w-full" />
				{/each}
			</div>
		{:else if scans.isError}
			<p class="text-danger text-sm">
				Impossible de charger les scans. Le serveur est-il démarré ?
			</p>
		{:else if filtered.length === 0}
			<EmptyState
				icon={Activity}
				title={scans.data?.length === 0
					? "Aucun scan pour l'instant"
					: 'Aucun scan ne correspond au filtre'}
				description={scans.data?.length === 0
					? 'Lancez-en un avec le formulaire ci-dessus.'
					: 'Essayez un autre terme de recherche ou un autre état.'}
			/>
		{:else}
			<div class="overflow-x-auto">
				<table class="w-full text-left text-sm">
					<thead class="border-border-subtle text-content-secondary border-b text-xs">
						<tr>
							<th scope="col" class="py-2 pr-4 font-medium">Cible</th>
							<th scope="col" class="py-2 pr-4 font-medium">Ports</th>
							<th scope="col" class="py-2 pr-4 font-medium">État</th>
							<th scope="col" class="py-2 pr-4 font-medium">Progression</th>
							<th scope="col" class="py-2 pr-4 font-medium">Durée</th>
							<th scope="col" class="py-2 font-medium">Créé le</th>
						</tr>
					</thead>
					<tbody class="divide-border-subtle divide-y">
						{#each filtered as scan (scan.id)}
							{@const percent = progressPercent(scan.probes_done, scan.probes_total)}
							<tr class="hover:bg-surface-hover transition-colors">
								<td class="py-2 pr-4">
									<a
										href={resolve('/scans/[id]', { id: scan.id })}
										class="hover:text-accent font-mono text-xs"
									>
										{scan.target}
									</a>
								</td>
								<td class="text-content-secondary py-2 pr-4 font-mono text-xs">{scan.ports}</td>
								<td class="py-2 pr-4"><StateBadge state={scan.state} /></td>
								<td class="py-2 pr-4">
									<div class="flex items-center gap-2">
										<div class="bg-surface-overlay h-1.5 w-20 overflow-hidden rounded-full">
											<div class="bg-accent h-full rounded-full" style={`width: ${percent}%`}></div>
										</div>
										<span class="tabular text-content-muted font-mono text-xs">{percent}%</span>
									</div>
								</td>
								<td class="text-content-secondary py-2 pr-4 font-mono text-xs">
									{formatDuration(scan.started_at, scan.finished_at)}
								</td>
								<td class="text-content-muted py-2 text-xs">{formatTimestamp(scan.created_at)}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</Card>
</div>
