<script lang="ts">
	import { resolve } from '$app/paths';
	import { overviewQuery, scansQuery } from '#lib/api/queries';
	import Card from '#lib/components/ui/Card.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import Skeleton from '#lib/components/ui/Skeleton.svelte';
	import StatCard from '#lib/components/ui/StatCard.svelte';
	import StateBadge from '#lib/components/ui/StateBadge.svelte';
	import { formatTimestamp } from '#lib/utils/format';
	import Activity from '@lucide/svelte/icons/activity';
	import CheckCircle from '@lucide/svelte/icons/circle-check';
	import DoorOpen from '@lucide/svelte/icons/door-open';
	import Server from '@lucide/svelte/icons/server';
	import Wrench from '@lucide/svelte/icons/wrench';

	const overview = overviewQuery();
	const scans = scansQuery();

	const recent = $derived((scans.data ?? []).slice(0, 5));

	// Clés stables pour les squelettes de chargement : un index d'`Array(n)`
	// laisserait une variable de boucle inutilisée.
	const placeholders = [0, 1, 2];
</script>

<div class="flex flex-col gap-6">
	<div>
		<h1 class="text-lg font-semibold">Vue d'ensemble</h1>
		<p class="text-content-secondary mt-1 text-sm">
			Les chiffres ci-dessous proviennent uniquement des observations collectées.
		</p>
	</div>

	{#if overview.isError}
		<Card>
			<p class="text-danger text-sm">
				Impossible de charger les statistiques. Le serveur est-il démarré ?
			</p>
		</Card>
	{:else}
		<div class="grid grid-cols-2 gap-4 lg:grid-cols-5">
			<StatCard
				label="Actifs recensés"
				value={overview.data?.total_assets}
				icon={Server}
				loading={overview.isPending}
			/>
			<StatCard
				label="Ports ouverts"
				value={overview.data?.open_ports}
				icon={DoorOpen}
				loading={overview.isPending}
			/>
			<StatCard
				label="Services"
				value={overview.data?.detected_services}
				icon={Wrench}
				loading={overview.isPending}
				hint="Annoncés par le service lui-même"
			/>
			<StatCard
				label="Scans terminés"
				value={overview.data?.completed_scans}
				icon={CheckCircle}
				loading={overview.isPending}
			/>
			<StatCard
				label="Scans actifs"
				value={overview.data?.active_scans}
				icon={Activity}
				loading={overview.isPending}
			/>
		</div>
	{/if}

	<div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
		<Card title="Scans récents" description="Les cinq derniers, du plus récent au plus ancien">
			{#if scans.isPending}
				<div class="flex flex-col gap-2">
					{#each placeholders as key (key)}
						<Skeleton class="h-10 w-full" />
					{/each}
				</div>
			{:else if recent.length === 0}
				<EmptyState
					icon={Activity}
					title="Aucun scan pour l'instant"
					description="Lancez votre premier scan depuis la page Scans pour commencer à découvrir les actifs du réseau."
				/>
			{:else}
				<ul class="divide-border-subtle flex flex-col divide-y">
					{#each recent as scan (scan.id)}
						<li class="flex items-center justify-between gap-3 py-2 first:pt-0 last:pb-0">
							<a
								href={resolve('/scans/[id]', { id: scan.id })}
								class="text-content-primary hover:text-accent min-w-0 flex-1 truncate font-mono text-xs"
							>
								{scan.target}
							</a>
							<span class="text-content-muted shrink-0 text-xs">
								{formatTimestamp(scan.created_at)}
							</span>
							<StateBadge state={scan.state} />
						</li>
					{/each}
				</ul>
			{/if}
		</Card>

		<Card
			title="Ports ouverts les plus fréquents"
			description="Nombre de machines exposant chaque port"
		>
			{#if overview.isPending}
				<Skeleton class="h-32 w-full" />
			{:else if (overview.data?.top_ports ?? []).length === 0}
				<EmptyState
					icon={DoorOpen}
					title="Aucun port ouvert observé"
					description="Ce graphique se remplit dès qu'un scan a trouvé des ports ouverts."
				/>
			{:else}
				<ul class="flex flex-col gap-2">
					{#each overview.data?.top_ports ?? [] as entry (entry.port)}
						{@const widest = overview.data?.top_ports?.[0]?.hosts ?? 1}
						<li class="flex items-center gap-3">
							<span class="tabular text-content-primary w-14 shrink-0 font-mono text-xs">
								{entry.port}
							</span>
							<div class="bg-surface-overlay h-2 flex-1 overflow-hidden rounded-full">
								<div
									class="bg-accent h-full rounded-full"
									style={`width: ${Math.round((entry.hosts / widest) * 100)}%`}
								></div>
							</div>
							<span
								class="tabular text-content-secondary w-8 shrink-0 text-right font-mono text-xs"
							>
								{entry.hosts}
							</span>
						</li>
					{/each}
				</ul>
			{/if}
		</Card>
	</div>
</div>
