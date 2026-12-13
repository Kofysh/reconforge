<script lang="ts">
	import { page } from '$app/state';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import { api, ApiError, type ApiErrorBody } from '#lib/api/client';
	import { comparisonQuery, keys, scanQuery, scansQuery } from '#lib/api/queries';
	import Button from '#lib/components/ui/Button.svelte';
	import Card from '#lib/components/ui/Card.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import Skeleton from '#lib/components/ui/Skeleton.svelte';
	import StateBadge from '#lib/components/ui/StateBadge.svelte';
	import { createScanStream } from '#lib/features/scans/useScanStream.svelte';
	import {
		formatDuration,
		formatLatency,
		formatTimestamp,
		progressPercent
	} from '#lib/utils/format';
	import DoorOpen from '@lucide/svelte/icons/door-open';
	import Square from '@lucide/svelte/icons/square';

	const scanId = $derived(page.params.id ?? '');
	const scan = $derived.by(() => scanQuery(scanId));
	const queryClient = useQueryClient();

	const isActive = $derived(scan.data?.state === 'running' || scan.data?.state === 'pending');

	// Le flux n'est ouvert que pour un scan en cours, et toujours refermé :
	// c'est le nettoyage retourné par l'effet qui l'assure.
	let stream = $state<ReturnType<typeof createScanStream> | null>(null);

	$effect(() => {
		if (!isActive || !scanId) return;
		const opened = createScanStream(scanId);
		stream = opened;
		return () => {
			opened.close();
			stream = null;
			void queryClient.invalidateQueries({ queryKey: keys.scan(scanId) });
			void queryClient.invalidateQueries({ queryKey: keys.assets });
			void queryClient.invalidateQueries({ queryKey: keys.overview });
		};
	});

	// Dès que le flux annonce la fin, l'état complet est relu depuis la base.
	$effect(() => {
		if (stream?.finishedState) {
			void queryClient.invalidateQueries({ queryKey: keys.scan(scanId) });
		}
	});

	const percent = $derived(
		stream && stream.total > 0
			? progressPercent(stream.done, stream.total)
			: progressPercent(scan.data?.probes_done ?? 0, scan.data?.probes_total ?? 0)
	);

	// Comparaison avec un scan antérieur. Seuls les scans terminés sont
	// proposés : comparer avec un scan en cours donnerait un résultat partiel
	// qui changerait sous les yeux de l'utilisateur.
	const allScans = scansQuery();
	let baseline = $state<string | null>(null);
	const comparison = $derived.by(() => comparisonQuery(scanId, () => baseline));

	const candidates = $derived(
		(allScans.data ?? []).filter(
			(candidate) => candidate.id !== scanId && candidate.state === 'completed'
		)
	);

	const cancel = createMutation(() => ({
		mutationFn: async () => {
			const result = await api.POST('/api/v1/scans/{id}/cancel', {
				params: { path: { id: scanId } }
			});
			if (!result.response.ok) {
				const body = result.error as ApiErrorBody | undefined;
				throw new ApiError(
					body?.error.code ?? 'network_error',
					body?.error.message ?? "L'annulation a échoué.",
					result.response.status
				);
			}
		},
		onSuccess: () => queryClient.invalidateQueries({ queryKey: keys.scan(scanId) })
	}));
</script>

<div class="flex flex-col gap-6">
	{#if scan.isPending}
		<Skeleton class="h-24 w-full" />
	{:else if scan.isError}
		<Card>
			<p class="text-danger text-sm" role="alert">
				{scan.error instanceof ApiError && scan.error.status === 404
					? 'Scan introuvable.'
					: 'Impossible de charger ce scan. Vérifiez la connexion au serveur et réessayez.'}
			</p>
		</Card>
	{:else if scan.data}
		{@const data = scan.data}
		<div class="flex items-start justify-between gap-4">
			<div class="min-w-0">
				<h1 class="truncate font-mono text-lg font-semibold">{data.target}</h1>
				<p class="text-content-muted mt-1 font-mono text-xs">{data.id}</p>
			</div>
			<div class="flex shrink-0 items-center gap-3">
				<StateBadge state={data.state} />
				{#if isActive}
					<Button
						variant="danger"
						size="sm"
						onclick={() => cancel.mutate()}
						disabled={cancel.isPending}
					>
						<Square class="h-3.5 w-3.5" aria-hidden="true" />
						Annuler
					</Button>
				{/if}
			</div>
		</div>
		{#if cancel.isError}
			<p class="text-danger text-sm" role="alert">
				{cancel.error instanceof Error ? cancel.error.message : "L'annulation a échoué."}
			</p>
		{/if}

		<Card title="Progression">
			<div class="flex flex-col gap-3">
				<div class="flex items-center gap-3">
					<div class="bg-surface-overlay h-2 flex-1 overflow-hidden rounded-full">
						<div
							class="bg-accent h-full rounded-full transition-[width] duration-200"
							style={`width: ${percent}%`}
						></div>
					</div>
					<span class="tabular w-12 text-right font-mono text-sm">{percent}%</span>
				</div>
				<p class="text-content-secondary font-mono text-xs">
					{stream?.done ?? data.probes_done} / {stream?.total || data.probes_total} sondes
					{#if isActive}
						· <span class={stream?.connected ? 'text-success' : 'text-warning'}>
							{stream?.connected ? 'en direct' : 'reconnexion…'}
						</span>
					{/if}
				</p>
			</div>
		</Card>

		<div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
			<Card title="Détails">
				<dl class="grid grid-cols-2 gap-x-4 gap-y-3 text-sm">
					<dt class="text-content-secondary">Ports</dt>
					<dd class="font-mono text-xs">{data.ports}</dd>
					<dt class="text-content-secondary">Créé le</dt>
					<dd class="text-xs">{formatTimestamp(data.created_at)}</dd>
					<dt class="text-content-secondary">Démarré le</dt>
					<dd class="text-xs">{formatTimestamp(data.started_at)}</dd>
					<dt class="text-content-secondary">Terminé le</dt>
					<dd class="text-xs">{formatTimestamp(data.finished_at)}</dd>
					<dt class="text-content-secondary">Durée</dt>
					<dd class="font-mono text-xs">{formatDuration(data.started_at, data.finished_at)}</dd>
					{#if data.error_kind}
						<dt class="text-content-secondary">Cause de l'échec</dt>
						<dd class="text-danger font-mono text-xs">{data.error_kind}</dd>
					{/if}
				</dl>
			</Card>

			<Card
				title="Ports ouverts trouvés"
				description={isActive
					? 'Mise à jour en direct'
					: "L'inventaire complet se trouve sur la page Actifs"}
			>
				{#if (stream?.openPorts ?? []).length === 0}
					<EmptyState
						icon={DoorOpen}
						title={isActive ? "Aucun port ouvert pour l'instant" : 'Aucun port ouvert dans ce flux'}
						description={isActive
							? 'Les résultats apparaissent ici au fil du scan.'
							: "Les résultats en direct ne sont capturés que pendant que la page est ouverte. L'inventaire, lui, conserve tout."}
					/>
				{:else}
					<ul class="divide-border-subtle flex max-h-64 flex-col divide-y overflow-y-auto">
						{#each stream?.openPorts ?? [] as found (`${found.address}:${found.port}`)}
							<li class="flex items-center justify-between gap-3 py-1.5 font-mono text-xs">
								<span>{found.address}<span class="text-content-muted">:</span>{found.port}</span>
								<span class="text-content-muted">{formatLatency(found.latencyUs)}</span>
							</li>
						{/each}
					</ul>
				{/if}
			</Card>
		</div>

		<Card
			title="Comparer avec un autre scan"
			description="Seuls les scans terminés peuvent être comparés"
		>
			{#if allScans.isPending}
				<Skeleton class="h-20 w-full" />
			{:else if allScans.isError}
				<p class="text-danger text-sm" role="alert">
					Impossible de charger les scans de référence. Vérifiez la connexion au serveur et
					réessayez.
				</p>
			{:else if candidates.length === 0}
				<EmptyState
					icon={DoorOpen}
					title="Aucun autre scan terminé"
					description="Lancez un second scan sur la même cible pour voir ce qui a changé."
				/>
			{:else}
				<label class="flex items-center gap-2 text-xs">
					<span class="text-content-secondary">Référence</span>
					<select
						bind:value={baseline}
						class="border-border-strong bg-surface-base h-8 rounded-md border px-2 font-mono text-xs"
					>
						<option value={null}>Choisir un scan…</option>
						{#each candidates as candidate (candidate.id)}
							<option value={candidate.id}>
								{candidate.target} · {formatTimestamp(candidate.created_at)}
							</option>
						{/each}
					</select>
				</label>

				{#if comparison.isPending && baseline}
					<Skeleton class="mt-3 h-20 w-full" />
				{:else if comparison.isError && baseline}
					<p class="text-danger mt-3 text-sm" role="alert">
						Impossible de comparer ces scans. Vérifiez leur état et réessayez.
					</p>
				{:else if comparison.data}
					{@const diff = comparison.data}
					{#if diff.total_changes === 0}
						<p class="text-content-secondary mt-3 text-sm">Rien n'a changé entre les deux scans.</p>
					{:else}
						<div class="mt-3 flex flex-col gap-3 text-xs">
							{#if diff.new_assets.length > 0}
								<div>
									<p class="text-state-open font-medium">
										Nouvelles machines ({diff.new_assets.length})
									</p>
									<p class="mt-1 font-mono">
										{diff.new_assets.map((entry) => entry.address).join(', ')}
									</p>
								</div>
							{/if}
							{#if diff.unseen_assets.length > 0}
								<div>
									<p class="text-state-filtered font-medium">
										Non revues ({diff.unseen_assets.length})
									</p>
									<p class="mt-1 font-mono">
										{diff.unseen_assets.map((entry) => entry.address).join(', ')}
									</p>
									<p class="text-content-muted mt-1">
										Non revue ne veut pas dire disparue : la machine peut être éteinte, filtrée, ou
										simplement muette sur les ports sondés.
									</p>
								</div>
							{/if}
							{#if diff.opened_ports.length > 0}
								<div>
									<p class="text-state-open font-medium">
										Ports nouvellement ouverts ({diff.opened_ports.length})
									</p>
									<p class="mt-1 font-mono">
										{diff.opened_ports.map((entry) => `${entry.address}:${entry.port}`).join(', ')}
									</p>
								</div>
							{/if}
							{#if diff.closed_ports.length > 0}
								<div>
									<p class="text-content-secondary font-medium">
										Ports qui ne sont plus ouverts ({diff.closed_ports.length})
									</p>
									<p class="mt-1 font-mono">
										{diff.closed_ports.map((entry) => `${entry.address}:${entry.port}`).join(', ')}
									</p>
								</div>
							{/if}
							{#if diff.service_changes.length > 0}
								<div>
									<p class="text-warning font-medium">
										Changements de service ({diff.service_changes.length})
									</p>
									<ul class="mt-1 flex flex-col gap-0.5 font-mono">
										{#each diff.service_changes as change (`${change.address}:${change.port}`)}
											<li>
												{change.address}:{change.port} — {change.before} → {change.after}
											</li>
										{/each}
									</ul>
								</div>
							{/if}
						</div>
					{/if}
				{/if}
			{/if}
		</Card>
	{/if}
</div>
