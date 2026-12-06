<script lang="ts">
	import { page } from '$app/state';
	import { assetPortsQuery, assetsQuery } from '#lib/api/queries';
	import Card from '#lib/components/ui/Card.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import Skeleton from '#lib/components/ui/Skeleton.svelte';
	import StateBadge from '#lib/components/ui/StateBadge.svelte';
	import { formatLatency, formatTimestamp } from '#lib/utils/format';
	import { confidenceLabel } from '#lib/utils/labels';
	import DoorOpen from '@lucide/svelte/icons/door-open';

	const assetId = $derived(Number(page.params.id ?? '0'));
	const assets = assetsQuery();
	const ports = $derived.by(() => assetPortsQuery(assetId));

	const asset = $derived((assets.data ?? []).find((candidate) => candidate.id === assetId));

	/**
	 * Met en forme un service : nom, logiciel et version lorsqu'ils sont connus.
	 *
	 * La table des services usuels vit désormais dans le domaine, côté serveur.
	 * La dupliquer ici la ferait diverger.
	 */
	function describe(service: { name: string; product?: string | null; version?: string | null }) {
		return [service.name, service.product, service.version].filter(Boolean).join(' ');
	}
</script>

<div class="flex flex-col gap-6">
	{#if assets.isPending}
		<Skeleton class="h-20 w-full" />
	{:else if !asset}
		<Card><p class="text-danger text-sm">Actif introuvable.</p></Card>
	{:else}
		<div>
			<h1 class="font-mono text-lg font-semibold">{asset.address}</h1>
			<p class="text-content-secondary mt-1 text-sm">
				{asset.hostname ?? "Aucun nom d'hôte résolu"}
			</p>
		</div>

		<div class="grid grid-cols-1 gap-4 lg:grid-cols-3">
			<Card title="Identité" class="lg:col-span-1">
				<dl class="grid grid-cols-2 gap-x-4 gap-y-3 text-sm">
					<dt class="text-content-secondary">Adresse</dt>
					<dd class="font-mono text-xs">{asset.address}</dd>
					<dt class="text-content-secondary">Nom d'hôte</dt>
					<dd class="text-xs">{asset.hostname ?? '—'}</dd>
					<dt class="text-content-secondary">MAC</dt>
					<dd class="font-mono text-xs">{asset.mac ?? '—'}</dd>
					<dt class="text-content-secondary">Périmètre</dt>
					<dd class="font-mono text-xs">{asset.subnet ?? '—'}</dd>
					<dt class="text-content-secondary">Première observation</dt>
					<dd class="text-xs">{formatTimestamp(asset.first_seen_at)}</dd>
					<dt class="text-content-secondary">Dernière observation</dt>
					<dd class="text-xs">{formatTimestamp(asset.last_seen_at)}</dd>
				</dl>
			</Card>

			<Card
				title="Ports observés"
				description="Toutes les observations, de la plus récente à la plus ancienne"
				class="lg:col-span-2"
			>
				{#if ports.isPending}
					<Skeleton class="h-32 w-full" />
				{:else if (ports.data ?? []).length === 0}
					<EmptyState icon={DoorOpen} title="Aucune observation de port enregistrée" />
				{:else}
					<table class="w-full text-left text-sm">
						<thead class="border-border-subtle text-content-secondary border-b text-xs">
							<tr>
								<th scope="col" class="py-2 pr-4 font-medium">Port</th>
								<th scope="col" class="py-2 pr-4 font-medium">État</th>
								<th scope="col" class="py-2 pr-4 font-medium">Service</th>
								<th scope="col" class="py-2 pr-4 font-medium">Latence</th>
								<th scope="col" class="py-2 font-medium">Observé le</th>
							</tr>
						</thead>
						<tbody class="divide-border-subtle divide-y">
							{#each ports.data ?? [] as port (`${port.port}-${port.observed_at}`)}
								<tr>
									<td class="tabular py-2 pr-4 font-mono text-xs">{port.port}</td>
									<td class="py-2 pr-4"><StateBadge state={port.state} /></td>
									<td class="py-2 pr-4">
										{#if port.services.length === 0}
											<span class="text-content-muted text-xs">—</span>
										{:else}
											<div class="flex flex-col gap-1">
												{#each port.services as service (service.source)}
													{@const observed = service.confidence === 'observed'}
													<span class="flex items-center gap-1.5">
														<span class="text-content-secondary font-mono text-xs">
															{describe(service)}
														</span>
														<span
															class="rounded px-1 py-0.5 text-[10px] {observed
																? 'bg-state-open-bg text-state-open'
																: 'bg-surface-overlay text-content-muted'}"
															title={observed
																? "Lu dans les données que le service a envoyées de lui-même. ReconForge n'a rien envoyé."
																: "Déduit du seul numéro de port. Rien n'empêche un autre service d'y écouter."}
														>
															{confidenceLabel(service.confidence)}
														</span>
													</span>
												{/each}
											</div>
										{/if}
									</td>
									<td class="text-content-secondary py-2 pr-4 font-mono text-xs">
										{formatLatency(port.latency_us)}
									</td>
									<td class="text-content-muted py-2 text-xs">
										{formatTimestamp(port.observed_at)}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
					{#each (ports.data ?? []).filter((port) => port.certificate) as port (port.port)}
						{@const cert = port.certificate!}
						<div class="border-border-subtle mt-4 rounded-md border p-3">
							<div class="flex flex-wrap items-center gap-2">
								<span class="text-content-primary font-mono text-xs">
									Certificat TLS sur le port {port.port}
								</span>
								{#if cert.self_signed}
									<span
										class="bg-state-filtered-bg text-state-filtered rounded px-1 py-0.5 text-[10px]"
										title="Le sujet et l'émetteur sont identiques : rien ne garantit ce certificat."
									>
										auto-signé
									</span>
								{/if}
								{#if cert.expired}
									<span class="bg-danger-bg text-danger rounded px-1 py-0.5 text-[10px]">
										expiré
									</span>
								{/if}
							</div>
							<dl class="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
								<dt class="text-content-secondary">Sujet</dt>
								<dd class="font-mono break-all">{cert.subject}</dd>
								<dt class="text-content-secondary">Émetteur</dt>
								<dd class="font-mono break-all">{cert.issuer}</dd>
								<dt class="text-content-secondary">Validité</dt>
								<dd class="font-mono">{cert.not_before} → {cert.not_after}</dd>
								{#if cert.subject_alt_names.length > 0}
									<dt class="text-content-secondary">Noms alternatifs</dt>
									<dd class="font-mono break-all">{cert.subject_alt_names.join(', ')}</dd>
								{/if}
							</dl>
						</div>
					{/each}

					<p class="text-content-muted mt-3 text-xs">
						<span class="text-state-open font-medium">observé</span> signifie que le service s'est
						annoncé de lui-même et que ReconForge a lu ce qu'il envoyait, sans rien lui répondre.
						<span class="font-medium">supposé</span> signifie que le service a été déduit du seul numéro
						de port — rien n'empêche un autre service d'y écouter.
					</p>
				{/if}
			</Card>
		</div>
	{/if}
</div>
