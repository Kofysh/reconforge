<script lang="ts">
	import { page } from '$app/state';
	import { assetPortsQuery, assetsQuery } from '#lib/api/queries';
	import Card from '#lib/components/ui/Card.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import Skeleton from '#lib/components/ui/Skeleton.svelte';
	import StateBadge from '#lib/components/ui/StateBadge.svelte';
	import { formatLatency, formatTimestamp } from '#lib/utils/format';
	import { confidenceLabel, osFamilyLabel, severityLabel } from '#lib/utils/labels';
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

	/** Couleur d'une gravité. Critique et élevée se distinguent du reste. */
	function severityClass(severity: string): string {
		if (severity === 'critical' || severity === 'high') return 'bg-danger-bg text-danger';
		if (severity === 'medium') return 'bg-state-filtered-bg text-state-filtered';
		return 'bg-surface-overlay text-content-muted';
	}
</script>

<div class="flex flex-col gap-6">
	{#if assets.isPending}
		<Skeleton class="h-20 w-full" />
	{:else if assets.isError}
		<Card>
			<p class="text-danger text-sm" role="alert">
				Impossible de charger l'actif. Vérifiez la connexion au serveur et réessayez.
			</p>
		</Card>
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
					<dt class="text-content-secondary">Système</dt>
					<dd class="text-xs">
						{#if asset.os_detail}
							<span>{asset.os_detail}</span>
							{#if asset.os_family}
								<span class="text-content-muted"> ({osFamilyLabel(asset.os_family)})</span>
							{/if}
							{#if asset.os_confidence}
								<span
									class="bg-state-open-bg text-state-open ml-1 rounded px-1 py-0.5 text-[10px]"
									title="Indice lu dans une bannière. Aucune empreinte de pile TCP."
								>
									{confidenceLabel(asset.os_confidence)}
								</span>
							{/if}
						{:else}
							<span
								class="text-content-muted"
								title="Aucune bannière n'a nommé un système. Un numéro de port ne suffit pas."
							>
								—
							</span>
						{/if}
					</dd>
					<dt class="text-content-secondary">ICMP</dt>
					<dd class="text-xs">
						{#if asset.icmp_state}
							<StateBadge state={asset.icmp_state} />
						{:else}
							<span
								class="text-content-muted"
								title="Le TCP avait déjà répondu : aucune sonde ICMP n'a été émise."
							>
								—
							</span>
						{/if}
					</dd>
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
				{:else if ports.isError}
					<p class="text-danger text-sm" role="alert">
						Impossible de charger les ports observés. Vérifiez la connexion au serveur et réessayez.
					</p>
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
							{#each ports.data ?? [] as port, index (index)}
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
					{#each (ports.data ?? []).filter((port) => port.certificate) as port, index (index)}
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

		<Card
			title="Avis du catalogue"
			description="Correspondances entre une version lue et un catalogue embarqué, volontairement incomplet. Un avis décrit l'impact, pas un mode opératoire. L'absence d'avis ne signifie pas que le logiciel est sain."
		>
			{#if asset.cves.length === 0}
				<p class="text-content-muted text-sm">
					Aucun avis pour les versions observées sur cette machine.
				</p>
			{:else}
				<ul class="flex flex-col gap-3">
					{#each asset.cves as cve (`${cve.cve_id}-${cve.product}-${cve.version}`)}
						<li class="border-border-subtle rounded-md border p-3">
							<div class="flex flex-wrap items-center gap-2">
								<span class="font-mono text-xs">{cve.cve_id}</span>
								<span class="rounded px-1 py-0.5 text-[10px] {severityClass(cve.severity)}">
									{severityLabel(cve.severity)}
								</span>
								<span class="text-content-secondary font-mono text-xs">
									{cve.product}
									{cve.version}
								</span>
							</div>
							<p class="text-content-secondary mt-2 text-xs">{cve.summary}</p>
						</li>
					{/each}
				</ul>
			{/if}
		</Card>
	{/if}
</div>
