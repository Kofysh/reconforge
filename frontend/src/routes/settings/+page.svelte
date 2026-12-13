<script lang="ts">
	import { scopesQuery, settingsQuery } from '#lib/api/queries';
	import Card from '#lib/components/ui/Card.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import Skeleton from '#lib/components/ui/Skeleton.svelte';
	import ShieldCheck from '@lucide/svelte/icons/shield-check';

	const settings = settingsQuery();
	const scopes = scopesQuery();
</script>

<div class="flex flex-col gap-6">
	<div>
		<h1 class="text-lg font-semibold">Paramètres</h1>
		<p class="text-content-secondary mt-1 text-sm">
			Lecture seule. Tout ce qui figure ici provient du fichier de configuration du serveur.
		</p>
	</div>

	<Card title="Périmètres autorisés" description="Les seules cibles que ReconForge peut sonder">
		{#if scopes.isPending}
			<Skeleton class="h-20 w-full" />
		{:else if scopes.isError}
			<p class="text-danger text-sm" role="alert">
				Impossible de charger les périmètres autorisés. Vérifiez la connexion au serveur.
			</p>
		{:else if (scopes.data ?? []).length === 0}
			<EmptyState
				icon={ShieldCheck}
				title="Aucun périmètre autorisé"
				description="Toute cible est refusée. Déclarez des périmètres dans reconforge.toml puis redémarrez le serveur."
			/>
		{:else}
			<ul class="divide-border-subtle flex flex-col divide-y">
				{#each scopes.data ?? [] as scope (scope.cidr)}
					<li class="flex items-center justify-between gap-4 py-2 first:pt-0 last:pb-0">
						<span class="font-mono text-sm">{scope.cidr}</span>
						<span class="text-content-secondary flex-1 truncate text-xs">{scope.label ?? ''}</span>
						<span
							class="rounded px-1.5 py-0.5 font-mono text-xs {scope.enabled
								? 'bg-state-open-bg text-state-open'
								: 'bg-surface-overlay text-content-muted'}"
						>
							{scope.enabled ? 'actif' : 'désactivé'}
						</span>
					</li>
				{/each}
			</ul>
		{/if}
		<p class="text-content-muted mt-3 text-xs">
			Les périmètres ne peuvent pas être modifiés depuis cette interface. Changer ce que ReconForge
			a le droit de sonder relève de l'administration système, pas de l'interface.
		</p>
	</Card>

	<Card
		title="Limites du moteur"
		description="Plafonds fixés par le serveur, qu'une requête ne peut pas dépasser"
	>
		{#if settings.isPending}
			<Skeleton class="h-40 w-full" />
		{:else if settings.isError}
			<p class="text-danger text-sm">Impossible de charger les paramètres.</p>
		{:else if settings.data}
			{@const data = settings.data}
			<dl class="grid grid-cols-1 gap-x-8 gap-y-3 text-sm sm:grid-cols-2">
				<div class="flex justify-between gap-4">
					<dt class="text-content-secondary">Version</dt>
					<dd class="font-mono text-xs">{data.version}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-secondary">Adresses max. par scan</dt>
					<dd class="tabular font-mono text-xs">{data.max_addresses_per_scan}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-secondary">Sondes max. par scan</dt>
					<dd class="tabular font-mono text-xs">{data.max_probes_per_scan}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-secondary">Concurrence par défaut</dt>
					<dd class="tabular font-mono text-xs">{data.default_concurrency}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-secondary">Concurrence max.</dt>
					<dd class="tabular font-mono text-xs">{data.max_concurrency}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-secondary">Délai de connexion</dt>
					<dd class="tabular font-mono text-xs">{data.connect_timeout_ms} ms</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-secondary">Débit maximal</dt>
					<dd class="tabular font-mono text-xs">
						{data.connection_attempts_per_second} conn./s
					</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-secondary">Scans simultanés</dt>
					<dd class="tabular font-mono text-xs">{data.max_concurrent_scans}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-secondary">Authentification</dt>
					<dd class="font-mono text-xs">
						{data.authentication_required ? 'jeton requis' : 'boucle locale uniquement'}
					</dd>
				</div>
			</dl>
		{/if}
	</Card>
</div>
