<script lang="ts">
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { api, ApiError, unwrap } from '#lib/api/client';
	import { keys, scopesQuery } from '#lib/api/queries';
	import Button from '#lib/components/ui/Button.svelte';
	import { createScanSchema } from '#lib/schemas/scan';
	import { sentence } from '#lib/utils/format';
	import Play from '@lucide/svelte/icons/play';

	const scopes = scopesQuery();
	const queryClient = useQueryClient();

	let target = $state('');
	let ports = $state('22,80,443');
	let fieldErrors = $state<{ target?: string; ports?: string }>({});

	const enabledScopes = $derived((scopes.data ?? []).filter((scope) => scope.enabled));

	const start = createMutation(() => ({
		mutationFn: async (input: { target: string; ports: string }) =>
			unwrap(await api.POST('/api/v1/scans', { body: input })),
		onSuccess: async (scan) => {
			await queryClient.invalidateQueries({ queryKey: keys.scans });
			await goto(resolve('/scans/[id]', { id: scan.id }));
		}
	}));

	/**
	 * Message adapté au code d'erreur, et non au texte brut.
	 *
	 * Un refus de périmètre et une cible trop grande appellent des corrections
	 * opposées : les confondre ferait perdre du temps à l'opérateur.
	 */
	const errorMessage = $derived.by(() => {
		const error = start.error;
		if (!error) return null;
		if (error instanceof ApiError) {
			switch (error.code) {
				case 'scope_violation':
					return `${sentence(error.message)}. Choisissez une cible dans l'un des périmètres autorisés ci-dessous.`;
				case 'range_too_large':
					return `${sentence(error.message)}. Réduisez la cible ou la liste de ports.`;
				default:
					return sentence(error.message);
			}
		}
		return 'La requête a échoué. Le serveur est-il démarré ?';
	});

	function submit(event: SubmitEvent) {
		event.preventDefault();
		fieldErrors = {};
		const parsed = createScanSchema.safeParse({ target, ports });
		if (!parsed.success) {
			for (const issue of parsed.error.issues) {
				const field = issue.path[0];
				if (field === 'target' || field === 'ports') {
					fieldErrors = { ...fieldErrors, [field]: issue.message };
				}
			}
			return;
		}
		start.mutate({ target: parsed.data.target, ports: parsed.data.ports });
	}
</script>

<form onsubmit={submit} class="flex flex-col gap-4">
	<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
		<div class="flex flex-col gap-1.5">
			<label for="target" class="text-content-secondary text-xs font-medium">Cible</label>
			<input
				id="target"
				bind:value={target}
				placeholder="192.168.50.0/24"
				aria-invalid={Boolean(fieldErrors.target)}
				aria-describedby={fieldErrors.target ? 'target-error' : undefined}
				class="border-border-strong bg-surface-base placeholder:text-content-muted h-9 rounded-md border px-3 font-mono text-sm"
			/>
			{#if fieldErrors.target}
				<p id="target-error" class="text-danger text-xs">{fieldErrors.target}</p>
			{/if}
		</div>

		<div class="flex flex-col gap-1.5">
			<label for="ports" class="text-content-secondary text-xs font-medium">Ports</label>
			<input
				id="ports"
				bind:value={ports}
				placeholder="22,80,443,8000-8100"
				aria-invalid={Boolean(fieldErrors.ports)}
				aria-describedby={fieldErrors.ports ? 'ports-error' : undefined}
				class="border-border-strong bg-surface-base placeholder:text-content-muted h-9 rounded-md border px-3 font-mono text-sm"
			/>
			{#if fieldErrors.ports}
				<p id="ports-error" class="text-danger text-xs">{fieldErrors.ports}</p>
			{/if}
		</div>
	</div>

	{#if enabledScopes.length > 0}
		<div class="flex flex-wrap items-center gap-2">
			<span class="text-content-muted text-xs">Périmètres autorisés :</span>
			{#each enabledScopes as scope (scope.cidr)}
				<button
					type="button"
					onclick={() => (target = scope.cidr)}
					class="border-border-strong bg-surface-base text-content-secondary hover:border-accent hover:text-accent rounded border px-1.5 py-0.5 font-mono text-xs transition-colors"
				>
					{scope.cidr}
				</button>
			{/each}
		</div>
	{:else if !scopes.isPending}
		<p class="text-warning text-xs">
			Aucun périmètre autorisé n'est configuré. Toute cible sera refusée tant qu'aucun n'est déclaré
			dans le fichier de configuration du serveur.
		</p>
	{/if}

	{#if errorMessage}
		<p class="border-danger bg-danger-bg text-danger rounded-md border px-3 py-2 text-xs">
			{errorMessage}
		</p>
	{/if}

	<div>
		<Button type="submit" variant="primary" disabled={start.isPending}>
			<Play class="h-4 w-4" aria-hidden="true" />
			{start.isPending ? 'Démarrage…' : 'Lancer le scan'}
		</Button>
	</div>
</form>
