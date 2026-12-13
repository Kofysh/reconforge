<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { getApiToken, setApiToken } from '#lib/api/auth';
	import { ApiError } from '#lib/api/client';
	import { healthQuery } from '#lib/api/queries';
	import { cn } from '#lib/utils/cn';
	import ChevronRight from '@lucide/svelte/icons/chevron-right';
	import KeyRound from '@lucide/svelte/icons/key-round';
	import X from '@lucide/svelte/icons/x';

	const health = healthQuery();
	let tokenDialog: HTMLDialogElement;
	let tokenValue = $state('');
	let tokenError = $state('');
	const tokenRequired = $derived(health.error instanceof ApiError && health.error.status === 401);

	function openTokenDialog() {
		tokenValue = getApiToken() ?? '';
		tokenError = '';
		tokenDialog.showModal();
	}

	function saveToken(event: SubmitEvent) {
		event.preventDefault();
		if (!tokenValue.trim()) {
			tokenError = 'Saisissez le jeton défini sur le serveur.';
			return;
		}
		if (!setApiToken(tokenValue)) {
			tokenError = 'Le stockage de session est indisponible dans ce navigateur.';
			return;
		}
		window.location.reload();
	}

	function clearToken() {
		if (!setApiToken('')) {
			tokenError = 'Le stockage de session est indisponible dans ce navigateur.';
			return;
		}
		window.location.reload();
	}

	/**
	 * Fil d'Ariane.
	 *
	 * L'arborescence ne dépasse jamais trois niveaux : la racine, une section,
	 * et éventuellement l'identifiant d'un élément. Les liens sont écrits
	 * explicitement plutôt que construits à partir du chemin : `resolve` vérifie
	 * alors chaque route à la compilation, et une route renommée casse le build
	 * au lieu de produire un lien mort.
	 */
	const section = $derived(page.url.pathname.split('/').filter(Boolean)[0] ?? null);
	const detail = $derived(page.url.pathname.split('/').filter(Boolean)[1] ?? null);

	const sectionLabels: Record<string, string> = {
		scans: 'Scans',
		assets: 'Actifs',
		map: 'Cartographie',
		settings: 'Paramètres'
	};
	const sectionLabel = $derived(section ? (sectionLabels[section] ?? section) : null);

	/** L'indicateur reflète l'état réel du serveur, sans supposition. */
	const status = $derived(
		health.isPending
			? 'checking'
			: tokenRequired
				? 'unauthorized'
				: health.isError
					? 'offline'
					: (health.data?.status ?? 'offline')
	);
	const statusLabel: Record<string, string> = {
		checking: 'Vérification…',
		ok: 'Connecté',
		degraded: 'Dégradé',
		offline: 'Déconnecté',
		unauthorized: 'Jeton requis'
	};
</script>

{#snippet separator()}
	<ChevronRight class="text-content-muted h-3.5 w-3.5 shrink-0" aria-hidden="true" />
{/snippet}

{#snippet current(label: string)}
	<span class="text-content-primary truncate font-medium" aria-current="page">{label}</span>
{/snippet}

<header
	class="border-border-subtle bg-surface-base flex h-14 shrink-0 items-center justify-between gap-4 border-b px-4"
>
	<nav aria-label="Fil d'Ariane" class="flex min-w-0 items-center gap-1 text-sm">
		{#if section === null}
			{@render current("Vue d'ensemble")}
		{:else}
			<a
				href={resolve('/')}
				class="text-content-secondary hover:text-content-primary truncate transition-colors"
			>
				Vue d'ensemble
			</a>
			{@render separator()}

			{#if detail === null}
				{@render current(sectionLabel ?? '')}
			{:else if section === 'scans'}
				<a
					href={resolve('/scans')}
					class="text-content-secondary hover:text-content-primary truncate transition-colors"
				>
					Scans
				</a>
				{@render separator()}
				{@render current(detail)}
			{:else if section === 'assets'}
				<a
					href={resolve('/assets')}
					class="text-content-secondary hover:text-content-primary truncate transition-colors"
				>
					Actifs
				</a>
				{@render separator()}
				{@render current(detail)}
			{:else}
				{@render current(detail)}
			{/if}
		{/if}
	</nav>

	<div class="flex shrink-0 items-center gap-3">
		<button
			type="button"
			onclick={openTokenDialog}
			class="border-border-subtle text-content-secondary hover:text-content-primary hover:bg-surface-overlay inline-flex items-center gap-1.5 rounded border px-2.5 py-1.5 text-xs transition-colors"
			aria-label="Configurer le jeton API"
		>
			<KeyRound class="h-3.5 w-3.5" aria-hidden="true" />
			<span class="hidden sm:inline">Jeton API</span>
		</button>
		<div class="flex items-center gap-2" title={`Serveur : ${statusLabel[status]}`}>
			<span
				class={cn(
					'h-2 w-2 rounded-full',
					status === 'ok' && 'bg-success',
					status === 'degraded' && 'bg-warning',
					(status === 'offline' || status === 'unauthorized') && 'bg-danger',
					status === 'checking' && 'bg-content-muted'
				)}
				aria-hidden="true"
			></span>
			<span class="text-content-secondary text-xs">{statusLabel[status]}</span>
		</div>
	</div>
</header>

<dialog
	bind:this={tokenDialog}
	class="border-border-subtle bg-surface-base text-content-primary m-auto w-[min(90vw,28rem)] rounded-lg border p-0 shadow-2xl backdrop:bg-black/70"
	aria-labelledby="token-title"
>
	<form onsubmit={saveToken} class="space-y-4 p-5">
		<div class="flex items-start justify-between gap-4">
			<div>
				<h2 id="token-title" class="text-base font-semibold">Jeton API</h2>
				<p class="text-content-secondary mt-1 text-sm">
					Saisissez le jeton configuré sur le serveur. Il reste dans la session de cet onglet.
				</p>
			</div>
			<button
				type="button"
				onclick={() => tokenDialog.close()}
				class="text-content-secondary hover:text-content-primary rounded p-1"
				aria-label="Fermer"
			>
				<X class="h-4 w-4" aria-hidden="true" />
			</button>
		</div>
		<label for="api-token" class="block text-sm font-medium">Jeton</label>
		<input
			id="api-token"
			type="password"
			bind:value={tokenValue}
			autocomplete="off"
			spellcheck="false"
			class="border-border-subtle bg-surface-overlay text-content-primary focus:border-accent w-full rounded border px-3 py-2 font-mono text-sm outline-none"
		/>
		{#if tokenError}
			<p class="text-danger text-sm" role="alert">{tokenError}</p>
		{/if}
		<div class="flex justify-between gap-3">
			<button
				type="button"
				onclick={clearToken}
				class="text-content-secondary hover:text-content-primary text-sm"
			>
				Effacer le jeton
			</button>
			<button
				type="submit"
				class="bg-accent text-surface-base rounded px-4 py-2 text-sm font-semibold hover:opacity-90"
			>
				Enregistrer
			</button>
		</div>
	</form>
</dialog>
