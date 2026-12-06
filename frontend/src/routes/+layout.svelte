<script lang="ts">
	import '../app.css';
	import type { Snippet } from 'svelte';
	import { QueryClient, QueryClientProvider } from '@tanstack/svelte-query';
	import Sidebar from '#lib/components/Sidebar.svelte';
	import TopBar from '#lib/components/TopBar.svelte';

	let { children }: { children: Snippet } = $props();

	// Le cache de TanStack Query *est* le magasin des données distantes :
	// aucun store global ne les duplique.
	const queryClient = new QueryClient({
		defaultOptions: {
			queries: {
				staleTime: 5_000,
				retry: 1,
				refetchOnWindowFocus: false
			}
		}
	});

	// Préférence par visiteur, sans valeur métier : le stockage local convient.
	// Son indisponibilité — navigation privée, stockage refusé — ne doit jamais
	// empêcher l'application de s'afficher, d'où les try/catch.
	// La lecture se fait à l'initialisation et non dans un effet : deux effets,
	// l'un lisant et l'autre écrivant, se contrediraient à chaque rendu.
	function readCollapsed(): boolean {
		try {
			return localStorage.getItem('reconforge:sidebar-collapsed') === 'true';
		} catch {
			return false;
		}
	}

	let collapsed = $state(readCollapsed());

	$effect(() => {
		try {
			localStorage.setItem('reconforge:sidebar-collapsed', String(collapsed));
		} catch {
			// Sans conséquence : la préférence ne sera simplement pas retenue.
		}
	});
</script>

<QueryClientProvider client={queryClient}>
	<div class="flex h-screen overflow-hidden">
		<Sidebar bind:collapsed />
		<div class="flex min-w-0 flex-1 flex-col">
			<TopBar />
			<main class="flex-1 overflow-y-auto p-6">
				{@render children()}
			</main>
		</div>
	</div>
</QueryClientProvider>
