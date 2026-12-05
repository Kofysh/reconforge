<script lang="ts">
	import type { AssetView } from '#lib/api/client';
	import type { Core, ElementDefinition } from 'cytoscape';

	/**
	 * Cartographie des actifs découverts.
	 *
	 * # Ce que ce graphe montre, et ce qu'il ne montre pas
	 *
	 * Un scan TCP connect ne révèle **aucun lien physique** entre machines. Ce
	 * graphe est donc un regroupement **logique** par périmètre autorisé, et
	 * non une topologie observée. Dessiner des liens entre machines
	 * reviendrait à inventer une information que le scan n'a pas produite,
	 * ce que le cahier des charges interdit explicitement.
	 *
	 * La légende le dit à l'écran, pas seulement dans la documentation.
	 */
	let { assets, onselect }: { assets: AssetView[]; onselect?: (id: number) => void } = $props();

	let container = $state<HTMLDivElement | null>(null);
	let cy = $state<Core | null>(null);

	/** Construit les nœuds et arêtes à partir de l'inventaire. */
	function buildElements(list: AssetView[]): ElementDefinition[] {
		// Un enregistrement plutôt qu'un `Set` : cette structure est locale à la
		// fonction et n'a rien de réactif.
		const seen: Record<string, true> = {};
		const elements: ElementDefinition[] = [];

		for (const asset of list) {
			const subnet = asset.subnet ?? 'unknown scope';
			if (!seen[subnet]) {
				seen[subnet] = true;
				elements.push({ data: { id: `scope:${subnet}`, label: subnet, kind: 'scope' } });
			}
			elements.push({
				data: {
					id: `asset:${asset.id}`,
					assetId: asset.id,
					label: asset.address,
					kind: 'asset',
					open: asset.open_ports
				}
			});
			elements.push({
				data: {
					id: `link:${asset.id}`,
					source: `scope:${subnet}`,
					target: `asset:${asset.id}`
				}
			});
		}
		return elements;
	}

	// Cytoscape pèse lourd : importé dynamiquement, il ne charge que sur cette
	// page et n'alourdit pas le lot initial de l'application.
	$effect(() => {
		if (!container) return;
		const target = container;
		let instance: Core | null = null;
		let disposed = false;

		void (async () => {
			const cytoscape = (await import('cytoscape')).default;
			if (disposed) return;
			instance = cytoscape({
				container: target,
				elements: buildElements(assets),
				style: [
					{
						selector: 'node[kind="scope"]',
						style: {
							'background-color': '#3b82f6',
							label: 'data(label)',
							color: '#e4e4e7',
							'font-family': 'JetBrains Mono Variable, monospace',
							'font-size': '11px',
							'text-valign': 'bottom',
							'text-margin-y': 6,
							width: 36,
							height: 36,
							shape: 'round-rectangle'
						}
					},
					{
						selector: 'node[kind="asset"]',
						style: {
							'background-color': '#10b981',
							label: 'data(label)',
							color: '#a1a1aa',
							'font-family': 'JetBrains Mono Variable, monospace',
							'font-size': '10px',
							'text-valign': 'bottom',
							'text-margin-y': 4,
							width: 18,
							height: 18
						}
					},
					{
						selector: 'node[kind="asset"][open = 0]',
						style: { 'background-color': '#52525b' }
					},
					{
						selector: 'edge',
						style: {
							width: 1,
							'line-color': '#3f3f46',
							'curve-style': 'straight'
						}
					},
					{
						selector: ':selected',
						style: { 'border-width': 2, 'border-color': '#60a5fa' }
					}
				],
				layout: {
					name: 'concentric',
					concentric: (node) => (node.data('kind') === 'scope' ? 10 : 1),
					minNodeSpacing: 40
				},
				wheelSensitivity: 0.2
			});

			instance.on('tap', 'node[kind="asset"]', (event) => {
				const id = event.target.data('assetId') as number | undefined;
				if (typeof id === 'number') onselect?.(id);
			});

			cy = instance;
		})();

		// Libération impérative : sans `destroy()`, naviguer dix fois entre
		// les pages laisserait dix instances vivantes, avec leurs écouteurs de
		// redimensionnement.
		return () => {
			disposed = true;
			instance?.destroy();
			instance = null;
			cy = null;
		};
	});

	export function fit() {
		cy?.fit(undefined, 40);
	}
</script>

<div bind:this={container} class="bg-surface-base h-[32rem] w-full rounded-md"></div>
