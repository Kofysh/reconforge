<script lang="ts">
	import type { AssetView } from '#lib/api/client';
	import type { Core, ElementDefinition } from 'cytoscape';
	import {
		siAlpinelinux,
		siApple,
		siCentos,
		siCisco,
		siDebian,
		siFedora,
		siFreebsd,
		siJunipernetworks,
		siLinux,
		siMikrotik,
		siOpenbsd,
		siRaspberrypi,
		siRedhat,
		siUbuntu
	} from 'simple-icons';
	import type { SimpleIcon } from 'simple-icons';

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
	const scopeLogo = `data:image/svg+xml,${encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#b8dbff" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M12 8v4M5 16v-4h14v4"/></svg>')}`;

	const icons: Record<string, SimpleIcon> = {
		'Raspberry Pi OS': siRaspberrypi,
		Ubuntu: siUbuntu,
		Debian: siDebian,
		CentOS: siCentos,
		Fedora: siFedora,
		Alpine: siAlpinelinux,
		'Red Hat': siRedhat,
		FreeBSD: siFreebsd,
		OpenBSD: siOpenbsd,
		macOS: siApple,
		MikroTik: siMikrotik,
		Cisco: siCisco,
		Juniper: siJunipernetworks,
		Linux: siLinux
	};

	function logoFor(asset: AssetView): string {
		if (asset.os_family === 'windows') {
			const windows =
				'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#67b7ff"><path d="M1 4.2 10.2 3v8H1zm10.2-1.3L23 1v10H11.2zM1 12h9.2v8L1 18.8zm10.2 0H23v10l-11.8-1.9z"/></svg>';
			return `data:image/svg+xml,${encodeURIComponent(windows)}`;
		}
		const icon =
			icons[asset.os_detail ?? ''] ??
			(asset.os_family === 'linux' ? siLinux : asset.os_family === 'bsd' ? siFreebsd : undefined);
		if (icon) {
			return `data:image/svg+xml,${encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#e8f4ff"><path d="${icon.path}"/></svg>`)}`;
		}
		const device =
			'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#b4ced5" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/></svg>';
		return `data:image/svg+xml,${encodeURIComponent(device)}`;
	}

	/** Construit les nœuds et arêtes à partir de l'inventaire. */
	function buildElements(list: AssetView[]): ElementDefinition[] {
		// Un enregistrement plutôt qu'un `Set` : cette structure est locale à la
		// fonction et n'a rien de réactif.
		const seen: Record<string, true> = {};
		const elements: ElementDefinition[] = [];

		for (const asset of list) {
			const subnet = asset.subnet ?? 'Périmètre inconnu';
			if (!seen[subnet]) {
				seen[subnet] = true;
				elements.push({
					data: { id: `scope:${subnet}`, label: subnet, kind: 'scope', image: scopeLogo }
				});
			}
			elements.push({
				data: {
					id: `asset:${asset.id}`,
					assetId: asset.id,
					label: asset.address,
					kind: 'asset',
					image: logoFor(asset),
					os: asset.os_detail ?? 'Système inconnu',
					hostname: asset.hostname ?? '',
					openPorts: asset.open_ports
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
		const elements = buildElements(assets);
		let instance: Core | null = null;
		let disposed = false;

		void (async () => {
			const cytoscape = (await import('cytoscape')).default;
			if (disposed) return;
			instance = cytoscape({
				container: target,
				elements,
				style: [
					{
						selector: 'node[kind="scope"]',
						style: {
							'background-color': '#203d62',
							'background-image': 'data(image)',
							'background-fit': 'contain',
							'background-width': '28px',
							'background-height': '28px',
							label: 'data(label)',
							color: '#dceafd',
							'font-family': 'JetBrains Mono Variable, monospace',
							'font-size': '12px',
							'text-valign': 'top',
							'text-margin-y': -8,
							width: 56,
							height: 56,
							shape: 'round-rectangle',
							'border-width': 2,
							'border-color': '#579ef0'
						}
					},
					{
						selector: 'node[kind="asset"]',
						style: {
							'background-opacity': 0,
							'background-image': 'data(image)',
							'background-fit': 'contain',
							'background-width': '46px',
							'background-height': '46px',
							'border-width': 0,
							'overlay-opacity': 0,
							label: 'data(label)',
							color: '#d7e4e8',
							'font-family': 'JetBrains Mono Variable, monospace',
							'font-size': '11px',
							'text-valign': 'bottom',
							'text-margin-y': 9,
							'text-wrap': 'wrap',
							'text-max-width': '130px',
							width: 58,
							height: 58,
							shape: 'rectangle'
						}
					},
					{
						selector: 'edge',
						style: {
							width: 2,
							'line-color': '#426681',
							'curve-style': 'bezier',
							'line-style': 'dashed'
						}
					},
					{
						selector: ':selected',
						style: { 'border-width': 4, 'border-color': '#ffffff' }
					}
				],
				layout: {
					name: 'breadthfirst',
					roots: [
						...new Set(assets.map((asset) => `scope:${asset.subnet ?? 'Périmètre inconnu'}`))
					],
					directed: true,
					spacingFactor: 1.5,
					padding: 80
				},
				minZoom: 0.3,
				maxZoom: 1.2,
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

<div
	bind:this={container}
	class="network-canvas h-[36rem] w-full rounded-lg border border-sky-900/50 bg-[#101c29]"
	role="img"
	aria-label="Carte logique des appareils avec port ouvert, regroupés par périmètre et illustrés par leur système identifié"
></div>

<style>
	.network-canvas {
		background-image:
			radial-gradient(circle at 50% 45%, rgb(34 79 105 / 25%), transparent 58%),
			linear-gradient(rgb(75 116 142 / 9%) 1px, transparent 1px),
			linear-gradient(90deg, rgb(75 116 142 / 9%) 1px, transparent 1px);
		background-size:
			auto,
			32px 32px,
			32px 32px;
	}
</style>
