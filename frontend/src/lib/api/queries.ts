import { createQuery } from '@tanstack/svelte-query';
import { api, unwrap } from './client';
import { fetchAllPages } from './pagination';

/**
 * Clés de cache, centralisées.
 *
 * Les regrouper ici évite qu'une invalidation manque sa cible parce qu'une
 * clé a été réécrite à la main ailleurs.
 */
export const keys = {
	health: ['health'] as const,
	settings: ['settings'] as const,
	scopes: ['scopes'] as const,
	overview: ['overview'] as const,
	scans: ['scans'] as const,
	scan: (id: string) => ['scan', id] as const,
	assets: ['assets'] as const,
	assetPorts: (id: number) => ['asset-ports', id] as const,
	comparison: (current: string, baseline: string) => ['comparison', current, baseline] as const
};

/** Interroge l'état du serveur, périodiquement. */
export function healthQuery() {
	return createQuery(() => ({
		queryKey: keys.health,
		queryFn: async () => unwrap(await api.GET('/api/v1/health')),
		refetchInterval: 10_000,
		retry: false
	}));
}

/** Réglages effectifs du moteur. */
export function settingsQuery() {
	return createQuery(() => ({
		queryKey: keys.settings,
		queryFn: async () => unwrap(await api.GET('/api/v1/settings')),
		staleTime: 5 * 60_000
	}));
}

/** Périmètres autorisés, en lecture seule. */
export function scopesQuery() {
	return createQuery(() => ({
		queryKey: keys.scopes,
		queryFn: async () => unwrap(await api.GET('/api/v1/scopes')),
		staleTime: 5 * 60_000
	}));
}

/** Compteurs du tableau de bord. */
export function overviewQuery() {
	return createQuery(() => ({
		queryKey: keys.overview,
		queryFn: async () => unwrap(await api.GET('/api/v1/stats/overview'))
	}));
}

/** Historique complet des scans, du plus récent au plus ancien. */
export function scansQuery() {
	return createQuery(() => ({
		queryKey: keys.scans,
		queryFn: () =>
			fetchAllPages(async (page, per_page) =>
				unwrap(await api.GET('/api/v1/scans', { params: { query: { page, per_page } } }))
			)
	}));
}

/**
 * Un scan précis.
 *
 * Tant qu'il n'est pas terminé, il est relu toutes les deux secondes. Le flux
 * d'événements donne la progression en direct, mais ne suffit pas à garantir
 * que la page voie la fin : un scan bref peut s'achever avant que le flux soit
 * ouvert, et le serveur refuse alors de l'ouvrir. Sans cette relecture, la
 * page resterait figée sur « en cours ».
 */
export function scanQuery(id: string) {
	return createQuery(() => ({
		queryKey: keys.scan(id),
		queryFn: async () => unwrap(await api.GET('/api/v1/scans/{id}', { params: { path: { id } } })),
		refetchInterval: (query) => {
			const state = query.state.data?.state;
			return state === 'pending' || state === 'running' ? 2_000 : false;
		}
	}));
}

/**
 * Différences entre deux scans.
 *
 * La requête n'est lancée que lorsqu'un scan de référence est choisi : sans
 * cela, elle n'aurait rien à comparer.
 */
export function comparisonQuery(current: string, baseline: () => string | null) {
	return createQuery(() => ({
		queryKey: keys.comparison(current, baseline() ?? ''),
		enabled: Boolean(baseline()),
		queryFn: async () =>
			unwrap(
				await api.GET('/api/v1/scans/{id}/compare/{baseline}', {
					params: { path: { id: current, baseline: baseline() ?? '' } }
				})
			)
	}));
}

/**
 * Inventaire complet des actifs, dans l'ordre de l'API : par adresse.
 *
 * Toutes les pages sont lues. Une seule requête n'en renverrait que la
 * première — 50 actifs par défaut — : la page Actifs et la cartographie
 * n'auraient montré qu'une partie du réseau, et le détail d'une machine
 * située au-delà l'aurait dite introuvable.
 */
export function assetsQuery() {
	return createQuery(() => ({
		queryKey: keys.assets,
		queryFn: () =>
			fetchAllPages(async (page, per_page) =>
				unwrap(await api.GET('/api/v1/assets', { params: { query: { page, per_page } } }))
			)
	}));
}

/** Ports observés pour un actif. */
export function assetPortsQuery(id: number) {
	return createQuery(() => ({
		queryKey: keys.assetPorts(id),
		queryFn: async () =>
			unwrap(await api.GET('/api/v1/assets/{id}/ports', { params: { path: { id } } }))
	}));
}
