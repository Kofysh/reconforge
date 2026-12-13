import createClient from 'openapi-fetch';
import type { components, paths } from './schema';
import { withApiAuthorization } from './auth';

/**
 * Client HTTP typé, unique point de sortie vers l'API.
 *
 * Les types proviennent de `schema.d.ts`, généré depuis la spécification
 * OpenAPI du serveur. Un changement d'API qui casserait ce client apparaît
 * donc comme une erreur de compilation au moment du commit, et non comme une
 * panne à l'exécution.
 *
 * En développement, Vite relaie `/api` vers le backend Rust ; en production,
 * c'est ce même backend qui sert l'interface. Dans les deux cas l'origine est
 * la même, et aucune configuration CORS n'est nécessaire.
 */
export const api = createClient<paths>({ baseUrl: '' });
api.use({
	onRequest({ request }) {
		const authorized = withApiAuthorization(request.headers);
		const token = authorized.get('Authorization');
		if (token) request.headers.set('Authorization', token);
	}
});

/** Réponse d'erreur telle que l'API la renvoie. */
export type ApiErrorBody = components['schemas']['ErrorResponse'];

/** Codes d'erreur publics, ensemble fini et stable. */
export type ApiErrorCode = components['schemas']['ErrorCode'];

export type HealthResponse = components['schemas']['HealthResponse'];
export type SettingsResponse = components['schemas']['SettingsResponse'];
export type ScopeView = components['schemas']['ScopeView'];
export type ScanView = components['schemas']['ScanView'];
export type AssetView = components['schemas']['AssetView'];
export type PortView = components['schemas']['PortView'];
export type OverviewResponse = components['schemas']['OverviewResponse'];
export type ScanUpdate = components['schemas']['ScanUpdate'];

/**
 * Erreur levée par les requêtes, portant le code public de l'API.
 *
 * Conserver le code permet à l'interface de réagir précisément — distinguer
 * un refus de périmètre d'une cible trop grande, par exemple — sans analyser
 * un message en langue naturelle.
 */
export class ApiError extends Error {
	readonly code: ApiErrorCode | 'network_error';
	readonly status: number;

	constructor(code: ApiErrorCode | 'network_error', message: string, status: number) {
		super(message);
		this.name = 'ApiError';
		this.code = code;
		this.status = status;
	}
}

/**
 * Déballe une réponse `openapi-fetch` en valeur ou en erreur typée.
 *
 * Sans cela, chaque appel devrait répéter la même vérification, et la tentation
 * serait grande de l'oublier quelque part.
 */
export function unwrap<T>(result: { data?: T; error?: unknown; response: Response }): T {
	if (result.data !== undefined) {
		return result.data;
	}
	const body = result.error as ApiErrorBody | undefined;
	if (body?.error) {
		throw new ApiError(body.error.code, body.error.message, result.response.status);
	}
	throw new ApiError(
		'network_error',
		`la requête a échoué avec le statut ${result.response.status}`,
		result.response.status
	);
}
