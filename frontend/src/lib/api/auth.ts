/** Jeton partagé de l'API, limité à la session de cet onglet. */
const tokenKey = 'reconforge:api-token';

export function getApiToken(): string | null {
	try {
		return sessionStorage.getItem(tokenKey);
	} catch {
		return null;
	}
}

/** Enregistre le jeton sans le placer dans l'URL ni dans un cookie. */
export function setApiToken(value: string): boolean {
	const token = value.trim();
	try {
		if (token) sessionStorage.setItem(tokenKey, token);
		else sessionStorage.removeItem(tokenKey);
		return true;
	} catch {
		return false;
	}
}

export function withApiAuthorization(headers?: HeadersInit): Headers {
	const result = new Headers(headers);
	const token = getApiToken();
	if (token) result.set('Authorization', `Bearer ${token}`);
	return result;
}

/** Même en-tête pour les requêtes hors du client OpenAPI : SSE et CSV. */
export function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
	return fetch(input, { ...init, headers: withApiAuthorization(init.headers) });
}
