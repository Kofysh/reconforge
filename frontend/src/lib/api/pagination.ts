/**
 * Taille de page demandée : le plafond du serveur, pour limiter le nombre de
 * requêtes. Si le serveur le réduisait, la lecture resterait correcte : elle ne
 * s'arrête que sur une page vide, jamais sur une page « incomplète ».
 */
export const PAGE_SIZE = 200;

/**
 * Nombre de pages au-delà duquel la lecture est abandonnée.
 *
 * Garde-fou contre un serveur qui ignorerait la pagination et renverrait
 * indéfiniment la même page : mieux vaut une erreur visible qu'une boucle sans
 * fin. À 200 éléments par page, la limite représente un million d'éléments.
 */
export const MAX_PAGES = 5_000;

/**
 * Lit toutes les pages d'une ressource paginée et les met bout à bout.
 *
 * L'API pagine ses listes : une seule requête n'en renvoie que le début. Les
 * pages sont lues dans l'ordre, ce qui préserve l'ordre de l'API, et la
 * lecture s'arrête à la première page vide.
 */
export async function fetchAllPages<T>(
	fetchPage: (page: number, perPage: number) => Promise<T[]>
): Promise<T[]> {
	const all: T[] = [];
	for (let page = 1; page <= MAX_PAGES; page += 1) {
		const items = await fetchPage(page, PAGE_SIZE);
		if (items.length === 0) return all;
		all.push(...items);
	}
	throw new Error(`lecture interrompue après ${MAX_PAGES} pages : la pagination semble ignorée`);
}
