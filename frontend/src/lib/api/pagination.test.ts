import { describe, expect, it, vi } from 'vitest';
import { fetchAllPages, MAX_PAGES, PAGE_SIZE } from './pagination';

/** Simule une ressource paginée comme l'API, avec un plafond par page. */
function paginated(total: number, cap = PAGE_SIZE) {
	const items = Array.from({ length: total }, (_, index) => index);
	return vi.fn(async (page: number, perPage: number) => {
		const size = Math.min(perPage, cap);
		return items.slice((page - 1) * size, page * size);
	});
}

describe('fetchAllPages', () => {
	it('met bout à bout toutes les pages, dans l’ordre', async () => {
		const fetchPage = paginated(450);
		const all = await fetchAllPages(fetchPage);
		expect(all).toHaveLength(450);
		expect(all).toEqual([...all].sort((left, right) => left - right));
		// Trois pages pleines ou partielles, puis la page vide qui clôt la lecture.
		expect(fetchPage).toHaveBeenCalledTimes(4);
	});

	it('demande la taille de page maximale du serveur', async () => {
		const fetchPage = paginated(10);
		await fetchAllPages(fetchPage);
		expect(fetchPage).toHaveBeenCalledWith(1, PAGE_SIZE);
	});

	/** Le cas qui tronquait l'inventaire : plus d'éléments qu'une page n'en contient. */
	it('ne s’arrête pas à une page pleine', async () => {
		expect(await fetchAllPages(paginated(PAGE_SIZE * 2))).toHaveLength(PAGE_SIZE * 2);
	});

	/** Si le serveur abaissait son plafond, aucune page « courte » ne doit clore la lecture. */
	it('reste complet si le serveur plafonne les pages plus bas que demandé', async () => {
		expect(await fetchAllPages(paginated(130, 50))).toHaveLength(130);
	});

	it('renvoie une liste vide pour une ressource vide', async () => {
		expect(await fetchAllPages(paginated(0))).toEqual([]);
	});

	it('échoue plutôt que de boucler sans fin si la pagination est ignorée', async () => {
		const ignoresPagination = vi.fn(async () => [1, 2, 3]);
		await expect(fetchAllPages(ignoresPagination)).rejects.toThrow(/pagination semble ignorée/);
		expect(ignoresPagination).toHaveBeenCalledTimes(MAX_PAGES);
	});
});
