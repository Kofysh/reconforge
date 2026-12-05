/** Colonnes de l'inventaire par lesquelles on peut trier. */
export type AssetSortKey = 'address' | 'open_ports' | 'last_seen_at';

/** Ce dont le tri a besoin d'un actif. */
interface Sortable {
	open_ports: number;
	last_seen_at: string;
}

/**
 * Trie l'inventaire selon une colonne.
 *
 * Pour l'adresse, l'ordre retenu est **celui que renvoie le serveur**, sans
 * comparaison côté navigateur. Le serveur trie sur une clé construite à partir
 * de l'adresse analysée — famille, puis valeur numérique sur 128 bits — et
 * l'API garantit cet ordre : IPv4 avant IPv6, chaque famille dans l'ordre
 * numérique. Le reproduire ici imposerait d'analyser l'IPv6, notation `::`
 * comprise, ce qui est long à écrire et facile à écrire faux ; le serveur reste
 * seul juge. Les éléments doivent donc être fournis dans l'ordre de l'API.
 *
 * Les autres colonnes s'appuient sur un tri stable : à égalité, l'ordre par
 * adresse est conservé.
 */
export function sortAssets<T extends Sortable>(
	assets: readonly T[],
	key: AssetSortKey,
	ascending: boolean
): T[] {
	const sorted = [...assets];
	if (key === 'open_ports') {
		sorted.sort((left, right) => left.open_ports - right.open_ports);
	} else if (key === 'last_seen_at') {
		// Horodatages ISO-8601 de largeur fixe : l'ordre lexicographique est
		// l'ordre chronologique.
		sorted.sort((left, right) => left.last_seen_at.localeCompare(right.last_seen_at));
	}
	return ascending ? sorted : sorted.reverse();
}
