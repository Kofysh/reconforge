import { describe, expect, it } from 'vitest';
import { sortAssets } from './sortAssets';

/**
 * Inventaire tel que l'API le renvoie : trié par adresse, IPv4 avant IPv6,
 * chaque famille dans l'ordre numérique. C'est l'ordre que vérifie, côté
 * serveur, le test `both_address_families_coexist_and_sort_sensibly`.
 */
const fromApi = [
	{ address: '192.168.1.9', open_ports: 2, last_seen_at: '2026-11-25T10:00:03.000000Z' },
	{ address: '192.168.1.10', open_ports: 0, last_seen_at: '2026-11-25T10:00:01.000000Z' },
	{ address: '::1', open_ports: 2, last_seen_at: '2026-11-25T10:00:04.000000Z' },
	{ address: '2001:db8::9', open_ports: 1, last_seen_at: '2026-11-25T10:00:02.000000Z' },
	{ address: '2001:db8::10', open_ports: 5, last_seen_at: '2026-11-25T10:00:05.000000Z' }
];

const addresses = (rows: { address: string }[]) => rows.map((row) => row.address);

describe('sortAssets', () => {
	it("conserve l'ordre du serveur pour un tri croissant par adresse", () => {
		expect(addresses(sortAssets(fromApi, 'address', true))).toEqual([
			'192.168.1.9',
			'192.168.1.10',
			'::1',
			'2001:db8::9',
			'2001:db8::10'
		]);
	});

	/** L'ancien comparateur, limité à l'IPv4, rangeait l'IPv6 n'importe où. */
	it('inverse cet ordre pour un tri décroissant, IPv6 comprise', () => {
		expect(addresses(sortAssets(fromApi, 'address', false))).toEqual([
			'2001:db8::10',
			'2001:db8::9',
			'::1',
			'192.168.1.10',
			'192.168.1.9'
		]);
	});

	/** Le tri est stable : à égalité de ports, l'ordre par adresse demeure. */
	it('trie par nombre de ports ouverts en gardant l’ordre par adresse à égalité', () => {
		expect(addresses(sortAssets(fromApi, 'open_ports', true))).toEqual([
			'192.168.1.10',
			'2001:db8::9',
			'192.168.1.9',
			'::1',
			'2001:db8::10'
		]);
	});

	it('trie par dernière observation', () => {
		expect(addresses(sortAssets(fromApi, 'last_seen_at', true))).toEqual([
			'192.168.1.10',
			'2001:db8::9',
			'192.168.1.9',
			'::1',
			'2001:db8::10'
		]);
	});

	it('ne modifie pas le tableau reçu', () => {
		const copy = [...fromApi];
		sortAssets(fromApi, 'open_ports', false);
		expect(fromApi).toEqual(copy);
	});
});
