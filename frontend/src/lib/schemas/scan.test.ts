import { describe, expect, it } from 'vitest';
import { createScanSchema } from './scan';

/** La validation côté client est un confort : le serveur revalide tout. */
describe('createScanSchema', () => {
	it('accepte une cible et des ports bien formés', () => {
		const result = createScanSchema.safeParse({ target: '192.168.50.0/24', ports: '22,80,443' });
		expect(result.success).toBe(true);
	});

	it('accepte une adresse nue, qui vaut /32', () => {
		expect(createScanSchema.safeParse({ target: '10.0.0.7', ports: '22' }).success).toBe(true);
	});

	it('accepte un intervalle de ports', () => {
		expect(createScanSchema.safeParse({ target: '10.0.0.0/24', ports: '8000-8100' }).success).toBe(
			true
		);
	});

	it('refuse une cible vide', () => {
		const result = createScanSchema.safeParse({ target: '  ', ports: '22' });
		expect(result.success).toBe(false);
	});

	it('accepte une cible IPv6', () => {
		for (const target of ['2001:db8::1', '2001:db8::/48', '::1', 'fe80::1/64']) {
			expect(createScanSchema.safeParse({ target, ports: '22' }).success).toBe(true);
		}
	});

	it('refuse une cible qui n’est manifestement pas une adresse', () => {
		for (const target of ['pas-une-ip', 'example.com', '192.168.1.0/24/8']) {
			expect(createScanSchema.safeParse({ target, ports: '22' }).success).toBe(false);
		}
	});

	it('refuse une spécification de ports mal formée', () => {
		for (const ports of ['', 'abc', '22;80', '22,,']) {
			expect(createScanSchema.safeParse({ target: '10.0.0.1', ports }).success).toBe(false);
		}
	});

	it('nettoie les espaces autour des valeurs', () => {
		const result = createScanSchema.safeParse({ target: '  10.0.0.1  ', ports: ' 22 ' });
		expect(result.success && result.data.target).toBe('10.0.0.1');
	});
});
