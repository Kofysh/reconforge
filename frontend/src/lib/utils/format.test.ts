import { describe, expect, it } from 'vitest';
import {
	formatDuration,
	formatLatency,
	formatTimestamp,
	progressPercent,
	sentence
} from './format';

describe('formatLatency', () => {
	it('garde les microsecondes sous la milliseconde', () => {
		expect(formatLatency(450)).toBe('450 µs');
	});

	it('bascule en millisecondes puis en secondes, avec une virgule décimale', () => {
		expect(formatLatency(1500)).toBe('1,5 ms');
		expect(formatLatency(2_500_000)).toBe('2,50 s');
	});

	/** Une absence de mesure ne doit jamais s'afficher comme un zéro. */
	it('affiche une absence plutôt que zéro', () => {
		expect(formatLatency(null)).toBe('—');
		expect(formatLatency(undefined)).toBe('—');
	});
});

describe('formatTimestamp', () => {
	it('rejette une valeur absente ou invalide', () => {
		expect(formatTimestamp(null)).toBe('—');
		expect(formatTimestamp('pas-une-date')).toBe('—');
	});

	/** Jour avant mois, quelle que soit la langue du navigateur. */
	it('met en forme un horodatage ISO-8601 à la française', () => {
		expect(formatTimestamp('2026-11-24T12:00:00.000Z')).toMatch(/^24\/11\/2026 \d{2}:\d{2}:\d{2}$/);
	});
});

describe('sentence', () => {
	it('met une majuscule initiale à un message du serveur', () => {
		expect(sentence('la cible 10.0.0.1/32 ne figure dans aucun périmètre autorisé')).toBe(
			'La cible 10.0.0.1/32 ne figure dans aucun périmètre autorisé'
		);
	});

	it('gère les initiales accentuées et la chaîne vide', () => {
		expect(sentence('échec de connexion')).toBe('Échec de connexion');
		expect(sentence('')).toBe('');
	});
});

describe('formatDuration', () => {
	it('calcule la durée entre deux horodatages', () => {
		expect(formatDuration('2026-11-24T18:30:00.000Z', '2026-11-24T18:30:00.250Z')).toBe('250 ms');
		expect(formatDuration('2026-11-24T18:30:00.000Z', '2026-11-24T18:30:12.000Z')).toBe('12,0 s');
		expect(formatDuration('2026-11-24T18:30:00.000Z', '2026-11-24T18:32:30.000Z')).toBe(
			'2 min 30 s'
		);
	});

	/** Un scan en cours n'a pas de date de fin : il n'a pas de durée. */
	it('ne calcule rien si le scan n’est pas terminé', () => {
		expect(formatDuration('2026-11-24T18:30:00.000Z', null)).toBe('—');
		expect(formatDuration(null, null)).toBe('—');
	});
});

describe('progressPercent', () => {
	it('calcule un pourcentage borné', () => {
		expect(progressPercent(0, 100)).toBe(0);
		expect(progressPercent(50, 100)).toBe(50);
		expect(progressPercent(100, 100)).toBe(100);
		expect(progressPercent(150, 100)).toBe(100);
	});

	/** Division par zéro : un scan sans sonde ne doit pas produire NaN. */
	it('renvoie zéro plutôt que NaN quand le total est nul', () => {
		expect(progressPercent(0, 0)).toBe(0);
	});
});
