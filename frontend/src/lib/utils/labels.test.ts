import { describe, expect, it } from 'vitest';
import { confidenceLabel, stateLabel } from './labels';

describe('stateLabel', () => {
	it('traduit chaque état de scan', () => {
		const states = ['pending', 'running', 'completed', 'failed', 'cancelled'];
		expect(states.map(stateLabel)).toEqual([
			'En attente',
			'En cours',
			'Terminé',
			'Échec',
			'Annulé'
		]);
	});

	it('traduit chaque état de port', () => {
		expect(['open', 'closed', 'filtered'].map(stateLabel)).toEqual(['Ouvert', 'Fermé', 'Filtré']);
	});

	/** Un code ajouté côté serveur doit rester lisible, jamais disparaître. */
	it('affiche tel quel un code inconnu', () => {
		expect(stateLabel('nouvel-etat')).toBe('nouvel-etat');
	});
});

describe('confidenceLabel', () => {
	it('traduit les deux degrés de confiance', () => {
		expect(confidenceLabel('observed')).toBe('observé');
		expect(confidenceLabel('assumed')).toBe('supposé');
	});
});
