/**
 * Libellés français des valeurs que l'API transmet sous forme de codes.
 *
 * L'API parle en codes stables (`completed`, `filtered`…) : c'est à
 * l'interface de les traduire, en un seul endroit, pour qu'un même état ne
 * porte jamais deux noms différents selon la page.
 */

/** États d'un port, d'une machine ou d'un scan. */
const stateLabels: Record<string, string> = {
	open: 'Ouvert',
	closed: 'Fermé',
	filtered: 'Filtré',
	unreachable: 'Injoignable',
	responsive: 'Répond',
	// « Sans réponse » et non « éteinte » : le scan n'a rien observé, il
	// n'affirme rien sur l'état de la machine.
	unresponsive: 'Sans réponse',
	pending: 'En attente',
	running: 'En cours',
	completed: 'Terminé',
	failed: 'Échec',
	cancelled: 'Annulé'
};

/** Degré de confiance d'une identification de service. */
const confidenceLabels: Record<string, string> = {
	observed: 'observé',
	assumed: 'supposé'
};

/** Libellé d'un état ; un code inconnu est affiché tel quel plutôt que masqué. */
export function stateLabel(state: string): string {
	return stateLabels[state] ?? state;
}

/** Libellé d'un degré de confiance ; un code inconnu est affiché tel quel. */
export function confidenceLabel(confidence: string): string {
	return confidenceLabels[confidence] ?? confidence;
}
