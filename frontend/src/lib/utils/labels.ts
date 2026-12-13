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
	cancelled: 'Annulé',
	// Sonde ICMP, distincte du bilan TCP. « Indisponible » signifie que le
	// système a refusé d'émettre la sonde, pas que la machine se tait.
	reply: 'Réponse',
	no_reply: 'Pas de réponse',
	unavailable: 'Indisponible'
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

/** Familles de système reconnues dans une bannière. */
const osFamilyLabels: Record<string, string> = {
	linux: 'Linux',
	windows: 'Windows',
	bsd: 'BSD',
	appliance: 'Équipement'
};

/** Libellé d'une famille de système ; un code inconnu est affiché tel quel. */
export function osFamilyLabel(family: string): string {
	return osFamilyLabels[family] ?? family;
}

/** Gravités du catalogue embarqué. */
const severityLabels: Record<string, string> = {
	critical: 'Critique',
	high: 'Élevée',
	medium: 'Moyenne',
	low: 'Faible'
};

/** Libellé d'une gravité ; un code inconnu est affiché tel quel. */
export function severityLabel(severity: string): string {
	return severityLabels[severity] ?? severity;
}
