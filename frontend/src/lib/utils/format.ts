/** Écrit un nombre décimal à la française, avec une virgule. */
function decimal(value: number, digits: number): string {
	return value.toFixed(digits).replace('.', ',');
}

/** Met en forme une durée exprimée en microsecondes. */
export function formatLatency(microseconds: number | null | undefined): string {
	if (microseconds === null || microseconds === undefined) return '—';
	if (microseconds < 1000) return `${microseconds} µs`;
	const ms = microseconds / 1000;
	return ms < 1000 ? `${decimal(ms, 1)} ms` : `${decimal(ms / 1000, 2)} s`;
}

/**
 * Met en forme un horodatage ISO-8601 en date et heure françaises.
 *
 * La locale est fixée plutôt que laissée au navigateur : l'interface est en
 * français, une date au format américain y serait incohérente.
 */
export function formatTimestamp(value: string | null | undefined): string {
	if (!value) return '—';
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString('fr-FR');
}

/**
 * Met une majuscule initiale à un message.
 *
 * Les messages d'erreur du serveur commencent par une minuscule, selon la
 * convention Rust ; affichés seuls, ils doivent former une phrase.
 */
export function sentence(text: string): string {
	return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Durée écoulée entre deux horodatages ISO-8601. */
export function formatDuration(start?: string | null, end?: string | null): string {
	if (!start || !end) return '—';
	const ms = new Date(end).getTime() - new Date(start).getTime();
	if (!Number.isFinite(ms) || ms < 0) return '—';
	if (ms < 1000) return `${ms} ms`;
	if (ms < 60_000) return `${decimal(ms / 1000, 1)} s`;
	const minutes = Math.floor(ms / 60_000);
	const seconds = Math.round((ms % 60_000) / 1000);
	return `${minutes} min ${seconds} s`;
}

/** Pourcentage d'avancement, borné à 100. */
export function progressPercent(done: number, total: number): number {
	if (total <= 0) return 0;
	return Math.min(100, Math.round((done / total) * 100));
}
