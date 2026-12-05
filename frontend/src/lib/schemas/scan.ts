import { z } from 'zod';

/**
 * Validation du formulaire de création de scan.
 *
 * Elle ne duplique pas les types de l'API, qui viennent d'OpenAPI : elle
 * valide une saisie utilisateur, là où la donnée n'a pas encore de forme
 * garantie. Le serveur revalide tout de son côté — cette couche est un confort
 * d'ergonomie, jamais une barrière de sécurité.
 */
export const createScanSchema = z.object({
	// Contrôle volontairement souple : il écarte les saisies manifestement
	// fautives sans chercher à reproduire la grammaire complète d'IPv6, qui
	// serait longue à écrire et facile à écrire faux. Le serveur reste seul
	// juge, et c'est lui qui refuse ce qui n'est pas canonique.
	target: z
		.string()
		.trim()
		.min(1, 'Une cible est requise')
		.regex(
			/^[0-9a-fA-F.:]+(\/\d{1,3})?$/,
			'Attendu : une adresse IPv4 ou IPv6, ou un bloc CIDR, par exemple 192.168.50.0/24 ou 2001:db8::/48'
		),
	ports: z
		.string()
		.trim()
		.min(1, 'Une spécification de ports est requise')
		.regex(
			/^\d{1,5}(-\d{1,5})?(\s*,\s*\d{1,5}(-\d{1,5})?)*$/,
			'Attendu : des ports comme 22,80,443 ou 8000-8100'
		),
	concurrency: z.number().int().positive().optional(),
	connect_timeout_ms: z.number().int().positive().optional()
});

export type CreateScanInput = z.infer<typeof createScanSchema>;
