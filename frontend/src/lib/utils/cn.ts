import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

/**
 * Compose des classes Tailwind en résolvant les conflits.
 *
 * `twMerge` garde la dernière classe d'une même famille : `cn('p-2', 'p-4')`
 * donne `p-4`. Sans cela, surcharger le style d'un composant depuis son
 * appelant ne fonctionnerait pas de façon prévisible.
 */
export function cn(...inputs: ClassValue[]): string {
	return twMerge(clsx(inputs));
}
