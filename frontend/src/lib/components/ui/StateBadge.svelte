<script lang="ts">
	import { cn } from '#lib/utils/cn';
	import { stateLabel } from '#lib/utils/labels';

	/**
	 * Badge d'état, pour les ports, les machines et les scans.
	 *
	 * Le choix des couleurs porte une intention : « filtered » est ambre, ni
	 * vert ni rouge, parce qu'un résultat indéterminé doit se voir comme
	 * indéterminé. Confondre visuellement « fermé » et « sans réponse »
	 * reviendrait à affirmer quelque chose que le scan n'a pas observé.
	 */
	const styles: Record<string, string> = {
		open: 'bg-state-open-bg text-state-open',
		closed: 'bg-state-closed-bg text-state-closed',
		filtered: 'bg-state-filtered-bg text-state-filtered',
		unreachable: 'bg-state-unreachable-bg text-state-unreachable',
		responsive: 'bg-state-open-bg text-state-open',
		unresponsive: 'bg-state-filtered-bg text-state-filtered',
		pending: 'bg-surface-overlay text-content-secondary',
		running: 'bg-accent-muted text-accent',
		completed: 'bg-state-open-bg text-state-open',
		failed: 'bg-danger-bg text-danger',
		cancelled: 'bg-surface-overlay text-content-muted'
	};

	let { state, class: className }: { state: string; class?: string } = $props();
</script>

<span
	class={cn(
		'inline-flex items-center rounded px-1.5 py-0.5 font-mono text-xs font-medium',
		styles[state] ?? 'bg-surface-overlay text-content-secondary',
		className
	)}
	title={state}
>
	{stateLabel(state)}
</span>
