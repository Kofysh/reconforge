<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { HTMLButtonAttributes } from 'svelte/elements';
	import { tv, type VariantProps } from 'tailwind-variants';

	const button = tv({
		base: 'inline-flex items-center justify-center gap-2 rounded-md border text-sm font-medium transition-colors duration-150 disabled:pointer-events-none disabled:opacity-50',
		variants: {
			variant: {
				primary: 'border-transparent bg-accent text-white hover:bg-accent-hover',
				secondary:
					'border-border-strong bg-surface-raised text-content-primary hover:bg-surface-hover',
				ghost:
					'border-transparent text-content-secondary hover:bg-surface-hover hover:text-content-primary',
				danger: 'border-transparent bg-danger text-white hover:opacity-90'
			},
			size: {
				sm: 'h-8 px-3',
				md: 'h-9 px-4',
				icon: 'h-8 w-8'
			}
		},
		defaultVariants: { variant: 'secondary', size: 'md' }
	});

	type Props = HTMLButtonAttributes &
		VariantProps<typeof button> & { children: Snippet; class?: string };

	let { variant, size, class: className, children, ...rest }: Props = $props();
</script>

<button class={button({ variant, size, class: className })} {...rest}>
	{@render children()}
</button>
