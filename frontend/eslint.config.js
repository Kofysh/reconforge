import js from '@eslint/js';
import svelte from 'eslint-plugin-svelte';
import globals from 'globals';
import ts from 'typescript-eslint';

export default ts.config(
	js.configs.recommended,
	...ts.configs.recommended,
	...svelte.configs.recommended,
	{
		languageOptions: {
			globals: { ...globals.browser, ...globals.node }
		}
	},
	{
		// Les fichiers `*.svelte.ts` contiennent des runes hors composant :
		// ils exigent le même analyseur que les composants eux-mêmes.
		files: ['**/*.svelte', '**/*.svelte.ts'],
		languageOptions: {
			parserOptions: { parser: ts.parser }
		}
	},
	{
		// Types générés depuis OpenAPI : ne pas les auditer, ils sont
		// régénérés à chaque modification de l'API.
		ignores: ['build/', '.svelte-kit/', 'node_modules/', 'src/lib/api/schema.d.ts']
	}
);
