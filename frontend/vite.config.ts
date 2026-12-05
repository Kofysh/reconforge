import { fileURLToPath } from 'node:url';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vitest/config';

export default defineConfig({
	plugins: [
		tailwindcss(),
		// SvelteKit 3 n'utilise plus `svelte.config.js` : toute la
		// configuration est passée ici.
		sveltekit({
			// Application monopage : le backend Rust est le seul serveur en
			// production. `fallback` renvoie index.html pour toute route
			// inconnue, et laisse le routeur client faire son travail.
			adapter: adapter({
				pages: 'build',
				assets: 'build',
				fallback: 'index.html',
				precompress: false,
				strict: true
			})
		})
	],
	resolve: {
		// Le champ `imports` de package.json suffit à TypeScript, mais Rolldown
		// — le bundler de Vite 8 — ne résout pas sa forme « liste de replis ».
		// Cet alias couvre la compilation ; les deux pointent au même endroit.
		alias: {
			'#lib': fileURLToPath(new URL('./src/lib', import.meta.url))
		}
	},
	server: {
		// En développement, Vite sert l'interface et relaie les appels d'API
		// vers le backend Rust. Même origine côté navigateur, donc aucune
		// configuration CORS n'est nécessaire, ni ici ni en production.
		proxy: {
			'/api': { target: 'http://127.0.0.1:8080', changeOrigin: false }
		}
	},
	test: {
		environment: 'jsdom',
		include: ['src/**/*.{test,spec}.{js,ts}']
	}
});
