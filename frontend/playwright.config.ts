import { defineConfig } from '@playwright/test';

/**
 * Tests de bout en bout.
 *
 * Ils s'exécutent contre le **vrai** binaire ReconForge, avec le frontend
 * embarqué : c'est la seule configuration qui vérifie l'assemblage complet,
 * du clic jusqu'au socket TCP et à la base SQLite.
 *
 * Le périmètre autorisé est la boucle locale, et les services sondés sont
 * ouverts par le test lui-même. Rien ne sort de la machine.
 */
export default defineConfig({
	testDir: 'tests',
	fullyParallel: false,
	workers: 1,
	reporter: process.env.CI ? 'list' : 'list',
	use: {
		baseURL: 'http://127.0.0.1:8130',
		trace: 'off',
		// Permet d'utiliser un Chromium déjà présent sur la machine plutôt que
		// d'en télécharger un : utile en conteneur et en intégration continue.
		launchOptions: {
			...(process.env.PLAYWRIGHT_CHROMIUM_PATH
				? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_PATH }
				: {}),
			args: process.env.PLAYWRIGHT_NO_SANDBOX ? ['--no-sandbox'] : []
		}
	},
	webServer: {
		command: 'node tests/start-server.mjs',
		url: 'http://127.0.0.1:8130/api/v1/health',
		reuseExistingServer: false,
		timeout: 60_000,
		stdout: 'pipe',
		stderr: 'pipe'
	}
});
