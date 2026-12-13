import { expect, test } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const token = 'reconforge-test-token';
const origin = 'http://127.0.0.1:8131';
const here = dirname(fileURLToPath(import.meta.url));
const binary = process.env.RECONFORGE_BIN
	? resolve(process.env.RECONFORGE_BIN)
	: resolve(
			here,
			process.platform === 'win32'
				? '../../target/x86_64-pc-windows-gnu/debug/recon-api.exe'
				: '../../target/debug/recon-api'
		);
let server: ChildProcess;

test.beforeAll(async () => {
	const dir = mkdtempSync(join(tmpdir(), 'reconforge-auth-e2e-'));
	writeFileSync(
		join(dir, 'reconforge.toml'),
		`[server]
listen = "127.0.0.1:8131"

[storage]
path = "auth-e2e.db"

[engine]
connection_attempts_per_second = 1
default_concurrency = 1

[[scopes]]
cidr = "127.0.0.0/8"
`
	);
	server = spawn(binary, [], {
		cwd: dir,
		stdio: 'ignore',
		env: { ...process.env, RECONFORGE__SERVER__TOKEN: token, RUST_LOG: 'warn' }
	});

	// La page de test ne peut être ouverte qu'après le démarrage effectif.
	for (let attempt = 0; attempt < 50; attempt += 1) {
		if (server.exitCode !== null) throw new Error('Le serveur protégé a quitté prématurément.');
		try {
			const response = await fetch(`${origin}/api/v1/health`, {
				headers: { Authorization: `Bearer ${token}` }
			});
			if (response.ok) return;
		} catch {
			// Le port n'est pas encore ouvert.
		}
		await new Promise((resolve) => setTimeout(resolve, 100));
	}
	throw new Error('Le serveur protégé ne répond pas.');
});

test.afterAll(() => {
	server?.kill();
});

test('le jeton de session autorise API, CSV et SSE, puis son effacement rétablit le refus', async ({
	page
}) => {
	await page.goto(origin);
	await expect(page.getByText('Jeton requis', { exact: true })).toBeVisible();

	await page.getByRole('button', { name: 'Configurer le jeton API' }).click();
	await page.getByLabel('Jeton', { exact: true }).fill(token);
	const authorizedHealth = page.waitForResponse(
		(response) => response.url() === `${origin}/api/v1/health` && response.status() === 200
	);
	await page.getByRole('button', { name: 'Enregistrer' }).click();
	await authorizedHealth;
	await expect(page.getByText('Connecté', { exact: true })).toBeVisible();

	await page.goto(`${origin}/assets`);
	const csv = page.waitForResponse(
		(response) => response.url() === `${origin}/api/v1/assets/export.csv`
	);
	await page.getByRole('button', { name: 'CSV' }).click();
	expect((await csv).status()).toBe(200);

	await page.goto(`${origin}/scans`);
	await page.getByLabel('Cible').fill('127.0.0.1/32');
	await page.getByLabel('Ports').fill('9400-9404');
	const events = page.waitForResponse(
		(response) =>
			/^\/api\/v1\/scans\/[^/]+\/events$/.test(new URL(response.url()).pathname) &&
			response.status() === 200
	);
	await page.getByRole('button', { name: 'Lancer le scan' }).click();
	const eventResponse = await events;
	expect(eventResponse.request().headers()['authorization']).toBe(`Bearer ${token}`);
	await expect(page.getByText('Terminé', { exact: true })).toBeVisible({ timeout: 15_000 });

	await page.getByRole('button', { name: 'Configurer le jeton API' }).click();
	const refusedHealth = page.waitForResponse(
		(response) => response.url() === `${origin}/api/v1/health` && response.status() === 401
	);
	await page.getByRole('button', { name: 'Effacer le jeton' }).click();
	await refusedHealth;
	await expect(page.getByText('Jeton requis', { exact: true })).toBeVisible();
	expect(await page.evaluate(() => sessionStorage.getItem('reconforge:api-token'))).toBeNull();
});
