import { expect, test } from '@playwright/test';
import { createServer, type Server } from 'node:net';

/**
 * Parcours complet exigé par le §17 du cahier des charges :
 * démarrage, tableau de bord, choix d'un périmètre autorisé, lancement d'un
 * scan, suivi de la progression, consultation des résultats, détail d'un
 * actif, cartographie, et persistance.
 */

/** Ouvre un port d'écoute sur la boucle locale, pour avoir quelque chose à découvrir. */
async function listenOn(port: number): Promise<Server> {
	const server = createServer((socket) => {
		if (port === OPEN_PORT) socket.write('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n');
	});
	await new Promise<void>((resolve, reject) => {
		server.once('error', reject);
		server.listen(port, '127.0.0.1', resolve);
	});
	return server;
}

const OPEN_PORT = 9411;
const CLOSED_PORT = 9412;
let listener: Server;

test.beforeAll(async () => {
	listener = await listenOn(OPEN_PORT);
});

test.afterAll(async () => {
	await new Promise<void>((resolve) => listener.close(() => resolve()));
});

test('le tableau de bord se charge et annonce un serveur joignable', async ({ page }) => {
	await page.goto('/');
	await expect(page.getByRole('heading', { name: "Vue d'ensemble", level: 1 })).toBeVisible();
	await expect(page.getByText('Connecté', { exact: true })).toBeVisible();
	await expect(page.getByText('Appareils actifs')).toBeVisible();
});

test('une cible hors périmètre est refusée avec une explication', async ({ page }) => {
	await page.goto('/scans');
	await page.getByLabel('Cible').fill('192.168.1.0/24');
	await page.getByLabel('Ports').fill('80');
	await page.getByRole('button', { name: 'Lancer le scan' }).click();
	await expect(page.getByText(/ne figure dans aucun périmètre autorisé/)).toBeVisible();
});

test('une saisie invalide est signalée sans appeler le serveur', async ({ page }) => {
	await page.goto('/scans');
	await page.getByLabel('Cible').fill('pas-une-ip');
	await page.getByRole('button', { name: 'Lancer le scan' }).click();
	await expect(page.getByText(/Attendu : une adresse IPv4 ou IPv6, ou un bloc CIDR/)).toBeVisible();
});

test('une cible IPv6 hors périmètre est refusée par le serveur', async ({ page }) => {
	await page.goto('/scans');
	await page.getByLabel('Cible').fill('2001:db8::/126');
	await page.getByLabel('Ports').fill('80');
	await page.getByRole('button', { name: 'Lancer le scan' }).click();
	// La saisie est valide côté client : c'est le serveur qui refuse, parce
	// qu'un périmètre IPv4 n'autorise jamais une cible IPv6.
	await expect(page.getByText(/ne figure dans aucun périmètre autorisé/)).toBeVisible();
});

test('le périmètre autorisé est proposé en un clic', async ({ page }) => {
	await page.goto('/scans');
	await page.getByRole('button', { name: '127.0.0.0/8' }).click();
	await expect(page.getByLabel('Cible')).toHaveValue('127.0.0.0/8');
});

test('parcours complet : scan, résultats, actif, cartographie', async ({ page }) => {
	// 1. Lancement depuis l'interface, sur un périmètre autorisé.
	await page.goto('/scans');
	await page.getByLabel('Cible').fill('127.0.0.1/32');
	await page.getByLabel('Ports').fill(`${CLOSED_PORT},${OPEN_PORT}`);
	await page.getByRole('button', { name: 'Lancer le scan' }).click();

	// 2. Redirection vers le détail, puis fin du scan. La correspondance est
	// exacte : « terminé » figure aussi dans d'autres textes de la page, comme
	// « Seuls les scans terminés peuvent être comparés ».
	await expect(page).toHaveURL(/\/scans\/[0-9a-f-]+$/);
	await expect(page.getByText('Terminé', { exact: true })).toBeVisible({ timeout: 15_000 });
	await expect(page.getByText('2 / 2 sondes')).toBeVisible();

	// 3. L'inventaire s'est rempli.
	await page.goto('/assets');
	const row = page.getByRole('row').filter({ hasText: '127.0.0.1' });
	await expect(row).toBeVisible({ timeout: 10_000 });

	// 4. Le détail de l'actif distingue le port ouvert du port fermé.
	await page.getByRole('link', { name: '127.0.0.1' }).first().click();
	await expect(page).toHaveURL(/\/assets\/\d+$/);
	await expect(page.getByRole('cell', { name: String(OPEN_PORT) })).toBeVisible();
	await expect(page.getByText('Ouvert', { exact: true }).first()).toBeVisible();
	await expect(page.getByText('Ubuntu', { exact: true }).first()).toBeVisible();

	// 5. La cartographie affiche l'actif, avec sa mise en garde.
	await page.goto('/map');
	await expect(page.getByText('Regroupement logique, pas une topologie physique.')).toBeVisible();
	await expect(page.locator('canvas').first()).toBeVisible({ timeout: 10_000 });
	if (process.env.RECONFORGE_MAP_SCREENSHOT) {
		await page.waitForTimeout(500);
		await page
			.locator('.network-canvas')
			.screenshot({ path: process.env.RECONFORGE_MAP_SCREENSHOT });
	}
});

test('les résultats survivent à un rechargement complet', async ({ page }) => {
	await page.goto('/assets');
	await expect(page.getByRole('link', { name: '127.0.0.1' }).first()).toBeVisible({
		timeout: 10_000
	});
	await page.reload();
	await expect(page.getByRole('link', { name: '127.0.0.1' }).first()).toBeVisible();
});

test('les périmètres sont consultables mais non modifiables', async ({ page }) => {
	await page.goto('/settings');
	await expect(page.getByText('127.0.0.0/8')).toBeVisible();
	await expect(
		page.getByText(/Les périmètres ne peuvent pas être modifiés depuis cette interface/)
	).toBeVisible();
	// Aucun champ de saisie ni bouton d'action sur cette page.
	await expect(page.locator('main input:not([type="checkbox"])')).toHaveCount(0);
});

test('la navigation au clavier atteint chaque section', async ({ page }) => {
	await page.goto('/');
	for (const name of ['Scans', 'Actifs', 'Cartographie', 'Paramètres']) {
		await page.getByRole('link', { name, exact: true }).click();
		await expect(page.getByRole('heading', { name, level: 1 })).toBeVisible();
	}
});

// Dernier du fichier : il ajoute 64 observations, que les tests précédents ne
// prévoient pas.
test("l'inventaire masque les machines sans port ouvert", async ({ page }) => {
	// La boucle locale répond, mais un port fermé ne suffit pas pour afficher
	// une machine dans l'inventaire ou sur la carte.
	await page.goto('/scans');
	await page.getByLabel('Cible').fill('127.0.0.0/26');
	await page.getByLabel('Ports').fill(String(CLOSED_PORT));
	await page.getByRole('button', { name: 'Lancer le scan' }).click();
	await expect(page).toHaveURL(/\/scans\/[0-9a-f-]+$/);
	await expect(page.getByText('Terminé', { exact: true })).toBeVisible({ timeout: 15_000 });

	await page.goto('/assets');
	const last = page.getByRole('link', { name: '127.0.0.63', exact: true });
	await expect(last).toHaveCount(0);
	// Le dernier scan de 127.0.0.1 a lui aussi porté sur ce port fermé :
	// son ancien résultat ouvert reste historique, mais n'est plus visible.
	await expect(page.getByRole('link', { name: '127.0.0.1', exact: true })).toHaveCount(0);
	await page.goto('/map');
	await expect(page.getByText('0 appareil(s) actif(s)')).toBeVisible();
});
