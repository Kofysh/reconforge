// Démarre le binaire ReconForge dans un répertoire temporaire, avec une
// configuration de test : écoute sur la boucle locale, base jetable, et pour
// seul périmètre autorisé 127.0.0.0/8.
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = mkdtempSync(join(tmpdir(), 'reconforge-e2e-'));
writeFileSync(
	join(dir, 'reconforge.toml'),
	`[server]
listen = "127.0.0.1:8130"

[storage]
path = "e2e.db"

[engine]
connect_timeout_ms = 200

[[scopes]]
cidr = "127.0.0.0/8"
label = "Laboratoire de test en boucle locale"
`
);

// Le processus démarre dans un répertoire temporaire : le chemin du binaire
// doit donc être absolu, résolu depuis l'emplacement de ce script.
const here = dirname(fileURLToPath(import.meta.url));
const windowsGnu = process.platform === 'win32';
const binary = process.env.RECONFORGE_BIN
	? resolve(process.env.RECONFORGE_BIN)
	: resolve(
			here,
			windowsGnu
				? '../../target/x86_64-pc-windows-gnu/debug/recon-api.exe'
				: '../../target/debug/recon-api'
		);
// Le binaire doit embarquer le frontend : toute commande `cargo` lancée sans
// cette fonctionnalité le remplace par une version qui ne sert que l'API. On
// le reconstruit donc systématiquement, ce qui est quasi instantané lorsque
// rien n'a changé.
if (!process.env.RECONFORGE_BIN) {
	const command = windowsGnu ? 'rustup' : 'cargo';
	const args = windowsGnu
		? [
				'run',
				'1.100.0-x86_64-pc-windows-gnu',
				'cargo',
				'build',
				'-p',
				'recon-api',
				'--features',
				'embed-ui',
				'--target',
				'x86_64-pc-windows-gnu'
			]
		: ['build', '-p', 'recon-api', '--features', 'embed-ui'];
	execFileSync(command, args, {
		cwd: resolve(here, '../..'),
		stdio: 'inherit',
		env: { ...process.env, SQLX_OFFLINE: 'true' }
	});
}

const child = spawn(binary, [], {
	cwd: dir,
	stdio: 'inherit',
	env: { ...process.env, RUST_LOG: 'warn' }
});

process.on('SIGTERM', () => child.kill('SIGTERM'));
process.on('SIGINT', () => child.kill('SIGINT'));
child.on('exit', (code) => process.exit(code ?? 0));
