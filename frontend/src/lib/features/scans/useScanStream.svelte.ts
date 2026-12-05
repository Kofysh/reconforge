import type { ScanUpdate } from '#lib/api/client';

/** Ce que le flux d'événements expose à l'interface. */
export interface ScanStream {
	readonly connected: boolean;
	readonly done: number;
	readonly total: number;
	readonly openPorts: { address: string; port: number; latencyUs: number }[];
	readonly finishedState: string | null;
	close(): void;
}

/**
 * S'abonne au flux Server-Sent Events d'un scan.
 *
 * L'abonnement n'est ouvert que pour un scan réellement en cours : un scan
 * terminé est servi depuis la base, sans flux.
 *
 * La fermeture est impérative. Sans elle, naviguer dix fois entre les pages
 * laisserait dix connexions ouvertes et autant d'écouteurs vivants — une fuite
 * classique et parfaitement visible dans l'onglet réseau.
 */
export function createScanStream(scanId: string): ScanStream {
	let connected = $state(false);
	let done = $state(0);
	let total = $state(0);
	let openPorts = $state<{ address: string; port: number; latencyUs: number }[]>([]);
	let finishedState = $state<string | null>(null);

	const source = new EventSource(`/api/v1/scans/${scanId}/events`);

	source.onopen = () => {
		connected = true;
	};

	source.onerror = () => {
		connected = false;
	};

	source.onmessage = (event: MessageEvent<string>) => {
		let update: ScanUpdate;
		try {
			update = JSON.parse(event.data) as ScanUpdate;
		} catch {
			return;
		}
		switch (update.type) {
			case 'started':
				total = update.probes;
				break;
			case 'progress':
				done = update.done;
				total = update.total;
				break;
			case 'port_open':
				openPorts = [
					...openPorts,
					{ address: update.address, port: update.port, latencyUs: update.latency_us }
				];
				break;
			case 'finished':
				finishedState = update.state;
				source.close();
				connected = false;
				break;
			default:
				break;
		}
	};

	return {
		get connected() {
			return connected;
		},
		get done() {
			return done;
		},
		get total() {
			return total;
		},
		get openPorts() {
			return openPorts;
		},
		get finishedState() {
			return finishedState;
		},
		close() {
			source.close();
			connected = false;
		}
	};
}
