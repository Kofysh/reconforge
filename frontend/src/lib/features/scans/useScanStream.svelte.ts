import type { ScanUpdate } from '#lib/api/client';
import { apiFetch, getApiToken } from '#lib/api/auth';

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

	let source: EventSource | null = null;
	let controller: AbortController | null = null;
	let closed = false;
	const url = `/api/v1/scans/${encodeURIComponent(scanId)}/events`;

	function close() {
		closed = true;
		source?.close();
		controller?.abort();
		connected = false;
	}

	function handleData(data: string) {
		let update: ScanUpdate;
		try {
			update = JSON.parse(data) as ScanUpdate;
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
				close();
				break;
			default:
				break;
		}
	}

	if (getApiToken()) {
		// EventSource ne permet pas de définir Authorization. Le même flux SSE
		// est donc lu par fetch quand le serveur demande un jeton.
		controller = new AbortController();
		void (async () => {
			try {
				const response = await apiFetch(url, {
					headers: { Accept: 'text/event-stream' },
					signal: controller?.signal
				});
				if (!response.ok || !response.body || closed) return;
				connected = true;
				const reader = response.body.getReader();
				const decoder = new TextDecoder();
				let buffer = '';
				while (!closed) {
					const { value, done: streamDone } = await reader.read();
					if (streamDone) break;
					buffer += decoder.decode(value, { stream: true });
					let boundary: RegExpExecArray | null;
					while ((boundary = /\r?\n\r?\n/.exec(buffer))) {
						const frame = buffer.slice(0, boundary.index);
						buffer = buffer.slice(boundary.index + boundary[0].length);
						const data = frame
							.split(/\r?\n/)
							.filter((line) => line.startsWith('data:'))
							.map((line) => line.slice(5).trimStart())
							.join('\n');
						if (data) handleData(data);
						if (closed) break;
					}
				}
			} catch {
				// La page interroge aussi l'état du scan : elle verra sa fin même
				// après une coupure réseau ou une fermeture du flux.
			} finally {
				connected = false;
			}
		})();
	} else {
		source = new EventSource(url);
		source.onopen = () => {
			connected = true;
		};
		source.onerror = () => {
			connected = false;
		};
		source.onmessage = (event: MessageEvent<string>) => handleData(event.data);
	}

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
		close
	};
}
