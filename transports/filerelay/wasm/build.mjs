// Builds this extension's browser module with NO toolchain (no TinyGo, wat2wasm or Go):
// the ABI v1 queue module is assembled by ../../tools/wasmasm.mjs.
//   node build.mjs <outDir>      (transports/build-wasm.mjs calls it this way)
//
// The generated ABI-v1 WASM entry is a signed package payload. NexTalk's
// trusted browser host recognizes manifest id "filerelay" and substitutes its
// built-in FileRelayHTTPTransport, which uses Go net/http (browser Fetch) for
// the real NanoPack router/shard API, including binary transfer. Do not rely on
// the FIFO module below for network behavior; ABI v1 has no network imports.
import fs from 'node:fs';
import path from 'node:path';
import { buildQueueModule } from '../../tools/wasmasm.mjs';
import { fileURLToPath } from 'node:url';

const out = process.argv[2] || path.dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(fs.readFileSync(new URL('./manifest.json', import.meta.url), 'utf8'));
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(path.join(out, manifest.entry), buildQueueModule(manifest.capabilities.join(',')));
