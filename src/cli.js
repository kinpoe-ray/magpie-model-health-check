import { startServer } from './server.js';

const at = process.argv.indexOf('--port');
const port = at >= 0 ? Number(process.argv[at + 1]) : undefined;
const service = await startServer(port ? { port } : {});
console.log(`Magpie Model Health: http://127.0.0.1:${service.port}`);
for (const event of ['SIGINT', 'SIGTERM']) {
  process.on(event, async () => {
    await service.close();
    process.exit(0);
  });
}
