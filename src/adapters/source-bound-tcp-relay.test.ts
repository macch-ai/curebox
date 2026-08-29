import net, { type AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { SourceBoundTcpRelay } from './source-bound-tcp-relay';

const relays: SourceBoundTcpRelay[] = [];
const servers: net.Server[] = [];

afterEach(async () => {
  await Promise.all(relays.splice(0).map((relay) => relay.close()));
  await Promise.all(servers.splice(0).map((server) =>
    new Promise<void>((resolve) => server.close(() => resolve()))));
});

describe('SourceBoundTcpRelay', () => {
  it('forwards through the explicitly selected source address', async () => {
    const observedSources: string[] = [];
    const destination = net.createServer((socket) => {
      observedSources.push(socket.remoteAddress || '');
      socket.pipe(socket);
    });
    servers.push(destination);
    await new Promise<void>((resolve) => destination.listen(0, '127.0.0.1', resolve));
    const destinationAddress = destination.address() as AddressInfo;
    const relay = new SourceBoundTcpRelay({
      remoteHost: '127.0.0.1',
      remotePort: destinationAddress.port,
      localAddress: '127.0.0.1',
    });
    relays.push(relay);

    const endpoint = await relay.ensure();
    expect(await relay.ensure()).toBe(endpoint);
    const [, portText] = endpoint.split(':');
    const response = await new Promise<string>((resolve, reject) => {
      const client = net.createConnection({ host: '127.0.0.1', port: Number(portText) });
      client.setEncoding('utf8');
      client.once('error', reject);
      client.once('data', (data: string) => {
        client.end();
        resolve(data);
      });
      client.write('curebox');
    });

    expect(response).toBe('curebox');
    expect(observedSources).toEqual(['127.0.0.1']);
  });
});
