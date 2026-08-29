import net, { type AddressInfo, type Server, type Socket } from 'node:net';

interface RelayOptions {
  remoteHost: string;
  remotePort: number;
  localAddress: string;
}

export class SourceBoundTcpRelay {
  private server: Server | null = null;

  private startPromise: Promise<string> | null = null;

  private readonly sockets = new Set<Socket>();

  constructor(private readonly options: RelayOptions) {}

  get endpoint(): string | null {
    const address = this.server?.address();
    return address && typeof address !== 'string' ? `127.0.0.1:${address.port}` : null;
  }

  async ensure(): Promise<string> {
    if (this.endpoint) return this.endpoint;
    if (this.startPromise) return this.startPromise;
    this.startPromise = new Promise<string>((resolve, reject) => {
      const server = net.createServer((client) => this.forward(client));
      const fail = (error: Error): void => {
        server.close();
        reject(error);
      };
      server.once('error', fail);
      server.listen({ host: '127.0.0.1', port: 0, exclusive: true }, () => {
        server.off('error', fail);
        server.on('error', () => {
          // Existing streams report their own errors. A later ensure can
          // recreate the listener after close.
        });
        this.server = server;
        const address = server.address() as AddressInfo;
        resolve(`127.0.0.1:${address.port}`);
      });
    }).finally(() => {
      this.startPromise = null;
    });
    return this.startPromise;
  }

  async close(): Promise<void> {
    const server = this.server;
    this.server = null;
    this.sockets.forEach((socket) => socket.destroy());
    this.sockets.clear();
    if (!server) return;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  private track(socket: Socket): void {
    this.sockets.add(socket);
    socket.once('close', () => this.sockets.delete(socket));
  }

  private forward(client: Socket): void {
    this.track(client);
    const remote = net.createConnection({
      host: this.options.remoteHost,
      port: this.options.remotePort,
      localAddress: this.options.localAddress,
    });
    this.track(remote);
    const stop = (): void => {
      client.destroy();
      remote.destroy();
    };
    client.once('error', stop);
    remote.once('error', stop);
    client.pipe(remote);
    remote.pipe(client);
  }
}
