export interface PageCdpProxy {
  readonly endpoint: string;
  disconnectClients(): void;
  close(): Promise<void>;
}

export function startPageCdpProxy(
  devToolsEndpoint: string,
): Promise<PageCdpProxy>;
