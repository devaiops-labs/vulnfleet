import { BlockList, isIP } from 'node:net';

/**
 * Decides which destination addresses the collector may connect to.
 * Private ranges (10/8, 172.16/12, 192.168/16, fc00::/7) are allowed on purpose:
 * cluster API servers usually live there. Loopback is allowed only in development
 * when explicitly enabled. Metadata endpoints are never allowed.
 */
export interface AddressPolicyOptions {
  allowLoopback: boolean;
}

const METADATA_HOSTNAMES = new Set([
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.com',
  'instance-data',
  'instance-data.ec2.internal',
]);

function buildBlockList(allowLoopback: boolean): BlockList {
  const list = new BlockList();
  // Unspecified, "this network"
  list.addSubnet('0.0.0.0', 8, 'ipv4');
  list.addAddress('::', 'ipv6');
  // Link-local (includes 169.254.169.254, the common cloud metadata address)
  list.addSubnet('169.254.0.0', 16, 'ipv4');
  list.addSubnet('fe80::', 10, 'ipv6');
  // Other metadata endpoints
  list.addAddress('100.100.100.200', 'ipv4'); // Alibaba Cloud
  list.addAddress('fd00:ec2::254', 'ipv6'); // AWS IPv6
  // Multicast and broadcast
  list.addSubnet('224.0.0.0', 4, 'ipv4');
  list.addAddress('255.255.255.255', 'ipv4');
  list.addSubnet('ff00::', 8, 'ipv6');
  if (!allowLoopback) {
    list.addSubnet('127.0.0.0', 8, 'ipv4');
    list.addAddress('::1', 'ipv6');
  }
  return list;
}

export class AddressPolicy {
  private readonly blockList: BlockList;

  constructor(private readonly options: AddressPolicyOptions) {
    this.blockList = buildBlockList(options.allowLoopback);
  }

  /** Returns a reason when the IP address is not allowed, otherwise undefined. */
  checkAddress(address: string): string | undefined {
    const family = isIP(address);
    if (family === 0) return 'not an IP address';
    let normalized = address;
    let type: 'ipv4' | 'ipv6' = family === 4 ? 'ipv4' : 'ipv6';
    // IPv4-mapped IPv6 (::ffff:127.0.0.1) is checked as IPv4.
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
    if (mapped?.[1]) {
      normalized = mapped[1];
      type = 'ipv4';
    }
    return this.blockList.check(normalized, type)
      ? 'loopback, link-local, metadata, multicast, and unspecified addresses are not allowed'
      : undefined;
  }

  /** Returns a reason when the hostname is not allowed before DNS resolution. */
  checkHostname(hostname: string): string | undefined {
    const host = hostname
      .replace(/^\[|\]$/g, '')
      .toLowerCase()
      .replace(/\.$/, '');
    if (isIP(host) !== 0) return this.checkAddress(host);
    if (METADATA_HOSTNAMES.has(host)) return 'metadata endpoints are not allowed';
    if (!this.options.allowLoopback && (host === 'localhost' || host.endsWith('.localhost'))) {
      return 'loopback addresses are not allowed';
    }
    return undefined;
  }

  /**
   * Validates a cluster API URL: HTTPS only, no credentials, query, or fragment,
   * and an allowed host. Paths are allowed (for example Rancher proxy URLs).
   */
  checkUrl(rawUrl: string): string | undefined {
    let url: URL;
    try {
      url = new URL(rawUrl);
    } catch {
      return 'must be a valid URL';
    }
    if (url.protocol !== 'https:') return 'must use https';
    if (url.username || url.password) return 'must not contain credentials';
    if (url.search || url.hash) return 'must not contain a query or fragment';
    return this.checkHostname(url.hostname);
  }
}
