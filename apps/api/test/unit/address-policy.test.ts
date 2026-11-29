import { describe, expect, it } from 'vitest';
import { AddressPolicy } from '../../src/k8s/address-policy.js';

describe('AddressPolicy', () => {
  const strict = new AddressPolicy({ allowLoopback: false });
  const dev = new AddressPolicy({ allowLoopback: true });

  it.each([
    'https://k8s.example.com',
    'https://10.0.0.10:6443',
    'https://172.20.1.5:443',
    'https://192.168.1.20:6443',
    'https://[fd12:3456::1]:6443',
    'https://rancher.example.com/k8s/clusters/c-m-abc123',
  ])('allows %s', (url) => {
    expect(strict.checkUrl(url)).toBeUndefined();
  });

  it.each([
    ['http://k8s.example.com', 'must use https'],
    ['https://user:pass@k8s.example.com', 'credentials'],
    ['https://k8s.example.com/?x=1', 'query'],
    ['https://127.0.0.1:6443', 'not allowed'],
    ['https://localhost:6443', 'loopback'],
    ['https://api.localhost', 'loopback'],
    ['https://[::1]:6443', 'not allowed'],
    ['https://[::ffff:127.0.0.1]:6443', 'not allowed'],
    ['https://169.254.169.254', 'not allowed'],
    ['https://[fe80::1]', 'not allowed'],
    ['https://[fd00:ec2::254]', 'not allowed'],
    ['https://100.100.100.200', 'not allowed'],
    ['https://metadata.google.internal', 'metadata'],
    ['https://0.0.0.0:6443', 'not allowed'],
    ['https://224.0.0.1', 'not allowed'],
    ['not a url', 'valid URL'],
  ])('blocks %s', (url, reason) => {
    expect(strict.checkUrl(url)).toContain(reason);
  });

  it('allows loopback only when explicitly enabled (development)', () => {
    expect(dev.checkUrl('https://127.0.0.1:6443')).toBeUndefined();
    expect(dev.checkUrl('https://localhost:6443')).toBeUndefined();
    expect(dev.checkUrl('https://169.254.169.254')).toContain('not allowed');
    expect(dev.checkUrl('https://metadata.google.internal')).toContain('metadata');
  });
});
