import { describe, expect, it } from 'vitest';
import { isBlockedIP, validateUrlForSandbox } from '../src/ssrfGuard.js';

describe('worker SSRF guard', () => {
  it('blocks loopback, RFC1918, metadata, CGNAT, and private IPv6', () => {
    const blocked = [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.50',
      '169.254.169.254',
      '100.64.0.1',
      '::1',
      'fe80::1',
      'fc00::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
    ];
    for (const ip of blocked) {
      expect(isBlockedIP(ip), `expected ${ip} blocked`).toBe(true);
    }
    expect(isBlockedIP('93.184.216.34')).toBe(false);
    expect(isBlockedIP('2606:2800:220:1:248:1893:25c8:1946')).toBe(false);
  });

  it('blocks exotic IPv4 encodings, private DNS answers, and non-HTTP schemes', async () => {
    const fakeLookup = async (host: string) => {
      if (host === 'rebind.evil.test') return [{ address: '169.254.169.254' }];
      if (host === 'public.example.test') return [{ address: '93.184.216.34' }];
      return [];
    };

    expect((await validateUrlForSandbox('http://2130706433/', fakeLookup)).allowed).toBe(false);
    expect((await validateUrlForSandbox('http://0x7f000001/', fakeLookup)).allowed).toBe(false);
    expect((await validateUrlForSandbox('http://0177.0.0.1/', fakeLookup)).allowed).toBe(false);
    expect((await validateUrlForSandbox('http://metadata.google.internal/', fakeLookup)).allowed).toBe(false);
    expect((await validateUrlForSandbox('file:///etc/passwd', fakeLookup)).allowed).toBe(false);
    expect((await validateUrlForSandbox('https://rebind.evil.test/login', fakeLookup)).allowed).toBe(false);

    expect((await validateUrlForSandbox('https://public.example.test/', fakeLookup)).allowed).toBe(true);
  });
});
