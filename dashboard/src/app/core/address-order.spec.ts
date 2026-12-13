import { addressKey, compareAddresses, ipv4Number, ipv6Number } from './address-order';

describe('the order of addresses', () => {
  it('reads an IPv4 address as its number', () => {
    expect(ipv4Number('0.0.0.0')).toBe(0n);
    expect(ipv4Number('10.0.0.5')).toBe(167772165n);
    expect(ipv4Number('255.255.255.255')).toBe(4294967295n);
  });

  it('does not take other texts for an IPv4 address', () => {
    for (const text of ['', '10.0.0', '10.0.0.5.6', '256.1.1.1', '1.2.3.x', '01.2.3.4', '1.2.3.-4', ' 1.2.3.4']) {
      expect(ipv4Number(text), text).toBeNull();
    }
  });

  it('reads an IPv6 address as its number, with and without "::"', () => {
    expect(ipv6Number('::')).toBe(0n);
    expect(ipv6Number('::1')).toBe(1n);
    expect(ipv6Number('2001:db8::7')).toBe(0x20010db8000000000000000000000007n);
    expect(ipv6Number('fe80::')).toBe(0xfe800000000000000000000000000000n);
    expect(ipv6Number('1:2:3:4:5:6:7:8')).toBe(0x00010002000300040005000600070008n);
  });

  it('does not take other texts for an IPv6 address', () => {
    for (const text of ['', ':', '1:2:3', '1:2:3:4:5:6:7:8:9', '1::2::3', '12345::', 'g::1', '1:2:3:4:5:6:7::8', 'web01']) {
      expect(ipv6Number(text), text).toBeNull();
    }
  });

  it('sorts IPv4 by number, then IPv6, then everything else by its text', () => {
    const addresses = ['web01.example.test', '2001:db8::7', '10.0.0.5', '::1', '9.9.9.9', 'bastion', '198.51.100.23'];

    expect(addresses.sort(compareAddresses)).toEqual([
      '9.9.9.9',
      '10.0.0.5',
      '198.51.100.23',
      '::1',
      '2001:db8::7',
      'bastion',
      'web01.example.test',
    ]);
  });

  it('gives a text that is no address the kind 7, as the command line does', () => {
    expect(addressKey('postgres@db01').kind).toBe(7);
    expect(addressKey('10.0.0.5').kind).toBe(4);
    expect(addressKey('fe80::1').kind).toBe(6);
  });
});
