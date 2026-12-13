/*
  The order of source addresses, as the command line sorts them.

  Sorting addresses as text would put "10.0.0.5" before "9.9.9.9". The text
  report sorts them by their number: IPv4 before IPv6, anything else (a host
  name) last. This file mirrors parsing.address_order, so that the cards of
  the Results screen stand in the order of the blocks of the text report.

  The engine writes every address in its standard spelling, so only that
  spelling is read here. A text in any other spelling is treated as "not an
  address" and sorted last, by its text.
*/

/** The three kinds of subject, in the order they are listed. The numbers are Python's (4, 6, and 7 for the rest). */
const IPV4 = 4;
const IPV6 = 6;
const NOT_AN_ADDRESS = 7;

/** What addresses are compared by: the kind, the number of the address, and the text itself. */
export interface AddressKey {
  kind: number;
  /** A BigInt, because an IPv6 address has 128 bits and an ordinary number holds 53. */
  number: bigint;
  text: string;
}

/** One part of an IPv4 address: 0 to 255, without a zero in front. */
const IPV4_PART = /^(0|[1-9][0-9]{0,2})$/;
/** One group of an IPv6 address: one to four hexadecimal digits. */
const IPV6_GROUP = /^[0-9a-fA-F]{1,4}$/;

/** Return the number of an IPv4 address such as "10.0.0.5". null when the text is not one. */
export function ipv4Number(text: string): bigint | null {
  const parts = text.split('.');
  if (parts.length !== 4) {
    return null;
  }
  let number = 0n;
  for (const part of parts) {
    if (!IPV4_PART.test(part) || Number(part) > 255) {
      return null;
    }
    number = number * 256n + BigInt(part);
  }
  return number;
}

/** Turn the groups of one side of an IPv6 address into numbers. null when a group is not one. */
function ipv6Groups(text: string): bigint[] | null {
  if (text === '') {
    return [];
  }
  const groups: bigint[] = [];
  for (const group of text.split(':')) {
    if (!IPV6_GROUP.test(group)) {
      return null;
    }
    groups.push(BigInt('0x' + group));
  }
  return groups;
}

/**
 * Return the number of an IPv6 address such as "2001:db8::1". null when the text is not one.
 *
 * An address has eight groups of 16 bits. "::" stands for as many zero
 * groups as are missing, and may appear once.
 */
export function ipv6Number(text: string): bigint | null {
  const sides = text.split('::');
  if (sides.length > 2) {
    return null;
  }
  const front = ipv6Groups(sides[0]);
  const back = sides.length === 2 ? ipv6Groups(sides[1]) : [];
  if (front === null || back === null) {
    return null;
  }
  const written = front.length + back.length;
  // Without "::" all eight groups must be written; with it, at least one is left out.
  if ((sides.length === 1 && written !== 8) || (sides.length === 2 && written > 7)) {
    return null;
  }
  const zeros = new Array<bigint>(8 - written).fill(0n);
  let number = 0n;
  for (const group of [...front, ...zeros, ...back]) {
    number = number * 65536n + group;
  }
  return number;
}

/** Return what an address (or any other subject) is sorted by. */
export function addressKey(text: string): AddressKey {
  const asIpv4 = ipv4Number(text);
  if (asIpv4 !== null) {
    return { kind: IPV4, number: asIpv4, text };
  }
  const asIpv6 = ipv6Number(text);
  if (asIpv6 !== null) {
    return { kind: IPV6, number: asIpv6, text };
  }
  return { kind: NOT_AN_ADDRESS, number: 0n, text };
}

/** Compare two texts the plain way: by their characters. Negative when a comes first. */
export function compareText(a: string, b: string): number {
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

/** Compare two addresses for sorting: negative when a comes first, positive when b does. */
export function compareAddresses(a: string, b: string): number {
  const keyA = addressKey(a);
  const keyB = addressKey(b);
  if (keyA.kind !== keyB.kind) {
    return keyA.kind - keyB.kind;
  }
  if (keyA.number !== keyB.number) {
    return keyA.number < keyB.number ? -1 : 1;
  }
  return compareText(a, b);
}
