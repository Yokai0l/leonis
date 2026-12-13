/*
  The link from an ATT&CK id to its page on attack.mitre.org.

  The id comes from a report, and a report can come from a file that anybody
  wrote. So a link is only built from an id that has exactly the shape of a
  technique id. Anything else is shown as plain text, never as a link.
*/

/** A technique id: "T", four digits, and for a sub-technique a point and three more digits. */
const TECHNIQUE_ID = /^T[0-9]{4}(\.[0-9]{3})?$/;

/**
 * Return the address of the ATT&CK page of a technique id, or null when the text is not such an id.
 *
 * "T1110" gives https://attack.mitre.org/techniques/T1110/ and
 * "T1110.001" gives https://attack.mitre.org/techniques/T1110/001/.
 */
export function attackUrl(id: string): string | null {
  if (!TECHNIQUE_ID.test(id)) {
    return null;
  }
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}
