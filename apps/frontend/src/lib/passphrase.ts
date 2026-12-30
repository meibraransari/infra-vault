/** 32 letters and digits that are not mistaken for each other: there is no i, l, o or u. */
const ALPHABET = '0123456789abcdefghjkmnpqrstvwxyz';
const GROUPS = 5;
const GROUP_LENGTH = 5;

/** A random passphrase of 125 bits, in groups that are easy to read and to type. */
export function generatePassphrase(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(GROUPS * GROUP_LENGTH));
  // Five bits of each byte choose one of the 32 characters, so all of them are equally likely
  const characters = Array.from(bytes, byte => ALPHABET[byte & 31]);
  return Array.from({ length: GROUPS }, (_, group) =>
    characters.slice(group * GROUP_LENGTH, (group + 1) * GROUP_LENGTH).join(''),
  ).join('-');
}
