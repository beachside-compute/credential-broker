// Shows which key is stored, such as "sk-or-…91ab", without revealing it. Short keys get none.
export function keyHint(key: string): string | null {
  if (key.length < 16) return null;

  const prefix = key.slice(0, key.slice(0, 8).lastIndexOf("-") + 1);

  return `${prefix}…${key.slice(-4)}`;
}
