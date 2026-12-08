/** Validations côté client. Le serveur (Pydantic) revalide tout à l'enregistrement. */

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function isIPv4(s: string): boolean {
  return IPV4.test(s);
}

export function isIPv6(s: string): boolean {
  // Analyseur d'hôte WHATWG (navigateur et Node) : fiable pour toutes les formes IPv6.
  if (!/^[0-9a-fA-F:.]+$/.test(s) || !s.includes(":")) return false;
  try {
    new URL(`http://[${s}]/`);
    return true;
  } catch {
    return false;
  }
}

export function isIP(s: string): boolean {
  return isIPv4(s) || isIPv6(s);
}

/** Adresse d'interface au format CIDR : 192.168.1.1/24 ou 2001:db8::1/64. */
export function isInterfaceAddress(s: string): boolean {
  const [ip, prefix, ...rest] = s.split("/");
  if (rest.length || prefix === undefined || !/^\d{1,3}$/.test(prefix)) return false;
  const p = Number(prefix);
  return (isIPv4(ip) && p <= 32) || (isIPv6(ip) && p <= 128);
}

/** Réseau CIDR (bits hôte à zéro non exigés : le serveur normalise les routes). */
export const isCidr = isInterfaceAddress;

export function isMac(s: string): boolean {
  const hex = s.toLowerCase().replace(/[^0-9a-f]/g, "");
  return hex.length === 12 && /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$|^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$|^[0-9a-f]{12}$/i.test(s);
}

export function isVlan(n: number): boolean {
  return Number.isInteger(n) && n >= 1 && n <= 4094;
}

export function isPort(n: number): boolean {
  return Number.isInteger(n) && n >= 0 && n <= 65535;
}

/** Découpe une saisie « a, b ; c » en liste nettoyée. */
export function splitList(s: string): string[] {
  return s.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
}
