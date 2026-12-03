export const SHIELD_PRIME = 145_027_307;
export const SHIELD_LABEL = "145,027,307";
export const PROTOCOL = "AEGIS-SHIELD-1";

const text = new TextEncoder();

export function primeBytes(): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, SHIELD_PRIME);
  return bytes;
}

export function utf8(value: string): Uint8Array {
  return text.encode(value);
}

export function concat(parts: Uint8Array[]): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function eqBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i]! ^ right[i]!;
  return diff === 0;
}

export function hex(bytes: Uint8Array, max?: number): string {
  const view = max === undefined ? bytes : bytes.subarray(0, max);
  let out = "";
  for (let i = 0; i < view.length; i++) out += view[i]!.toString(16).padStart(2, "0");
  if (max !== undefined && bytes.length > max) out += "…";
  return out;
}

export function groupedHex(bytes: Uint8Array, max?: number): string {
  const raw = hex(bytes, max).replace("…", "");
  const groups = raw.match(/.{1,4}/g)?.join(" ") ?? raw;
  return max !== undefined && bytes.length > max ? `${groups} …` : groups;
}

export function toB64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x4000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function fromB64(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export type PrimeReport = {
  prime: boolean;
  bits: number;
  hex: string;
};

export function analyzePrime(n: number): PrimeReport {
  const bits = n.toString(2).length;
  const hexValue = n.toString(16).padStart(8, "0");
  if (n < 2) return { prime: false, bits, hex: hexValue };
  if (n % 2 === 0) return { prime: n === 2, bits, hex: hexValue };
  for (let i = 3; i * i <= n; i += 2) {
    if (n % i === 0) return { prime: false, bits, hex: hexValue };
  }
  return { prime: true, bits, hex: hexValue };
}

export const SHIELD = analyzePrime(SHIELD_PRIME);

export function asBuffer(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  return copy;
}

export async function sha384(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-384", asBuffer(data)));
}
