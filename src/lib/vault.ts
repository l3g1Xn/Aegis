import { SHIELD_PRIME, fromB64, toB64 } from "@/lib/crypto/codec";
import {
  fingerprintOf,
  openTunnel,
  provisionExit,
  type ExitMaterial,
  type LiveTunnel,
} from "@/lib/crypto/tunnel";

export type ExitDef = {
  id: string;
  name: string;
  place: string;
};

export const EXIT_DEFS: ExitDef[] = [
  { id: "detroit", name: "Detroit Yard", place: "Detroit" },
  { id: "ashburn", name: "Ashburn", place: "Northern Virginia" },
  { id: "frankfurt", name: "Frankfurt", place: "Hesse" },
  { id: "tokyo", name: "Tokyo", place: "Kantō" },
];

export type ExitNode = ExitDef & {
  material: ExitMaterial;
  fingerprint: string;
};

type StoredNode = ExitDef & {
  kemPk: string;
  kemSk: string;
  dsaPk: string;
  spki: string;
  pkcs8: string;
  sig: string;
  fingerprint: string;
};

type StoredVault = {
  shield: number;
  selectedId: string;
  nodes: StoredNode[];
};

const KEY = "aegis.vault.v1";

function pack(node: ExitNode): StoredNode {
  return {
    id: node.id,
    name: node.name,
    place: node.place,
    fingerprint: node.fingerprint,
    kemPk: toB64(node.material.kemPk),
    kemSk: toB64(node.material.kemSk),
    dsaPk: toB64(node.material.dsaPk),
    spki: toB64(node.material.spki),
    pkcs8: toB64(node.material.pkcs8),
    sig: toB64(node.material.sig),
  };
}

function unpack(node: StoredNode): ExitNode {
  return {
    id: node.id,
    name: node.name,
    place: node.place,
    fingerprint: node.fingerprint,
    material: {
      kemPk: fromB64(node.kemPk),
      kemSk: fromB64(node.kemSk),
      dsaPk: fromB64(node.dsaPk),
      spki: fromB64(node.spki),
      pkcs8: fromB64(node.pkcs8),
      sig: fromB64(node.sig),
    },
  };
}

async function cutNodes(onProgress?: (name: string) => void): Promise<ExitNode[]> {
  const nodes: ExitNode[] = [];
  for (const def of EXIT_DEFS) {
    onProgress?.(def.name);
    await new Promise((resolve) => setTimeout(resolve, 0));
    const material = await provisionExit();
    const fingerprint = await fingerprintOf(material);
    nodes.push({ ...def, material, fingerprint });
  }
  return nodes;
}

export type Vault = {
  nodes: ExitNode[];
  selectedId: string;
};

let pending: Promise<Vault> | null = null;

function readStored(): StoredVault | null {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredVault;
    if (parsed.shield !== SHIELD_PRIME || !Array.isArray(parsed.nodes) || parsed.nodes.length !== 4) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function writeStored(vault: Vault) {
  const stored: StoredVault = {
    shield: SHIELD_PRIME,
    selectedId: vault.selectedId,
    nodes: vault.nodes.map(pack),
  };
  localStorage.setItem(KEY, JSON.stringify(stored));
}

async function loadOrCut(onProgress?: (name: string) => void): Promise<Vault> {
  const stored = readStored();
  if (stored) {
    const nodes = stored.nodes.map(unpack);
    const known = new Set(EXIT_DEFS.map((def) => def.id));
    if (nodes.every((node) => known.has(node.id))) {
      return {
        nodes,
        selectedId: nodes.some((node) => node.id === stored.selectedId) ? stored.selectedId : "detroit",
      };
    }
  }
  const nodes = await cutNodes(onProgress);
  const vault = { nodes, selectedId: "detroit" };
  writeStored(vault);
  return vault;
}

export function loadVault(onProgress?: (name: string) => void): Promise<Vault> {
  if (!pending) {
    pending = loadOrCut(onProgress).catch((error) => {
      pending = null;
      throw error;
    });
  }
  return pending;
}

export async function recutVault(onProgress?: (name: string) => void): Promise<Vault> {
  localStorage.removeItem(KEY);
  const nodes = await cutNodes(onProgress);
  const vault = { nodes, selectedId: "detroit" };
  writeStored(vault);
  pending = Promise.resolve(vault);
  return vault;
}

export function rememberSelection(id: string) {
  const stored = readStored();
  if (!stored) return;
  stored.selectedId = id;
  localStorage.setItem(KEY, JSON.stringify(stored));
}

export async function sealTo(node: ExitNode): Promise<LiveTunnel> {
  return openTunnel(node.material);
}
