import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  PROTOCOL,
  SHIELD_LABEL,
  asBuffer,
  concat,
  eqBytes,
  hex,
  primeBytes,
  sha384,
  utf8,
} from "@/lib/crypto/codec";

const CONTEXT = utf8("aegis-shield-v1");
const P384 = { name: "ECDH", namedCurve: "P-384" } as const;

export type ExitMaterial = {
  kemPk: Uint8Array;
  kemSk: Uint8Array;
  dsaPk: Uint8Array;
  spki: Uint8Array;
  pkcs8: Uint8Array;
  sig: Uint8Array;
};

export type TraceLine = {
  label: string;
  detail: string;
};

export type SealedRecord = {
  seq: number;
  cipher: Uint8Array;
  tag: Uint8Array;
};

export type Exchange = {
  out: SealedRecord;
  back: SealedRecord;
  opened: Uint8Array;
  reply: Uint8Array;
  epoch: number;
};

export type LiveTunnel = {
  ms: number;
  transcriptHex: string;
  traces: TraceLine[];
  exchange: (plain: Uint8Array, reply: Uint8Array) => Promise<Exchange>;
  rekey: () => Promise<{ ms: number; transcriptHex: string; epoch: number }>;
  tamperRejected: () => Promise<boolean>;
};

function identityMessage(kemPk: Uint8Array, spki: Uint8Array): Uint8Array {
  return concat([utf8(`${PROTOCOL}|exit-identity`), primeBytes(), kemPk, spki]);
}

function xorSeq(iv: Uint8Array, seq: number): Uint8Array<ArrayBuffer> {
  const nonce = new Uint8Array(12);
  nonce.set(iv.subarray(0, 12));
  const view = new DataView(nonce.buffer);
  const hi = Math.floor(seq / 0x100000000);
  const lo = seq >>> 0;
  view.setUint32(4, view.getUint32(4) ^ hi);
  view.setUint32(8, view.getUint32(8) ^ lo);
  return nonce;
}

function aad(dir: number, seq: number, plainLength: number): Uint8Array {
  const out = new Uint8Array(15);
  out.set(primeBytes(), 0);
  out[4] = dir;
  const view = new DataView(out.buffer);
  view.setUint32(5, Math.floor(seq / 0x100000000));
  view.setUint32(9, seq >>> 0);
  view.setUint16(13, plainLength);
  return out;
}

async function importAes(raw: Uint8Array): Promise<CryptoKey> {
  const copy = asBuffer(raw);
  const key = await crypto.subtle.importKey("raw", copy, "AES-GCM", false, ["encrypt", "decrypt"]);
  copy.fill(0);
  raw.fill(0);
  return key;
}

async function ecdhShared(privateKey: CryptoKey, peerSpki: Uint8Array): Promise<Uint8Array> {
  const pub = await crypto.subtle.importKey("spki", asBuffer(peerSpki), P384, false, []);
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, privateKey, 384);
  return new Uint8Array(bits);
}

async function deriveTraffic(
  ssKem: Uint8Array,
  ssEcdh: Uint8Array,
  transcript: Uint8Array,
): Promise<{ c2s: CryptoKey; s2c: CryptoKey; c2sIv: Uint8Array; s2cIv: Uint8Array }> {
  const ikm = concat([ssKem, ssEcdh]);
  const ikmBuf = asBuffer(ikm);
  const base = await crypto.subtle.importKey("raw", ikmBuf, "HKDF", false, ["deriveBits"]);
  const info = asBuffer(concat([utf8(`${PROTOCOL}|traffic`), primeBytes()]));
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-384", salt: asBuffer(transcript), info },
    base,
    88 * 8,
  );
  ikm.fill(0);
  ikmBuf.fill(0);
  ssKem.fill(0);
  ssEcdh.fill(0);
  const raw = new Uint8Array(bits);
  const c2sRaw = raw.slice(0, 32);
  const s2cRaw = raw.slice(32, 64);
  const c2sIv = raw.slice(64, 76);
  const s2cIv = raw.slice(76, 88);
  const c2s = await importAes(c2sRaw);
  const s2c = await importAes(s2cRaw);
  raw.fill(0);
  return { c2s, s2c, c2sIv, s2cIv };
}

async function aeadEncrypt(
  key: CryptoKey,
  iv: Uint8Array,
  dir: number,
  seq: number,
  plain: Uint8Array,
): Promise<SealedRecord & { packed: Uint8Array }> {
  if (plain.length > 65535) throw new Error("Record longer than 65535 bytes.");
  const packed = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: xorSeq(iv, seq),
        additionalData: asBuffer(aad(dir, seq, plain.length)),
        tagLength: 128,
      },
      key,
      asBuffer(plain),
    ),
  );
  return {
    seq,
    packed,
    cipher: packed.slice(0, packed.length - 16),
    tag: packed.slice(packed.length - 16),
  };
}

async function aeadDecrypt(
  key: CryptoKey,
  iv: Uint8Array,
  dir: number,
  seq: number,
  packed: Uint8Array,
): Promise<Uint8Array> {
  const plainLength = packed.length - 16;
  const opened = new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: xorSeq(iv, seq),
        additionalData: asBuffer(aad(dir, seq, plainLength)),
        tagLength: 128,
      },
      key,
      asBuffer(packed),
    ),
  );
  return opened;
}

async function transcriptOf(
  kemPk: Uint8Array,
  spki: Uint8Array,
  ephSpki: Uint8Array,
  kemCt: Uint8Array,
): Promise<Uint8Array> {
  return sha384(concat([utf8(PROTOCOL), primeBytes(), kemPk, spki, ephSpki, kemCt]));
}

async function finishedPlain(transcript: Uint8Array, side: string): Promise<Uint8Array> {
  return sha384(concat([transcript, utf8(side)]));
}

export async function provisionExit(): Promise<ExitMaterial> {
  const kem = ml_kem1024.keygen();
  const dsa = ml_dsa87.keygen();
  const pair = await crypto.subtle.generateKey(P384, true, ["deriveBits"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const message = identityMessage(kem.publicKey, spki);
  const sig = ml_dsa87.sign(message, dsa.secretKey, { context: CONTEXT });
  if (!ml_dsa87.verify(sig, message, dsa.publicKey, { context: CONTEXT })) {
    throw new Error("ML-DSA-87 pairwise test failed.");
  }
  dsa.secretKey.fill(0);
  const encap = ml_kem1024.encapsulate(kem.publicKey);
  const back = ml_kem1024.decapsulate(encap.cipherText, kem.secretKey);
  if (!eqBytes(encap.sharedSecret, back)) throw new Error("ML-KEM-1024 pairwise test failed.");
  encap.sharedSecret.fill(0);
  back.fill(0);
  return {
    kemPk: kem.publicKey,
    kemSk: kem.secretKey,
    dsaPk: dsa.publicKey,
    spki,
    pkcs8,
    sig,
  };
}

export async function fingerprintOf(exit: ExitMaterial): Promise<string> {
  const digest = await sha384(concat([exit.kemPk, exit.dsaPk, exit.spki]));
  return hex(digest.subarray(0, 8));
}

export async function openTunnel(exit: ExitMaterial): Promise<LiveTunnel> {
  const started = performance.now();
  const traces: TraceLine[] = [];
  const message = identityMessage(exit.kemPk, exit.spki);
  if (!ml_dsa87.verify(exit.sig, message, exit.dsaPk, { context: CONTEXT })) {
    throw new Error("Exit identity signature rejected.");
  }
  traces.push({
    label: "ML-DSA-87",
    detail: `Identity signature accepted (${exit.sig.length.toLocaleString("en-US")} bytes).`,
  });

  const eph = await crypto.subtle.generateKey(P384, true, ["deriveBits"]);
  const ephSpki = new Uint8Array(await crypto.subtle.exportKey("spki", eph.publicKey));
  const encap = ml_kem1024.encapsulate(exit.kemPk);
  traces.push({
    label: "ML-KEM-1024",
    detail: `Encapsulation ciphertext is ${encap.cipherText.length.toLocaleString("en-US")} bytes.`,
  });

  const ssEcdh = await ecdhShared(eph.privateKey, exit.spki);
  traces.push({
    label: "ECDH P-384",
    detail: "Transitional share mixed in. It is not used on its own.",
  });

  const transcript = await transcriptOf(exit.kemPk, exit.spki, ephSpki, encap.cipherText);
  let clientKeys = await deriveTraffic(new Uint8Array(encap.sharedSecret), ssEcdh, transcript);
  encap.sharedSecret.fill(0);

  const ssKemExit = ml_kem1024.decapsulate(encap.cipherText, exit.kemSk);
  const exitPriv = await crypto.subtle.importKey("pkcs8", asBuffer(exit.pkcs8), P384, false, ["deriveBits"]);
  const ssEcdhExit = await ecdhShared(exitPriv, ephSpki);
  const transcriptExit = await transcriptOf(exit.kemPk, exit.spki, ephSpki, encap.cipherText);
  let exitKeys = await deriveTraffic(new Uint8Array(ssKemExit), ssEcdhExit, transcriptExit);
  ssKemExit.fill(0);

  const clientFinished = await finishedPlain(transcript, "client-finished");
  const clientRecord = await aeadEncrypt(clientKeys.c2s, clientKeys.c2sIv, 0, 0, clientFinished);
  const openedFinished = await aeadDecrypt(
    exitKeys.c2s,
    exitKeys.c2sIv,
    0,
    0,
    clientRecord.packed,
  );
  const expectClient = await finishedPlain(transcriptExit, "client-finished");
  if (!eqBytes(openedFinished, expectClient)) throw new Error("The client confirmation did not match.");

  const serverFinished = await finishedPlain(transcriptExit, "server-finished");
  const serverRecord = await aeadEncrypt(exitKeys.s2c, exitKeys.s2cIv, 1, 0, serverFinished);
  const openedServer = await aeadDecrypt(clientKeys.s2c, clientKeys.s2cIv, 1, 0, serverRecord.packed);
  const expectServer = await finishedPlain(transcript, "server-finished");
  if (!eqBytes(openedServer, expectServer)) throw new Error("The server confirmation did not match.");

  traces.push({
    label: "HKDF-SHA-384",
    detail: `Traffic keys confirmed. Transcript ${hex(transcript, 6)}.`,
  });
  traces.push({
    label: "AES-256-GCM",
    detail: `Shield ${SHIELD_LABEL} is bound into the transcript, key derivation, and every record.`,
  });

  let bound = transcript;
  let seqC = 1;
  let seqS = 1;
  let epoch = 0;
  let chain: Promise<unknown> = Promise.resolve();

  function lock<T>(run: () => Promise<T>): Promise<T> {
    const next = chain.then(run, run);
    chain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  return {
    ms: performance.now() - started,
    transcriptHex: hex(transcript),
    traces,
    exchange(plain: Uint8Array, reply: Uint8Array): Promise<Exchange> {
      return lock(async () => {
        const outSeq = seqC;
        const out = await aeadEncrypt(clientKeys.c2s, clientKeys.c2sIv, 0, outSeq, plain);
        const opened = await aeadDecrypt(exitKeys.c2s, exitKeys.c2sIv, 0, outSeq, out.packed);
        if (!eqBytes(opened, plain)) throw new Error("The server rejected the record.");
        seqC += 1;
        const inSeq = seqS;
        const back = await aeadEncrypt(exitKeys.s2c, exitKeys.s2cIv, 1, inSeq, reply);
        const replyOpened = await aeadDecrypt(clientKeys.s2c, clientKeys.s2cIv, 1, inSeq, back.packed);
        if (!eqBytes(replyOpened, reply)) throw new Error("The reply failed authentication.");
        seqS += 1;
        return {
          out: { seq: out.seq, cipher: out.cipher, tag: out.tag },
          back: { seq: back.seq, cipher: back.cipher, tag: back.tag },
          opened,
          reply: replyOpened,
          epoch,
        };
      });
    },
    rekey() {
      return lock(async () => {
        const mark = performance.now();
        const fresh = await crypto.subtle.generateKey(P384, true, ["deriveBits"]);
        const freshSpki = new Uint8Array(await crypto.subtle.exportKey("spki", fresh.publicKey));
        const nextEncap = ml_kem1024.encapsulate(exit.kemPk);
        const nextEcdh = await ecdhShared(fresh.privateKey, exit.spki);
        const nextTranscript = await sha384(
          concat([utf8(`${PROTOCOL}|rekey`), primeBytes(), bound, freshSpki, nextEncap.cipherText]),
        );
        const nextClient = await deriveTraffic(new Uint8Array(nextEncap.sharedSecret), nextEcdh, nextTranscript);
        nextEncap.sharedSecret.fill(0);
        const nextKem = ml_kem1024.decapsulate(nextEncap.cipherText, exit.kemSk);
        const nextEcdhExit = await ecdhShared(exitPriv, freshSpki);
        const nextExit = await deriveTraffic(new Uint8Array(nextKem), nextEcdhExit, nextTranscript);
        nextKem.fill(0);

        const clientDone = await finishedPlain(nextTranscript, "rekey-client");
        const clientRecord = await aeadEncrypt(nextClient.c2s, nextClient.c2sIv, 0, 0, clientDone);
        const openedClient = await aeadDecrypt(nextExit.c2s, nextExit.c2sIv, 0, 0, clientRecord.packed);
        if (!eqBytes(openedClient, await finishedPlain(nextTranscript, "rekey-client"))) {
          throw new Error("The rekey confirmation did not match.");
        }
        const serverDone = await finishedPlain(nextTranscript, "rekey-server");
        const serverRecord = await aeadEncrypt(nextExit.s2c, nextExit.s2cIv, 1, 0, serverDone);
        const openedServer = await aeadDecrypt(nextClient.s2c, nextClient.s2cIv, 1, 0, serverRecord.packed);
        if (!eqBytes(openedServer, await finishedPlain(nextTranscript, "rekey-server"))) {
          throw new Error("The rekey confirmation did not match.");
        }

        clientKeys = nextClient;
        exitKeys = nextExit;
        bound = nextTranscript;
        seqC = 1;
        seqS = 1;
        epoch += 1;
        return { ms: performance.now() - mark, transcriptHex: hex(bound), epoch };
      });
    },
    async tamperRejected(): Promise<boolean> {
      const probe = utf8("tamper-probe");
      const sealed = await aeadEncrypt(clientKeys.c2s, clientKeys.c2sIv, 0, 0xffffffff, probe);
      sealed.packed[0] = sealed.packed[0]! ^ 0x01;
      try {
        await aeadDecrypt(exitKeys.c2s, exitKeys.c2sIv, 0, 0xffffffff, sealed.packed);
        return false;
      } catch {
        return true;
      }
    },
  };
}

export async function roundTripSelfTest(): Promise<{ ok: boolean; lines: string[] }> {
  const lines: string[] = [];
  const exit = await provisionExit();
  const tunnel = await openTunnel(exit);
  lines.push(`Handshake finished in ${Math.round(tunnel.ms)} ms. The transcript is bound.`);
  const plain = utf8("aegis self-test");
  const reply = utf8("exit accepted");
  const result = await tunnel.exchange(plain, reply);
  if (!eqBytes(result.opened, plain) || !eqBytes(result.reply, reply)) {
    throw new Error("The round-trip plaintext did not match.");
  }
  lines.push(
    `AES-256-GCM round trip succeeded (sequence ${result.out.seq} each way).`,
  );
  const rotated = await tunnel.rekey();
  const again = await tunnel.exchange(plain, reply);
  if (!eqBytes(again.opened, plain) || again.epoch !== rotated.epoch || again.out.seq !== 1) {
    throw new Error("The rekey did not replace the traffic keys.");
  }
  lines.push(`Rekey ${rotated.epoch} finished in ${Math.round(rotated.ms)} ms. Traffic keys were replaced.`);
  const rejected = await tunnel.tamperRejected();
  if (!rejected) throw new Error("Tampered ciphertext was accepted.");
  lines.push("A flipped ciphertext byte was rejected by the GCM tag.");
  lines.push("ML-KEM-1024, ML-DSA-87, P-384, HKDF-SHA-384 confirmed on this device.");
  return { ok: true, lines };
}
