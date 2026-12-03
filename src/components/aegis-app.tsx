import { useEffect, useRef, useState } from "react";
import { Binary, Fingerprint, RadioTower, Shield } from "lucide-react";
import { SHIELD, SHIELD_LABEL, groupedHex } from "@/lib/crypto/codec";
import { roundTripSelfTest, type TraceLine } from "@/lib/crypto/tunnel";
import {
  loadVault,
  recutVault,
  rememberSelection,
  sealTo,
  type ExitNode,
} from "@/lib/vault";
import { DEVICE_APPS } from "@/lib/egress";
import type { LiveTunnel } from "@/lib/crypto/tunnel";

type Tab = "seal" | "exits" | "wire" | "suite";
type Phase = "boot" | "ready" | "sealing" | "sealed";

type WireRow = {
  id: string;
  app: string;
  dir: "out" | "back";
  seq: number;
  epoch: number;
  plain: string;
  cipher: string;
  tag: string;
  bytes: number;
};

const TABS: { id: Tab; label: string; icon: typeof Shield }[] = [
  { id: "seal", label: "Connect", icon: Shield },
  { id: "exits", label: "Servers", icon: RadioTower },
  { id: "wire", label: "Traffic", icon: Binary },
  { id: "suite", label: "Protocol", icon: Fingerprint },
];

const SUITE = [
  ["Key establishment", "ML-KEM-1024", "FIPS 203 · CNSA 2.0"],
  ["Signatures", "ML-DSA-87", "FIPS 204 · CNSA 2.0"],
  ["Records", "AES-256-GCM", "FIPS 197 · SP 800-38D"],
  ["Hash and KDF", "SHA-384 · HKDF", "FIPS 180-4 · SP 800-56C"],
  ["Transitional share", "ECDH P-384", "Mixed in. Not the CNSA key-establishment algorithm."],
];

function printOf(value: string): string {
  return value.match(/.{1,4}/g)?.join(" ") ?? value;
}

function clock(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  const body = `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
  return hours > 0 ? `${hours}:${body}` : body;
}

function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="size-8" aria-hidden="true">
      <path fill="currentColor" d="M16 3.2 27.2 8.4V17.6c0 6.2-4.6 10.8-11.2 12.6C9.4 28.4 4.8 23.8 4.8 17.6V8.4L16 3.2z" />
      <path fill="var(--color-bg)" d="M16 8.2 22.6 11.4v5.4c0 3.6-2.6 6.2-6.6 7.2-4-1-6.6-3.6-6.6-7.2v-5.4L16 8.2z" />
      <path fill="currentColor" d="M16 12.2 19.2 16 16 20.2 12.8 16 16 12.2z" />
    </svg>
  );
}

export function AegisApp() {
  const [tab, setTab] = useState<Tab>("seal");
  const [phase, setPhase] = useState<Phase>("boot");
  const [bootName, setBootName] = useState("keys");
  const [nodes, setNodes] = useState<ExitNode[]>([]);
  const [selectedId, setSelectedId] = useState("detroit");
  const [error, setError] = useState<string | null>(null);
  const [traces, setTraces] = useState<TraceLine[]>([]);
  const [transcript, setTranscript] = useState("");
  const [handshakeMs, setHandshakeMs] = useState<number | null>(null);
  const [startedAt, setStartedAt] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [records, setRecords] = useState<WireRow[]>([]);
  const [octets, setOctets] = useState(0);
  const [rekeys, setRekeys] = useState(0);
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [selfLines, setSelfLines] = useState<string[] | null>(null);
  const [selfBusy, setSelfBusy] = useState(false);
  const [tunnel, setTunnel] = useState<LiveTunnel | null>(null);
  const connectLock = useRef(false);
  const sendLock = useRef(false);
  const tunnelRef = useRef<LiveTunnel | null>(null);

  useEffect(() => {
    let cancel = false;
    loadVault((name) => {
      if (!cancel) setBootName(name);
    })
      .then((vault) => {
        if (cancel) return;
        setNodes(vault.nodes);
        setSelectedId(vault.selectedId);
        setPhase("ready");
      })
      .catch((err: unknown) => {
        if (cancel) return;
        setError(err instanceof Error ? err.message : "Could not generate exit keys.");
        setPhase("ready");
      });
    return () => {
      cancel = true;
    };
  }, []);

  useEffect(() => {
    if (phase !== "sealed" || startedAt === null) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [phase, startedAt]);

  useEffect(() => {
    tunnelRef.current = tunnel;
  }, [tunnel]);

  useEffect(() => {
    if (phase !== "sealed") return;
    const id = window.setInterval(() => {
      void rotate();
    }, 30000);
    return () => window.clearInterval(id);
  }, [phase, tunnel]);

  const selected = nodes.find((node) => node.id === selectedId) ?? nodes[0];
  const sealed = phase === "sealed";

  function drop() {
    tunnelRef.current = null;
    setTunnel(null);
    setStartedAt(null);
    setRekeys(0);
    setRecords([]);
    setOctets(0);
    setError(null);
    setPhase("ready");
  }

  async function seal() {
    if (!selected || phase === "sealing" || connectLock.current) return;
    if (sealed) {
      drop();
      return;
    }
    connectLock.current = true;
    setError(null);
    setPhase("sealing");
    try {
      const next = await sealTo(selected);
      tunnelRef.current = next;
      setTunnel(next);
      setTraces(next.traces);
      setTranscript(next.transcriptHex);
      setHandshakeMs(Math.round(next.ms));
      setStartedAt(Date.now());
      setNow(Date.now());
      setRecords([]);
      setOctets(0);
      setRekeys(0);
      setPhase("sealed");
    } catch (err: unknown) {
      setTunnel(null);
      setPhase("ready");
      setError(err instanceof Error ? err.message : "The handshake failed.");
    } finally {
      connectLock.current = false;
    }
  }

  function choose(id: string) {
    if (phase === "sealing" || phase === "boot") return;
    if (id === selectedId) return;
    if (sealed) drop();
    setSelectedId(id);
    rememberSelection(id);
  }

  async function recut() {
    tunnelRef.current = null;
    setTunnel(null);
    setStartedAt(null);
    setRecords([]);
    setOctets(0);
    setTraces([]);
    setTranscript("");
    setHandshakeMs(null);
    setRekeys(0);
    setError(null);
    setPhase("boot");
    setBootName("keys");
    try {
      const vault = await recutVault((name) => setBootName(name));
      setNodes(vault.nodes);
      setSelectedId(vault.selectedId);
      setPhase("ready");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Could not generate new keys.");
      setPhase("ready");
    }
  }

  async function rotate() {
    const current = tunnelRef.current;
    if (!current || sendLock.current) return;
    sendLock.current = true;
    setSending(true);
    try {
      const next = await current.rekey();
      if (tunnelRef.current !== current) return;
      setTranscript(next.transcriptHex);
      setRekeys(next.epoch);
    } catch (err: unknown) {
      if (tunnelRef.current !== current) return;
      setError(err instanceof Error ? err.message : "The rekey failed.");
    } finally {
      sendLock.current = false;
      setSending(false);
    }
  }

  async function send(app: string, text: string) {
    const payload = text.trim();
    const current = tunnelRef.current;
    if (!current || !selected || !payload) {
      setError("Blocked. Connect first. Aegis does not send in the clear.");
      return;
    }
    if (sendLock.current) return;
    sendLock.current = true;
    setSending(true);
    setError(null);
    try {
      await wrapOne(current, app, payload, Date.now());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "The record was rejected.");
    } finally {
      sendLock.current = false;
      setSending(false);
    }
  }

  async function coverAll() {
    const current = tunnelRef.current;
    if (!current || !selected) {
      setError("Blocked. Connect first. Aegis does not send in the clear.");
      return;
    }
    if (sendLock.current) return;
    sendLock.current = true;
    setSending(true);
    setError(null);
    try {
      const stamp = Date.now();
      for (let index = 0; index < DEVICE_APPS.length; index += 1) {
        const app = DEVICE_APPS[index];
        if (!app || tunnelRef.current !== current) return;
        await wrapOne(current, app.name, app.request, stamp + index);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "The record was rejected.");
    } finally {
      sendLock.current = false;
      setSending(false);
    }
  }

  async function wrapOne(current: LiveTunnel, app: string, payload: string, stamp: number) {
    if (!selected) return;
    const plain = new TextEncoder().encode(payload);
    const replyText = `${selected.name} accepted ${plain.length} bytes from ${app}`;
    const replyBytes = new TextEncoder().encode(replyText);
    const result = await current.exchange(plain, replyBytes);
    if (tunnelRef.current !== current) return;
    setRecords((rows) => [
      {
        id: `${stamp}-out`,
        app,
        dir: "out",
        seq: result.out.seq,
        epoch: result.epoch,
        plain: payload,
        cipher: groupedHex(result.out.cipher, 24),
        tag: groupedHex(result.out.tag),
        bytes: plain.length,
      },
      {
        id: `${stamp}-back`,
        app,
        dir: "back",
        seq: result.back.seq,
        epoch: result.epoch,
        plain: replyText,
        cipher: groupedHex(result.back.cipher, 24),
        tag: groupedHex(result.back.tag),
        bytes: replyBytes.length,
      },
      ...rows,
    ]);
    setOctets((count) => count + plain.length + replyBytes.length);
    setDraft("");
  }

  async function runSelfTest() {
    setSelfBusy(true);
    setSelfLines(null);
    setError(null);
    try {
      const result = await roundTripSelfTest();
      setSelfLines(result.lines);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Self-test failed.");
      setSelfLines(["Self-test failed."]);
    } finally {
      setSelfBusy(false);
    }
  }

  const status =
    phase === "boot" ? "Preparing" : phase === "sealing" ? "Connecting" : sealed ? "Encrypted" : "Not connected";

  return (
    <div className="mx-auto flex h-dvh w-full max-w-md flex-col">
      <header className="flex shrink-0 items-center gap-3 px-4 pt-5 pb-3">
        <span className="text-signal">
          <Mark />
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-lg font-semibold tracking-wide">Aegis</p>
          <p className="font-mono text-xs text-muted">Shield {SHIELD_LABEL}</p>
        </div>
        <p className="font-mono text-xs text-muted">ML-KEM-1024</p>
      </header>

      <main className="min-h-0 flex-1 overflow-y-auto px-4 pb-6">
        {error ? (
          <p className="mb-3 rounded-2xl border border-fg/15 bg-surface px-3 py-2 text-sm" role="alert">
            {error}
          </p>
        ) : null}

        {tab === "seal" ? (
          <section role="tabpanel" aria-labelledby="tab-seal" className="flex flex-col gap-4">
            <p className="text-sm text-muted">
              Browser, Mail, Maps, Messages, Photos, Store, Music, and Resolver send only through this tunnel. Traffic
              keys rotate while the session stays up.
            </p>
            <div className="flex flex-col items-center gap-4 py-2">
              <button
                type="button"
                onClick={() => void seal()}
                disabled={phase === "boot" || phase === "sealing" || !selected}
                aria-pressed={sealed}
                aria-label={sealed ? "Disconnect" : "Connect"}
                className="relative grid size-52 place-items-center rounded-full border border-fg/15 bg-surface disabled:opacity-60"
              >
                <span className="absolute inset-3 rounded-full border border-fg/10" />
                <span
                  className={
                    sealed
                      ? "aegis-pulse absolute inset-6 rounded-full border border-signal"
                      : "absolute inset-6 rounded-full border border-fg/20"
                  }
                />
                <span className="relative text-center">
                  <span className="block font-mono text-xs tracking-widest text-muted uppercase">Session</span>
                  <span className="mt-1 block max-w-36 text-xl leading-tight font-semibold" aria-live="polite">
                    {status}
                  </span>
                  <span className="mt-1 block font-mono text-sm tabular-nums text-muted">
                    {sealed && startedAt !== null ? clock(now - startedAt) : "00:00"}
                  </span>
                </span>
              </button>
              <div className="text-center">
                <p className="font-medium">{phase === "boot" ? `Preparing ${bootName}` : (selected?.name ?? "No server")}</p>
                <p className="font-mono text-xs text-muted">
                  {selected ? `${selected.place} · ${printOf(selected.fingerprint)}` : "Waiting for keys"}
                </p>
                {sealed ? (
                  <div className="mt-2 flex flex-col items-center gap-2">
                    <p className="font-mono text-xs text-signal">Traffic key {rekeys + 1} · rotates every 30 seconds</p>
                    <button
                      type="button"
                      onClick={() => void rotate()}
                      disabled={sending}
                      className="min-h-11 rounded-full border border-fg/15 px-4 text-sm disabled:opacity-50"
                    >
                      Rekey now
                    </button>
                  </div>
                ) : null}
              </div>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <Stat label="Packets" value={String(records.length)} />
              <Stat label="Bytes" value={String(octets)} />
              <Stat label="Setup" value={handshakeMs === null ? "—" : `${handshakeMs} ms`} />
            </div>
            {traces.length > 0 ? (
              <ol className="flex flex-col gap-2">
                {traces.map((line) => (
                  <li key={line.label} className="rounded-2xl border border-fg/10 bg-surface px-3 py-2">
                    <p className="font-mono text-xs text-signal">{line.label}</p>
                    <p className="text-sm">{line.detail}</p>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="text-sm text-muted">
                Tap the ring to connect to the selected server. The shield prime is bound into the session. It is not the
                encryption key.
              </p>
            )}
          </section>
        ) : null}

        {tab === "exits" ? (
          <section role="tabpanel" aria-labelledby="tab-exits" className="flex flex-col gap-3">
            <p className="text-sm text-muted">
              Each server is an ML-KEM-1024 and ML-DSA-87 identity generated on this device, so both sides of the
              handshake can finish here. A remote server would keep the private key on that server.
            </p>
            <ul className="flex flex-col gap-2">
              {nodes.map((node) => {
                const active = node.id === selected?.id;
                const mark = active && sealed ? "Connected" : active ? "Selected" : node.place;
                return (
                  <li key={node.id}>
                    <button
                      type="button"
                      onClick={() => choose(node.id)}
                      aria-pressed={active}
                      className={
                        active
                          ? "flex w-full flex-col gap-1 rounded-2xl border border-signal bg-surface px-3 py-3 text-left"
                          : "flex w-full flex-col gap-1 rounded-2xl border border-fg/10 bg-surface px-3 py-3 text-left"
                      }
                    >
                      <span className="flex items-baseline justify-between gap-3">
                        <span className="font-medium">{node.name}</span>
                        <span className="font-mono text-xs text-muted">{mark}</span>
                      </span>
                      <span className="font-mono text-xs text-muted">{printOf(node.fingerprint)}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
            <button
              type="button"
              onClick={() => void recut()}
              disabled={phase === "boot" || phase === "sealing"}
              className="min-h-11 rounded-2xl border border-fg/15 px-3 text-sm disabled:opacity-50"
            >
              Generate new server keys
            </button>
          </section>
        ) : null}

        {tab === "wire" ? (
          <section role="tabpanel" aria-labelledby="tab-wire" className="flex flex-col gap-3">
            <p className="text-sm text-muted">
              {sealed
                ? "Every device app below is included. Its request is wrapped, and keys rotate every 30 seconds."
                : "Nothing leaves in the clear. Connect, then wrap each app or all of them."}
            </p>
            <div className="flex flex-wrap gap-2">
              {DEVICE_APPS.map((app) => (
                <button
                  key={app.id}
                  type="button"
                  onClick={() => void send(app.name, app.request)}
                  disabled={sending}
                  className="min-h-11 rounded-full border border-fg/15 px-3 text-sm disabled:opacity-50"
                >
                  {app.name}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => void coverAll()}
              disabled={sending}
              className="min-h-11 rounded-2xl bg-signal px-3 font-medium text-bg disabled:opacity-50"
            >
              {sending ? "Encrypting" : "Wrap all app traffic"}
            </button>
            <form
              className="flex flex-col gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                void send("Custom", draft);
              }}
            >
              <label className="text-sm" htmlFor="payload">
                Custom app payload
              </label>
              <textarea
                id="payload"
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                rows={3}
                maxLength={2000}
                placeholder="Text an app wants to send"
                className="w-full resize-none rounded-2xl border border-fg/10 bg-surface px-3 py-3 text-base text-fg placeholder:text-muted"
              />
              <button
                type="submit"
                disabled={sending || draft.trim().length === 0}
                className="min-h-11 rounded-2xl bg-signal px-3 font-medium text-bg disabled:opacity-50"
              >
                {sending ? "Encrypting" : "Wrap and send"}
              </button>
            </form>
            <ul className="flex flex-col gap-2">
              {records.map((row) => (
                <li key={row.id} className="rounded-2xl border border-fg/10 bg-surface px-3 py-3">
                  <p className="flex items-baseline justify-between gap-3 font-mono text-xs text-muted">
                    <span>{row.dir === "out" ? row.app : "Server"}</span>
                    <span>
                      key {row.epoch + 1} · sequence {row.seq} · {row.bytes} bytes
                    </span>
                  </p>
                  <p className="mt-1 text-sm">{row.plain}</p>
                  <p className="mt-2 font-mono text-xs break-all text-muted">ciphertext {row.cipher}</p>
                  <p className="font-mono text-xs break-all text-signal">tag {row.tag}</p>
                </li>
              ))}
            </ul>
          </section>
        ) : null}

        {tab === "suite" ? (
          <section role="tabpanel" aria-labelledby="tab-suite" className="flex flex-col gap-3">
            <article className="rounded-2xl border border-fg/10 bg-surface px-3 py-3">
              <p className="font-mono text-xs tracking-widest text-signal uppercase">Shield prime</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums">{SHIELD_LABEL}</p>
              <p className="mt-1 font-mono text-xs text-muted">
                {SHIELD.prime ? "prime" : "not prime"} · {SHIELD.bits} bits · 0x{SHIELD.hex}
              </p>
              <p className="mt-2 text-sm text-muted">
                Bound into the signed server identity, the handshake transcript, key derivation, and every encrypted
                record. It separates this protocol from any other. It is not a Diffie–Hellman modulus. A 28-bit prime
                cannot provide secrecy. ML-KEM’s own modulus is q = 3,329.
              </p>
            </article>
            <ul className="flex flex-col gap-2">
              {SUITE.map(([role, name, spec]) => (
                <li key={role} className="rounded-2xl border border-fg/10 bg-surface px-3 py-2">
                  <p className="text-xs text-muted">{role}</p>
                  <p className="font-medium">{name}</p>
                  <p className="font-mono text-xs text-muted">{spec}</p>
                </li>
              ))}
            </ul>
            <article className="rounded-2xl border border-fg/10 bg-surface px-3 py-3">
              <p className="text-xs text-muted">Session transcript</p>
              <p className="mt-1 font-mono text-xs break-all">
                {transcript ? printOf(transcript) : "Connect to bind a transcript."}
              </p>
            </article>
            <button
              type="button"
              onClick={() => void runSelfTest()}
              disabled={selfBusy}
              className="min-h-11 rounded-2xl bg-signal px-3 font-medium text-bg disabled:opacity-50"
            >
              {selfBusy ? "Running" : "Run known-answer self-test"}
            </button>
            {selfLines ? (
              <ul className="flex flex-col gap-1 text-sm">
                {selfLines.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            ) : null}
            <p className="text-sm text-muted">
              These are the algorithms CNSA 2.0 names for key establishment, signatures, symmetric encryption, and
              hashing. That match is not an NSA, NIAP, or FIPS 140 validation. The listed apps are wrapped in this
              session. A page still cannot seize sockets owned by other installed programs.
            </p>
          </section>
        ) : null}
      </main>

      <nav
        role="tablist"
        aria-label="Sections"
        className="grid shrink-0 grid-cols-4 border-t border-fg/10 bg-bg"
      >
        {TABS.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              id={`tab-${item.id}`}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(item.id)}
              className={
                active
                  ? "flex min-h-14 flex-col items-center justify-center gap-1 text-signal"
                  : "flex min-h-14 flex-col items-center justify-center gap-1 text-muted"
              }
            >
              <Icon className="size-5" aria-hidden="true" />
              <span className="text-xs">{item.label}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-2xl border border-fg/10 bg-surface px-2 py-2 text-center">
      <p className="text-xs text-muted">{label}</p>
      <p className="font-mono text-sm tabular-nums">{value}</p>
    </div>
  );
}
