"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import type { NextPage } from "next";
import {
  type Address,
  type Hex,
  createPublicClient,
  createWalletClient,
  formatEther,
  hashMessage,
  http,
  parseEther,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { deployments } from "~~/contracts/bootloaderDeployment";
import {
  type Addresses,
  type LocalKey,
  checkSignature,
  createAndInstall,
  ecdsaKey,
  implementationUpdate,
  installTransportUpdate,
  predictAddress,
  readState,
  removeTransportUpdate,
  rotationUpdate,
  sendCalls,
  signMessageHash,
  signedUpdate,
  transports,
} from "~~/lib/bootloader";

// Test keys only. They live in this browser's localStorage and control nothing of value.
const STORE = "bootloader-lab:v1";
const RPC = process.env.NEXT_PUBLIC_LAB_RPC_URL || "http://127.0.0.1:8545";
const APP: Address = "0x00000000000000000000000000000000000a11ce";
const MESSAGE = "Sign in to example.com";

type Saved = {
  relayer: Hex;
  keys: { label: string; privateKey: Hex }[];
  account?: Address;
  login?: { signature: Hex; madeAt: string };
  nextLabel: number;
};

type State = Awaited<ReturnType<typeof readState>>;

const fresh = (): Saved => ({
  relayer: generatePrivateKey(),
  keys: [
    { label: "A", privateKey: generatePrivateKey() },
    { label: "B", privateKey: generatePrivateKey() },
  ],
  nextLabel: 2,
});

const WalletPage: NextPage = () => {
  const [saved, setSaved] = useState<Saved | null>(null);
  const [chainId, setChainId] = useState<number | null>(null);
  const [state, setState] = useState<State | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [missing, setMissing] = useState(false);
  const [log, setLog] = useState<{ at: string; title: string; lines: string[]; bad?: boolean }[]>([]);

  useEffect(() => {
    const raw = localStorage.getItem(STORE);
    setSaved(raw ? JSON.parse(raw) : fresh());
  }, []);
  useEffect(() => {
    if (saved) localStorage.setItem(STORE, JSON.stringify(saved));
  }, [saved]);

  const pub = useMemo(() => createPublicClient({ transport: http(RPC) }), []);
  useEffect(() => {
    pub.getChainId().then(setChainId, () => setChainId(-1));
  }, [pub]);

  const addresses = chainId ? ((deployments as any)[chainId] as Addresses | undefined) : undefined;

  const ctx = useMemo(() => {
    if (!saved || !chainId || !addresses) return null;
    const chain = {
      id: chainId,
      name: "lab",
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [RPC] } },
    };
    const relayer = createWalletClient({ account: privateKeyToAccount(saved.relayer), chain, transport: http(RPC) });
    const keys: LocalKey[] = saved.keys.map(k => ecdsaKey(k.privateKey, addresses.ecdsaVerifier, k.label));
    return { c: { pub: pub as any, relayer: relayer as any, chainId, addresses }, keys, relayer };
  }, [saved, chainId, addresses, pub]);

  const note = (title: string, lines: string[], bad = false) =>
    setLog(l => [{ at: new Date().toLocaleTimeString(), title, lines, bad }, ...l]);

  const refresh = useCallback(async () => {
    if (!ctx || !saved) return;
    const code = await ctx.c.pub.getCode({ address: ctx.c.addresses.factory });
    setMissing(!code || code === "0x");
    if (!code || code === "0x") return;
    const account =
      saved.account ??
      (await predictAddress(
        ctx.c,
        ctx.keys.map(k => k.signer),
      ));
    if (!saved.account) setSaved(s => (s ? { ...s, account } : s));
    setState(await readState(ctx.c, account));
  }, [ctx, saved]);

  useEffect(() => {
    refresh().catch(() => {});
  }, [refresh]);

  const run = async (title: string, fn: () => Promise<string[]>) => {
    setBusy(title);
    try {
      note(title, await fn());
    } catch (e: any) {
      note(title, [e.shortMessage || e.message || String(e)], true);
    } finally {
      setBusy(null);
      refresh().catch(() => {});
    }
  };

  const local = chainId === 31337;
  const gas = (r: { gasUsed: bigint }) => `gas ${r.gasUsed.toLocaleString()}`;
  const mustSucceed = (r: { status: string }, what: string) => {
    if (r.status !== "success") throw new Error(`${what} reverted on-chain. Nothing changed.`);
  };
  const times = (t: { label: string; ms: number; bytes: number }[]) =>
    t.map(x => `key ${x.label}: ${x.bytes} bytes, ${x.ms} ms`).join(" · ");

  const fundRelayer = async () => {
    if (!ctx) return;
    const balance = await pub.getBalance({ address: ctx.relayer.account.address });
    if (balance < parseEther("0.5") && local) {
      await (pub as any).request({
        method: "anvil_setBalance",
        params: [ctx.relayer.account.address, "0x56BC75E2D63100000"],
      });
    }
  };

  if (!saved || chainId === null) return <div className="p-10">Loading…</div>;
  if (chainId === -1) return <div className="p-10">No chain at {RPC}. Start the local fork first.</div>;
  if (!addresses || !ctx)
    return <div className="p-10">No deployment for chain {chainId}. Run scripts/deployBootloader.mjs.</div>;

  if (missing)
    return (
      <div className="p-10">
        The contracts are not on this chain (was the fork restarted?). Run{" "}
        <code>node packages/nextjs/scripts/deployBootloader.mjs</code>, then reload.
      </div>
    );

  const account = saved.account;
  const deployed = state?.deployed;
  const onV2 = deployed && state.implementation.toLowerCase() === addresses.accountV2.toLowerCase();
  const t = transports(addresses);
  const hash = hashMessage(MESSAGE);

  const checkLogin = async (signature: Hex) => {
    const byApp = await checkSignature(ctx.c, account!, hash, signature, APP);
    const byOther = await checkSignature(ctx.c, account!, hash, signature, ctx.relayer.account.address);
    let viaViem: string;
    try {
      viaViem = String(await pub.verifyMessage({ address: account!, message: MESSAGE, signature }));
    } catch (e: any) {
      viaViem = `error (${e.shortMessage || e.message})`;
    }
    return [
      `asked by the app it was signed for: ${byApp ? "VALID" : "invalid"}`,
      `asked by anyone else: ${byOther ? "VALID" : "invalid"}`,
      `viem verifyMessage (what most sites use): ${viaViem === "true" ? "VALID" : viaViem === "false" ? "invalid" : viaViem}`,
    ];
  };

  const actions: { label: string; show: boolean; fn: () => Promise<string[]> }[] = [
    {
      label: "Create wallet",
      show: !deployed,
      fn: async () => {
        await fundRelayer();
        const r = await createAndInstall(ctx.c, ctx.keys);
        mustSucceed(r.receipt, "Create");
        return [`deployed and installed in one transaction`, gas(r.receipt), times(r.timings)];
      },
    },
    {
      label: "Fund wallet with 1 ETH",
      show: !!deployed && local,
      fn: async () => {
        await fundRelayer();
        const tx = await ctx.relayer.sendTransaction({ to: account!, value: parseEther("1") });
        await pub.waitForTransactionReceipt({ hash: tx });
        return ["sent 1 ETH from the relayer"];
      },
    },
    {
      label: "Send 0.01 ETH",
      show: !!deployed && state.has4337,
      fn: async () => {
        if (state?.deployed && state.balance < parseEther("0.02"))
          throw new Error("The wallet has no ETH. Press “Fund wallet with 1 ETH” first.");
        await fundRelayer();
        const r = await sendCalls(ctx.c, account!, ctx.keys, [
          { target: ctx.relayer.account.address, value: parseEther("0.01"), data: "0x" },
        ]);
        mustSucceed(r.receipt, "The send");
        return [`sent 0.01 ETH as an ERC-4337 UserOp`, gas(r.receipt), times(r.timings)];
      },
    },
    {
      label: "Sign in",
      show: !!deployed && state.has1271,
      fn: async () => {
        const r = await signMessageHash(ctx.c, account!, ctx.keys, hash, APP);
        setSaved(s => (s ? { ...s, login: { signature: r.signature, madeAt: new Date().toLocaleTimeString() } } : s));
        return [`signed "${MESSAGE}"`, times(r.timings), ...(await checkLogin(r.signature))];
      },
    },
    {
      label: "Re-check saved sign-in",
      show: !!deployed && !!saved.login,
      fn: async () => [`signature made at ${saved.login!.madeAt}`, ...(await checkLogin(saved.login!.signature))],
    },
    {
      label: `Swap key ${saved.keys[1]?.label}`,
      show: !!deployed,
      fn: async () => {
        await fundRelayer();
        const label = String.fromCharCode(65 + saved.nextLabel);
        const next = { label, privateKey: generatePrivateKey() };
        const nextKeys = [ctx.keys[0], ecdsaKey(next.privateKey, addresses.ecdsaVerifier, label)];
        const update = await rotationUpdate(ctx.c, account!, state?.deployed ? state.signers : [], nextKeys);
        const r = await signedUpdate(ctx.c, account!, ctx.keys, [update]);
        mustSucceed(r.receipt, "The key swap");
        setSaved(s => (s ? { ...s, keys: [s.keys[0], next], nextLabel: s.nextLabel + 1 } : s));
        return [`key ${saved.keys[1].label} replaced by key ${label}`, gas(r.receipt)];
      },
    },
    {
      label: deployed && state.has4337 ? "Remove 4337 module" : "Add 4337 module",
      show: !!deployed,
      fn: async () => {
        await fundRelayer();
        const had = !!state?.deployed && state.has4337;
        const update = had ? removeTransportUpdate(addresses.transport4337) : installTransportUpdate(t.erc4337);
        const r = await signedUpdate(ctx.c, account!, ctx.keys, [update]);
        mustSucceed(r.receipt, "The module change");
        return [`4337 module ${had ? "removed" : "installed"}`, gas(r.receipt)];
      },
    },
    {
      label: onV2 ? "Switch wallet back to V1" : "Switch wallet to V2",
      show: !!deployed,
      fn: async () => {
        await fundRelayer();
        const next = onV2 ? addresses.accountV1 : addresses.accountV2;
        const r = await signedUpdate(ctx.c, account!, ctx.keys, [implementationUpdate(next)]);
        mustSucceed(r.receipt, "The switch");
        return [`now on ${onV2 ? "V1" : "V2"}`, gas(r.receipt)];
      },
    },
  ];

  return (
    <div className="max-w-3xl mx-auto p-6 space-y-6">
      <div>
        <h1 className="text-3xl font-bold">Bootloader lab</h1>
        <p className="opacity-70">
          leekt/Bootloader with its example wallet. Two keys, both must sign. Chain {chainId} at {RPC}.
        </p>
      </div>

      <div className="card bg-base-100 shadow p-5 space-y-2 text-sm">
        <div>
          <b>Address</b> <span className="font-mono break-all">{account ?? "…"}</span>
        </div>
        <div>
          <b>Keys</b>{" "}
          {ctx.keys.map(k => (
            <span key={k.label} className="badge badge-outline mr-2 font-mono">
              {k.label}: {k.signer.key.slice(0, 10)}…
            </span>
          ))}
        </div>
        {deployed ? (
          <>
            <div>
              <b>Running</b>{" "}
              {state.onBootloader ? "Bootloader (bare)" : onV2 ? "Example wallet V2" : "Example wallet V1"}
            </div>
            <div>
              <b>Change counter</b> {String(state.updateNonce)}
            </div>
            <div>
              <b>Modules</b> ERC-4337 {state.has4337 ? "on" : "off"} · ERC-1271 {state.has1271 ? "on" : "off"}
            </div>
            <div>
              <b>Balance</b> {formatEther(state.balance)} ETH
            </div>
          </>
        ) : (
          <div>
            <b>Not deployed yet.</b> The address above is already fixed by the two keys.
          </div>
        )}
      </div>

      <div className="flex flex-wrap gap-2">
        {actions
          .filter(a => a.show)
          .map(a => (
            <button
              key={a.label}
              className="btn btn-primary btn-sm"
              disabled={!!busy}
              onClick={() => run(a.label, a.fn)}
            >
              {busy === a.label ? "…" : a.label}
            </button>
          ))}
        <button
          className="btn btn-ghost btn-sm"
          disabled={!!busy}
          onClick={() => {
            setSaved(fresh());
            setState(null);
            setLog([]);
          }}
        >
          Start over
        </button>
      </div>

      <div className="space-y-2">
        {log.map((entry, i) => (
          <div key={i} className={`card p-3 text-sm ${entry.bad ? "bg-error/20" : "bg-base-200"}`}>
            <div className="font-bold">
              {entry.title} <span className="opacity-50 font-normal">{entry.at}</span>
            </div>
            {entry.lines.map((line, j) => (
              <div key={j} className="font-mono text-xs break-all">
                {line}
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
};

export default WalletPage;
