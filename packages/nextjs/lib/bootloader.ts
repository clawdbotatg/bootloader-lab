// Client-side helpers for leekt/Bootloader and its example AccountModular wallet.
// Everything here mirrors what the contracts hash and check; nothing is invented.
import {
  type Address,
  type Hex,
  type PublicClient,
  type WalletClient,
  concatHex,
  encodeAbiParameters,
  encodeFunctionData,
  keccak256,
  numberToHex,
  size,
  toFunctionSelector,
  toHex,
} from "viem";
import { sign as ecdsaSign, privateKeyToAddress } from "viem/accounts";
import { abis } from "~~/contracts/bootloaderDeployment";

export const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009" as const;
export const BATCH_OPDATA_MODE = "0x0100000000007821000100000000000000000000000000000000000000000000" as const;
export const ATOMIC_BATCH_MODE = "0x0100000000000000000000000000000000000000000000000000000000000000" as const;
export const ERC1271_MAGIC = "0x1626ba7e" as const;
const ZERO = "0x0000000000000000000000000000000000000000" as const;

export type Addresses = {
  factory: Address;
  bootloader: Address;
  accountV1: Address;
  accountV2: Address;
  ecdsaVerifier: Address;
  sphincsVerifier: Address;
  transport4337: Address;
  transport1271: Address;
};

export type Signer = { verifier: Address; key: Hex };
export type Call = { target: Address; value: bigint; data: Hex };

/** A key we hold. `sign` returns the raw proof its verifier expects for a 32-byte digest. */
export type LocalKey = {
  label: string;
  signer: Signer;
  sign: (digest: Hex) => Promise<Hex>;
};

export function ecdsaKey(privateKey: Hex, verifier: Address, label = "ECDSA"): LocalKey {
  return {
    label,
    signer: { verifier, key: privateKeyToAddress(privateKey) as Hex },
    sign: async digest => (await ecdsaSign({ hash: digest, privateKey, to: "hex" })) as Hex,
  };
}

const signerTuple = [
  {
    type: "tuple[]",
    components: [
      { name: "verifier", type: "address" },
      { name: "key", type: "bytes" },
    ],
  },
] as const;

const transportTuple = {
  type: "tuple[]",
  components: [
    { name: "module", type: "address" },
    { name: "selectors", type: "bytes4[]" },
    { name: "executor", type: "address" },
  ],
} as const;

const callTuple = {
  type: "tuple[]",
  components: [
    { name: "target", type: "address" },
    { name: "value", type: "uint256" },
    { name: "data", type: "bytes" },
  ],
} as const;

export const signersHash = (list: Signer[]) => keccak256(encodeAbiParameters(signerTuple, [list]));

/** keccak256(abi.encode(implementation, updateNonce, signers)) */
export const authorityHash = (implementation: Address, nonce: bigint, list: Signer[]) =>
  keccak256(
    encodeAbiParameters([{ type: "address" }, { type: "uint256" }, signerTuple[0]], [implementation, nonce, list]),
  );

const DOMAIN_TYPEHASH = keccak256(
  toHex("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
);
const EXECUTE_TYPEHASH = keccak256(toHex("Execute(bytes32 state,address route,bytes[] calls)"));
const ACCOUNT_SIGNATURE_TYPEHASH = keccak256(toHex("AccountSignature(bytes32 state,address caller,bytes32 hash)"));

/** EIP-712 digest in the "Bootloader"/"1" domain of the account. */
export function typed(chainId: number, account: Address, structHash: Hex): Hex {
  const domain = keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }, { type: "address" }],
      [DOMAIN_TYPEHASH, keccak256(toHex("Bootloader")), keccak256(toHex("1")), BigInt(chainId), account],
    ),
  );
  return keccak256(concatHex(["0x1901", domain, structHash]));
}

/** One uint16 big-endian length and raw proof per signer, in signer order. */
export function frame(proofs: Hex[]): Hex {
  return concatHex(proofs.flatMap(p => [numberToHex(size(p), { size: 2 }), p]));
}

/** Every key signs the same digest, in order. Returns the framed bundle and how long each key took. */
export async function signAll(keys: LocalKey[], digest: Hex) {
  const proofs: Hex[] = [];
  const timings: { label: string; ms: number; bytes: number }[] = [];
  for (const key of keys) {
    const start = performance.now();
    const proof = await key.sign(digest);
    timings.push({ label: key.label, ms: Math.round(performance.now() - start), bytes: size(proof) });
    proofs.push(proof);
  }
  return { signature: frame(proofs), timings };
}

const sel = (sig: string) => toFunctionSelector(sig);

export function transports(a: Addresses) {
  return {
    erc4337: {
      module: a.transport4337,
      selectors: [
        sel("validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)"),
        sel("entryPoint()"),
        sel("executionHash(bytes32)"),
        sel("validationUpdateHash(bytes32,bytes)"),
      ],
      executor: ENTRY_POINT as Address,
    },
    erc1271: {
      module: a.transport1271,
      selectors: [sel("isValidSignature(bytes32,bytes)")],
      executor: ZERO as Address,
    },
  };
}

type Clients = { pub: PublicClient; relayer: WalletClient; chainId: number; addresses: Addresses };

export async function predictAddress(c: Clients, initial: Signer[], nonce = 0n): Promise<Address> {
  return (await c.pub.readContract({
    address: c.addresses.factory,
    abi: abis.factory,
    functionName: "getAddress",
    args: [initial, nonce],
  })) as Address;
}

/**
 * First use. Deploys the proxy and, in the same transaction, moves it from Bootloader to
 * AccountModular with the chosen transports. The signature names the relayer as route.
 */
export async function createAndInstall(
  c: Clients,
  keys: LocalKey[],
  opts: { nonce?: bigint; with4337?: boolean; with1271?: boolean } = {},
) {
  const { nonce = 0n, with4337 = true, with1271 = true } = opts;
  const initial = keys.map(k => k.signer);
  const account = await predictAddress(c, initial, nonce);
  const t = transports(c.addresses);
  const install = [...(with4337 ? [t.erc4337] : []), ...(with1271 ? [t.erc1271] : [])];
  const initData = encodeFunctionData({
    abi: abis.account,
    functionName: "activate",
    args: [signersHash(initial), install],
  });
  const migrate = encodeFunctionData({
    abi: abis.bootloader,
    functionName: "migrate",
    args: [c.addresses.accountV1, initData],
  });
  const route = c.relayer.account!.address;
  const state = authorityHash(c.addresses.bootloader, 0n, initial);
  const digest = typed(
    c.chainId,
    account,
    keccak256(
      encodeAbiParameters(
        [{ type: "bytes32" }, { type: "bytes32" }, { type: "address" }, { type: "bytes32" }],
        [EXECUTE_TYPEHASH, state, route, keccak256(keccak256(migrate))],
      ),
    ),
  );
  const { signature, timings } = await signAll(keys, digest);
  const hash = await c.relayer.writeContract({
    address: c.addresses.factory,
    abi: abis.factory,
    functionName: "createAndMigrateWithSig",
    args: [initial, nonce, [migrate], signature],
    chain: c.relayer.chain,
    account: c.relayer.account!,
  });
  const receipt = await c.pub.waitForTransactionReceipt({ hash });
  return { account, receipt, timings, signatureBytes: size(signature) };
}

export async function readState(c: Clients, account: Address) {
  const code = await c.pub.getCode({ address: account });
  if (!code || code === "0x") return { deployed: false as const };
  const read = (functionName: string, args: unknown[] = []) =>
    c.pub.readContract({ address: account, abi: abis.account as any, functionName, args } as any);
  const implSlot = await c.pub.getStorageAt({
    address: account,
    slot: "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
  });
  const implementation = `0x${implSlot!.slice(26)}` as Address;
  const [signers, updateNonce] = (await Promise.all([read("signers"), read("updateNonce")])) as [Signer[], bigint];
  const onBootloader = implementation.toLowerCase() === c.addresses.bootloader.toLowerCase();
  const has = async (signature: string) =>
    onBootloader ? false : ((await read("transportFor", [sel(signature)])) as Address) !== ZERO;
  return {
    deployed: true as const,
    implementation,
    onBootloader,
    signers,
    updateNonce,
    has4337: await has(
      "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)",
    ),
    has1271: await has("isValidSignature(bytes32,bytes)"),
    balance: await c.pub.getBalance({ address: account }),
  };
}

const entryPointAbi = [
  {
    type: "function",
    name: "getNonce",
    stateMutability: "view",
    inputs: [
      { name: "sender", type: "address" },
      { name: "key", type: "uint192" },
    ],
    outputs: [{ type: "uint256" }],
  },
  {
    type: "function",
    name: "getUserOpHash",
    stateMutability: "view",
    inputs: [{ name: "op", type: "tuple", components: userOpComponents() }],
    outputs: [{ type: "bytes32" }],
  },
  {
    type: "function",
    name: "handleOps",
    stateMutability: "nonpayable",
    inputs: [
      { name: "ops", type: "tuple[]", components: userOpComponents() },
      { name: "beneficiary", type: "address" },
    ],
    outputs: [],
  },
] as const;

function userOpComponents() {
  return [
    { name: "sender", type: "address" },
    { name: "nonce", type: "uint256" },
    { name: "initCode", type: "bytes" },
    { name: "callData", type: "bytes" },
    { name: "accountGasLimits", type: "bytes32" },
    { name: "preVerificationGas", type: "uint256" },
    { name: "gasFees", type: "bytes32" },
    { name: "paymasterAndData", type: "bytes" },
    { name: "signature", type: "bytes" },
  ] as const;
}

const pack128 = (hi: bigint, lo: bigint) => numberToHex((hi << 128n) | lo, { size: 32 });

/**
 * Send calls from the account as one ERC-4337 UserOp. The relayer acts as its own bundler
 * and calls EntryPoint.handleOps directly; the account pays the EntryPoint from its balance.
 */
export async function sendCalls(c: Clients, account: Address, keys: LocalKey[], calls: Call[]) {
  const callData = encodeFunctionData({
    abi: abis.account,
    functionName: "execute",
    args: [ATOMIC_BATCH_MODE, encodeAbiParameters([callTuple], [calls])],
  });
  const nonce = await c.pub.readContract({
    address: ENTRY_POINT,
    abi: entryPointAbi,
    functionName: "getNonce",
    args: [account, 0n],
  });
  const fees = await c.pub.estimateFeesPerGas();
  const op = {
    sender: account,
    nonce,
    initCode: "0x" as Hex,
    callData,
    // Generous fixed limits: verification must cover a leanSPHINCS check when one is present.
    accountGasLimits: pack128(3_000_000n, 1_000_000n),
    preVerificationGas: 100_000n,
    gasFees: pack128(fees.maxPriorityFeePerGas ?? 1n, fees.maxFeePerGas ?? 1n),
    paymasterAndData: "0x" as Hex,
    signature: "0x" as Hex,
  };
  const userOpHash = await c.pub.readContract({
    address: ENTRY_POINT,
    abi: entryPointAbi,
    functionName: "getUserOpHash",
    args: [op],
  });
  const digest = (await c.pub.readContract({
    address: account,
    abi: abis.transport4337,
    functionName: "executionHash",
    args: [userOpHash],
  })) as Hex;
  const { signature, timings } = await signAll(keys, digest);
  op.signature = signature;
  const hash = await c.relayer.writeContract({
    address: ENTRY_POINT,
    abi: entryPointAbi,
    functionName: "handleOps",
    args: [[op], c.relayer.account!.address],
    chain: c.relayer.chain,
    account: c.relayer.account!,
    gas: 6_000_000n,
  });
  const receipt = await c.pub.waitForTransactionReceipt({ hash });
  return { receipt, timings, signatureBytes: size(signature), userOpHash };
}

/**
 * A signed account update relayed by anyone: rotate keys, switch implementation, or change a
 * transport. `currentKeys` are the keys in force before the update.
 */
export async function signedUpdate(c: Clients, account: Address, currentKeys: LocalKey[], updates: Hex[]) {
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
  const digest = (await c.pub.readContract({
    address: account,
    abi: abis.account,
    functionName: "signedUpdateHash",
    args: [ZERO, updates, [], deadline],
  })) as Hex;
  const { signature, timings } = await signAll(currentKeys, digest);
  const authorization = concatHex([numberToHex(deadline, { size: 32 }), signature]);
  const opData = encodeAbiParameters(
    [{ type: "address" }, { type: "bytes[]" }, { type: "bytes" }],
    [ZERO, updates, authorization],
  );
  const executionData = encodeAbiParameters([callTuple, { type: "bytes" }], [[], opData]);
  const hash = await c.relayer.writeContract({
    address: account,
    abi: abis.account,
    functionName: "execute",
    args: [BATCH_OPDATA_MODE, executionData],
    chain: c.relayer.chain,
    account: c.relayer.account!,
    gas: 8_000_000n,
  });
  const receipt = await c.pub.waitForTransactionReceipt({ hash });
  return { receipt, timings, signatureBytes: size(signature) };
}

/** Calldata for a key rotation. New keys prove possession; kept keys pass an empty proof. */
export async function rotationUpdate(c: Clients, account: Address, current: Signer[], next: LocalKey[]) {
  const list = next.map(k => k.signer);
  const nextHash = signersHash(list);
  const kept = (s: Signer) =>
    current.some(
      o => o.verifier.toLowerCase() === s.verifier.toLowerCase() && o.key.toLowerCase() === s.key.toLowerCase(),
    );
  const proofs: Hex[] = [];
  for (let i = 0; i < next.length; i++) {
    if (kept(list[i])) {
      proofs.push("0x");
      continue;
    }
    const digest = (await c.pub.readContract({
      address: account,
      abi: abis.account,
      functionName: "keyProofHash",
      args: [nextHash, BigInt(i)],
    })) as Hex;
    proofs.push(await next[i].sign(digest));
  }
  return encodeFunctionData({ abi: abis.account, functionName: "updateSigners", args: [list, proofs] });
}

export const implementationUpdate = (next: Address, initData: Hex = "0x") =>
  encodeFunctionData({ abi: abis.account, functionName: "updateImplementation", args: [next, initData] });

export const installTransportUpdate = (config: { module: Address; selectors: Hex[]; executor: Address }) =>
  encodeFunctionData({ abi: abis.account, functionName: "installTransport", args: [config] });

export const removeTransportUpdate = (module: Address) =>
  encodeFunctionData({ abi: abis.account, functionName: "removeTransport", args: [module] });

/**
 * Sign an application hash for ERC-1271. The wallet binds the signature to its current
 * authority (implementation, update nonce, keys) and to the contract that will ask.
 */
export async function signMessageHash(c: Clients, account: Address, keys: LocalKey[], hash: Hex, caller: Address) {
  const state = (await c.pub.readContract({
    address: account,
    abi: abis.account,
    functionName: "authorityHash",
  })) as Hex;
  const digest = typed(
    c.chainId,
    account,
    keccak256(
      encodeAbiParameters(
        [{ type: "bytes32" }, { type: "bytes32" }, { type: "address" }, { type: "bytes32" }],
        [ACCOUNT_SIGNATURE_TYPEHASH, state, caller, hash],
      ),
    ),
  );
  return signAll(keys, digest);
}

/** Ask the wallet directly, as `caller`, whether a signature is good. */
export async function checkSignature(c: Clients, account: Address, hash: Hex, signature: Hex, caller?: Address) {
  try {
    const result = await c.pub.readContract({
      address: account,
      abi: abis.transport1271,
      functionName: "isValidSignature",
      args: [hash, signature],
      account: caller,
    });
    return result === ERC1271_MAGIC;
  } catch {
    return false;
  }
}

export { transportTuple };
