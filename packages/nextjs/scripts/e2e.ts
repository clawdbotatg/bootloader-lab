// End-to-end run against a local fork. Prints what happens at each step.
//   RPC_URL=http://127.0.0.1:8546 npx tsx scripts/e2e.ts
import { createPublicClient, createWalletClient, hashMessage, http, parseEther, size } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { deployments } from "~~/contracts/bootloaderDeployment";
import {
  type Addresses,
  checkSignature,
  createAndInstall,
  ecdsaKey,
  implementationUpdate,
  installTransportUpdate,
  readState,
  removeTransportUpdate,
  rotationUpdate,
  sendCalls,
  signMessageHash,
  signedUpdate,
  transports,
} from "~~/lib/bootloader";

async function main() {
  const rpc = process.env.RPC_URL || "http://127.0.0.1:8545";
  const pub = createPublicClient({ transport: http(rpc) });
  const chainId = await pub.getChainId();
  const chain = {
    id: chainId,
    name: "local",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [rpc] } },
  };
  // A fresh relayer: EntryPoint only takes handleOps from a caller with no code, and on a
  // mainnet fork the well-known anvil accounts carry EIP-7702 delegations.
  const relayerAccount = privateKeyToAccount(generatePrivateKey());
  await (pub as any).request({ method: "anvil_setBalance", params: [relayerAccount.address, "0x56BC75E2D63100000"] });
  const relayer = createWalletClient({ account: relayerAccount, chain, transport: http(rpc) });
  const addresses = (deployments as any)[chainId] as Addresses;
  const c = { pub: pub as any, relayer: relayer as any, chainId, addresses };

  const log = (step: string, detail: unknown) => console.log(`\n== ${step}\n`, detail);
  const key = (label: string) => ecdsaKey(generatePrivateKey(), addresses.ecdsaVerifier, label);

  const A = key("A");
  const B = key("B");
  let keys = [A, B];

  // 1. create + install
  const created = await createAndInstall(c, keys);
  const account = created.account;
  log("1. create and install (one transaction)", {
    account,
    gas: created.receipt.gasUsed,
    signatureBytes: created.signatureBytes,
    state: await readState(c, account),
  });

  // 2. fund and send
  await relayer.sendTransaction({ to: account, value: parseEther("1") });
  const dest = privateKeyToAccount(generatePrivateKey()).address;
  const sent = await sendCalls(c, account, keys, [{ target: dest, value: parseEther("0.01"), data: "0x" }]);
  log("2. send 0.01 ETH through ERC-4337", {
    status: sent.receipt.status,
    gas: sent.receipt.gasUsed,
    received: await pub.getBalance({ address: dest }),
  });

  // 3. sign in
  const message = "Sign in to example.com";
  const hash = hashMessage(message);
  const app = "0x00000000000000000000000000000000000a11ce" as const;
  const login = await signMessageHash(c, account, keys, hash, app);
  const viemCheck = async (signature: `0x${string}`) => {
    try {
      return await pub.verifyMessage({ address: account, message, signature });
    } catch (e: any) {
      return `error: ${e.shortMessage || e.message}`;
    }
  };
  log("3. sign-in message, signed for caller = app", {
    signatureBytes: size(login.signature),
    askedByApp: await checkSignature(c, account, hash, login.signature, app),
    askedBySomeoneElse: await checkSignature(c, account, hash, login.signature, dest),
    viemVerifyMessage: await viemCheck(login.signature),
  });

  // 3b. can we sign for the caller viem will use?
  const zero = "0x0000000000000000000000000000000000000000" as const;
  const loginZero = await signMessageHash(c, account, keys, hash, zero);
  log("3b. same message, signed for caller = zero address", {
    viemVerifyMessage: await viemCheck(loginZero.signature),
  });

  // 4. unrelated module change: remove then re-install the 4337 transport
  const t = transports(addresses);
  await signedUpdate(c, account, keys, [removeTransportUpdate(addresses.transport4337)]);
  log("4a. after removing an unrelated module (4337)", {
    oldLoginStillValid: await checkSignature(c, account, hash, login.signature, app),
    updateNonce: ((await readState(c, account)) as any).updateNonce,
  });
  await signedUpdate(c, account, keys, [installTransportUpdate(t.erc4337)]);
  log("4b. after putting it back", {
    oldLoginStillValid: await checkSignature(c, account, hash, login.signature, app),
  });
  const login2 = await signMessageHash(c, account, keys, hash, app);

  // 5. rotate B -> C
  const C = key("C");
  const before = keys.map(k => k.signer);
  const rotation = await rotationUpdate(c, account, before, [A, C]);
  const rotated = await signedUpdate(c, account, keys, [rotation]);
  keys = [A, C];
  log("5. swap key B for key C", {
    status: rotated.receipt.status,
    gas: rotated.receipt.gasUsed,
    loginFromBeforeStillValid: await checkSignature(c, account, hash, login2.signature, app),
    freshLoginValid: await checkSignature(
      c,
      account,
      hash,
      (await signMessageHash(c, account, keys, hash, app)).signature,
      app,
    ),
  });
  const login3 = await signMessageHash(c, account, keys, hash, app);

  // 6. switch wallet V1 -> V2 and back
  await signedUpdate(c, account, keys, [implementationUpdate(addresses.accountV2)]);
  const onV2 = await readState(c, account);
  log("6a. switch wallet V1 -> V2, same keys", {
    implementation: (onV2 as any).implementation,
    has4337: (onV2 as any).has4337,
    has1271: (onV2 as any).has1271,
    loginFromV1StillValid: await checkSignature(c, account, hash, login3.signature, app),
  });
  await signedUpdate(c, account, keys, [implementationUpdate(addresses.accountV1)]);
  log("6b. switch back V2 -> V1", {
    loginFromFirstV1StillValid: await checkSignature(c, account, hash, login3.signature, app),
  });

  // 7. still usable?
  const sent2 = await sendCalls(c, account, keys, [{ target: dest, value: parseEther("0.01"), data: "0x" }]);
  log("7. send again after all of that", {
    status: sent2.receipt.status,
    received: await pub.getBalance({ address: dest }),
  });
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
