# bootloader-lab

A hands-on test bench for [leekt/Bootloader](https://github.com/leekt/Bootloader): deploy it, use it, and see how it behaves.

Their contracts are pulled in unchanged as a submodule (`upstream/Bootloader`). This repo adds a deploy script, a small client library and an end-to-end script. Built on [Scaffold-ETH 2](https://scaffoldeth.io).

## Run it

```bash
git submodule update --init --recursive
yarn install
(cd upstream/Bootloader && forge build)

# a local mainnet fork (EntryPoint v0.9 and Permit2 are already there)
anvil --fork-url https://ethereum-rpc.publicnode.com --chain-id 31337 --port 8546

cd packages/nextjs
RPC_URL=http://127.0.0.1:8546 node scripts/deployBootloader.mjs
RPC_URL=http://127.0.0.1:8546 npx tsx scripts/e2e.ts
```

`upstream/Bootloader` depends on `ethereum/lean-account`, which is private for now. Point that submodule at the public fork first:

```bash
git -C upstream/Bootloader config submodule.lib/lean-account.url https://github.com/kassandraoftroy/lean-account
```

## The wallet page

```bash
cd packages/nextjs
NEXT_PUBLIC_LAB_RPC_URL=http://127.0.0.1:8546 npx next dev -p 3210
```

Open http://localhost:3210/wallet (use `localhost`, not `127.0.0.1`). Buttons: create, fund, send, sign in, re-check the saved sign-in, swap a key, remove or add a module, switch wallet version. Keys are throwaway test keys kept in the browser.

## What the end-to-end script does

1. Creates a two-key wallet and installs the example account in one transaction.
2. Sends ETH through ERC-4337 (the script is its own bundler).
3. Signs a sign-in message and checks it through ERC-1271.
4. Removes and re-installs a module, swaps a key, switches implementation and back, and re-checks the old signature each time.

## Files

- `packages/nextjs/scripts/deployBootloader.mjs` deploys through the standard CREATE2 deployer.
- `packages/nextjs/lib/bootloader.ts` builds the digests and signatures the contracts expect.
- `packages/nextjs/scripts/e2e.ts` is the end-to-end run.
