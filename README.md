# bootloader-lab

A hands-on test bench for [leekt/Bootloader](https://github.com/leekt/Bootloader): deploy it, use it, and see how it behaves.

Their contracts are pulled in unchanged as a submodule (`upstream/Bootloader`). This repo adds a deploy script, a small client library, an end-to-end script and a wallet page. Built on [Scaffold-ETH 2](https://scaffoldeth.io).

## You need

- Node 20 or newer, and Yarn
- [Foundry](https://getfoundry.sh) (`forge`, `anvil`)

## Set up (once)

```bash
git clone https://github.com/clawdbotatg/bootloader-lab
cd bootloader-lab

# Their repo depends on ethereum/lean-account, which is private for now.
# Point it at the public fork, then fetch everything. The order matters.
git submodule update --init
git -C upstream/Bootloader config submodule.lib/lean-account.url https://github.com/kassandraoftroy/lean-account
git submodule update --init --recursive

yarn install
(cd upstream/Bootloader && forge build)
```

## Run

Three terminals, all from the repo root.

```bash
# 1. a local fork of mainnet (EntryPoint v0.9 and Permit2 are already there)
yarn fork

# 2. deploy their contracts to the fork
node packages/nextjs/scripts/deployBootloader.mjs

# 3. the wallet page
yarn start
```

Open http://localhost:3000/wallet. Use `localhost`, not `127.0.0.1`.

Buttons: create, fund, send, sign in, re-check the saved sign-in, swap a key, remove or add a module, switch wallet version. Each one logs what happened, the gas, and the signature sizes. Keys are throwaway test keys kept in the browser.

Restarting the fork wipes the chain. Deploy again, then press **Start over** on the page.

## Without the page

```bash
cd packages/nextjs && npx tsx scripts/e2e.ts
```

It runs the same steps and prints the results:

1. Creates a two-key wallet and installs the example account in one transaction.
2. Sends ETH through ERC-4337 (the script is its own bundler).
3. Signs a sign-in message and checks it through ERC-1271.
4. Removes and re-installs a module, swaps a key, switches implementation and back, and re-checks the old signature each time.

## Good to know

- `yarn fork` uses the Alchemy key in `packages/foundry/.env`. A free public RPC will crash the fork after a few minutes, because it refuses requests for older blocks.
- Scripts and the page talk to `http://127.0.0.1:8545`. To change that, set `RPC_URL` for the scripts and `NEXT_PUBLIC_LAB_RPC_URL` for the page.
- The relayer must be a fresh key. EntryPoint rejects callers that have code, and on a mainnet fork the well-known anvil accounts do.
- To follow their latest code: `git -C upstream/Bootloader pull origin main`, then build, deploy and run the end-to-end script again.

## Files

- `packages/nextjs/scripts/deployBootloader.mjs` deploys through the standard CREATE2 deployer.
- `packages/nextjs/lib/bootloader.ts` builds the digests and signatures the contracts expect.
- `packages/nextjs/scripts/e2e.ts` is the end-to-end run.
- `packages/nextjs/app/wallet/page.tsx` is the wallet page.
