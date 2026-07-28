# Deployment

## Live instance

| Network | Address | Explorer |
|---|---|---|
| GenLayer Studio (studionet) | `0xB589154fF8edC08a897Eb7920980bfC023dd3c3E` | [View on explorer](https://explorer-studio.genlayer.com/address/0xB589154fF8edC08a897Eb7920980bfC023dd3c3E) |

## Redeploying

If you modify `contracts/AutonomousBugBounty.py`, GenLayer contracts don't
support in-place upgrades — you'll get a new address on redeploy. Steps:

1. Open [GenLayer Studio](https://studio.genlayer.com).
2. Create a new contract, paste in the updated
   `contracts/AutonomousBugBounty.py`.
3. Deploy and confirm the transaction.
4. Copy the new contract address from the deployment result / explorer.
5. Update the address in this file and in `README.md`.
6. If you have a frontend wired to this contract via `genlayer-js`, update
   its contract address constant to match.

## Connecting a frontend (genlayer-js)

```js
import { createClient, createAccount } from 'genlayer-js';
import { studionet } from 'genlayer-js/chains'; // or the appropriate chain export

const account = createAccount();
const client = createClient({ chain: studionet, account });

const contractAddress = "0xB589154fF8edC08a897Eb7920980bfC023dd3c3E";

// Example read call
const bounty = await client.readContract({
  address: contractAddress,
  functionName: 'get_bounty',
  args: ['0'],
});
```

Check the exact chain export name and client setup against your installed
`genlayer-js` version — these have changed between releases.
