# domainguard-sdk (Node)

```js
import { DomainGuard } from "domainguard-sdk";
const guard = new DomainGuard({ apiKey: process.env.DOMAINGUARD_KEY });
const result = await guard.check("ali@acme-labs.io", { knownSince: user.createdAt });
if (result.shouldBlockEmailRecovery) return askForAnotherProof();
```
