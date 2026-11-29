# domainguard (Python)

```python
from domainguard import DomainGuard
guard = DomainGuard(api_key=os.environ["DOMAINGUARD_KEY"])
result = guard.check("ali@acme-labs.io", known_since=user.created_at)
if result.should_block_email_recovery:
    return ask_for_another_proof()
```
