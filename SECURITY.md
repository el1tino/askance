# Security

## Report a problem

Please report security problems privately, not in a public issue.

1. Open the **Security** tab of this repository.
2. Click **Report a vulnerability** and describe the problem.

If you do not see that button, open an issue that says only that you found a security problem,
without any details.

**Never send real alerts, logs, passwords, or names of real people and computers.** Made-up files
that show the problem are best. The [labelled cases](lab/verdicts/cases.py) are examples.

One person maintains Askance in their free time. There is no promised response time and no reward.

## What counts

Most important first:

1. **A wrong Explained.** Askance says Explained, but no person approved that action, or a needed
   file was missing or changeable.
2. **An alert, a gap or a warning that is not shown**, or that is shown as something else.
3. **A file or a website that attacks Askance itself:** it runs code, reads the pages, hides or
   fakes text, or blocks the program for a long time.
4. **A common kind of secret that is still visible** after a file was read.

The [threat model](docs/THREAT-MODEL.md) lists what is already known and still open. For example,
someone who controls the developer's account can fake an approval. New ways to make that harder
are welcome.

## Versions

Only the newest version gets fixes.
