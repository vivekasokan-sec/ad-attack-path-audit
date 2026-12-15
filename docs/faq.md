# FAQ

## Does this tool connect to Active Directory?

No. It reads a file you already have. There is no password prompt and no LDAP connection.

## Who is allowed to run it?

Someone who owns the directory, or who has written permission to assess that export. The banner in the report says the same thing: authorized use only.

## What is a finding?

One rule matched one object. The object key is the account or the relationship, lowercased. `svc-sql@viveka.lab` is one object. `frank@viveka.lab|genericall|domain admins@viveka.lab` is one relationship.

## Why did the audit command exit 1?

Exit 1 means at least one finding is at or above `--fail-on`. The default is `high`, so critical and high findings fail the command. That is the useful result in CI. Exit 0 means nothing that serious was found. Exit 2 means the file could not be read.

## Why is a critical row below a high row?

The table sorts by `paths cut` first. A high finding that disconnects three accounts is listed above a critical finding that disconnects nobody.

## What is Tier 0 in one sentence?

The accounts that already control the domain, so a path is interesting when it starts outside that set and ends inside it. The longer note is [What is Tier 0?](explained/tier-0.md).

## Why is a Domain Admin not listed as an attack path?

They are already Tier 0. The tool looks for outsiders who can become Tier 0.

## Why do JSON and LDIF sometimes disagree on ESC6?

ESC6 and ESC8 need CA registry or web-enrollment fields that SharpHound can collect. An LDIF content export does not include them. Both formats agree on the `viveka.lab` sample because that CA does not carry the fields either.

## Can I feed it a zip from SharpHound?

Yes. Pass the zip as `--input`. The reader rejects paths that escape the archive.

## Why is the live Samba score 0.000?

The generated directory and the trimmed live Samba export are both labelled for the rows the tool scores. On the live export that is 12 true positives and 16 true negatives. Stock Account Operators, DnsAdmins, and Keys-container ACEs are severity `info` under [baseline stock-ad-1](explained/default-ace-baseline.md). `measure` does not count them. `--include-defaults` does, and that run exits 1. The table is in [VALIDATION.md](../VALIDATION.md).

## Where do the 1.000 and 0.000 numbers come from?

From `samples/lab/expected.json`, which a person wrote. `make verify` runs the measurement again and compares it with the README. A public training export is counted separately in [VALIDATION.md](../VALIDATION.md) and is not part of that rate.

## Why are there so many dangerous-ACE rows on the public zips?

Account Operators `GenericAll` on a user, group, or computer is now an informational baseline row, not a scored finding. The remaining rows are other principals or other rights. They were not all marked true or false by hand, so they are not part of the labelled false-positive rate.

## Does a SARIF file mean the tool scanned code?

No. SARIF is only the report format. [What is a SARIF file?](explained/sarif.md).
