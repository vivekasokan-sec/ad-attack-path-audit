# Roadmap

The next three versions stay offline and remediation-first. None of them add collection or exploit steps.

## 0.2.0

- Show a deny ACE when it would suppress an allow finding, without treating the deny entry as a path.
- Say so in the report when an enterprise CA exists but lists no published templates, which is why ESC1 stays quiet.
- Add the binary AutoEnroll GUID only after it is checked against the public schema.

## 0.3.0

- Optional session edges, off unless the caller asks, so a logon is not a path by default.
- ESC10 and ESC11 only when the export literally contains the registry or interface attribute.
- A short note on each finding when the choke-point pass was approximate.

## 0.4.0

- ESC16 only when the CA export contains the extension disable list.
- Stronger publication evidence when several CAs disagree about the same template.
- A machine-readable diff of two reports so CI can show what changed.
