# What is an LDIF file?

## Beginner explanation

LDIF (LDAP Data Interchange Format) is a text file of directory entries. Each entry starts with `dn:`, then a list of attributes, and a blank line ends the entry. Administrators produce it with `ldapsearch` or an offline export. This tool reads that text. It does not run `ldapsearch` and it does not accept a change file (`changetype:` is rejected).

## A simple example

A user entry in the sample looks like a distinguished name under `DC=viveka,DC=lab`, a `sAMAccountName`, and `userAccountControl`. The tool turns the binary security descriptor into the same access-control list it would read from JSON. After that, the findings for `directory.ldif` match the BloodHound JSON sample: 35 true positives and 24 true negatives.

Binary values are base64. Folded lines (a break at column 76, continued with a space) are joined before parsing. Blank lines are kept, because they are the only thing that separates entries.

## Why it matters

Some environments will not run a collector on a domain controller, but they already have an LDIF export from a review. That file is enough for every rule that does not need CA registry data. ESC6 and ESC8 need those extra fields, so they stay quiet on plain LDIF.
