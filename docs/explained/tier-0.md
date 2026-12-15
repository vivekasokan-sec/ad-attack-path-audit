# What is Tier 0?

## Beginner explanation

Tier 0 is the small set of directory objects that already control the domain. Domain Admins is the usual example. A path is only interesting when it starts outside that set. An account that is already a Domain Admin is not reported as "an outsider who can become Domain Admin."

## A simple example

`Administrator`, `krbtgt`, `Domain Admins`, `Domain Controllers`, and the domain object itself are Tier 0 because their well-known SIDs say so. `S-1-5-18` (LOCAL SYSTEM) and `S-1-5-9` (Enterprise Domain Controllers) are Tier 0 even when the export has no object for them. In `viveka.lab`, `VIVEKA-DC` is Tier 0 because the computer is a domain controller. A user whose `sidHistory` contains a Tier 0 SID is Tier 0 too.

The tool also treats `highvalue: true` in the export as Tier 0. If a collector marks too many objects high value, the Tier 0 set grows and some paths disappear. That is a known limit.

Membership is included. If a group is Tier 0, its members are Tier 0. Other rights, such as "can reset this password," are paths. They do not move the outsider into the Tier 0 set.

## Why it matters

Without this line, every Domain Admin would look like a finding and the real chains would be buried. Privileged groups that are not Tier 0, such as Account Operators and Backup Operators, still raise the severity of other rules. They are not automatic path destinations.
