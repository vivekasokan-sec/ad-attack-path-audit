# What is an attack path?

## Beginner explanation

An attack path is a chain of directory rights from one account to a [Tier 0](tier-0.md) account. Each step is something the directory already allows: group membership, a control right, or delegation. The tool draws the chain. It does not walk it against a live domain.

## A simple example

`contractors` can enroll the `VulnUser` certificate template, and that template can produce a Domain Admin certificate. The path is one step, cost 2, and it is the row that cuts 4 principals in the sample report.

A different sample in the unit tests has two routes for one user: two hops that cost 3, and one hop that costs 4. The lowest-cost path is the two-hop route. The fewest-hop path is the single hop. Both are shown when they differ.

## Why it matters

The first table in `report.md` is sorted by how many of these chains break if you remove one relationship. Fix that relationship and several accounts stop reaching Tier 0 at once. Session lists in a collector file are not turned into steps. A person who is merely logged on to a computer is not, by itself, a path.
