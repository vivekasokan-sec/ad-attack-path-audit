# What is a choke point?

## Beginner explanation

A choke point is one relationship that many accounts depend on. Remove that single link and those accounts no longer have any path to [Tier 0](tier-0.md). It is the best first fix when lots of paths share one edge.

## A simple example

In `viveka.lab`, the enrollment right from `contractors@viveka.lab` to Domain Admins through the ESC1 template disconnects 4 principals. The GenericAll right from `helpdesk-admins` to Domain Admins disconnects 3. Both are `CHOKEPOINT` findings. The same edges also appear as the underlying certificate or ACE finding.

A relationship must disconnect at least two principals to be listed. If the graph is very large (more than 5000 candidate edges), the count is taken from edges that already sit on a shortest path, and the report says the choke-point pass was approximate.

## Why it matters

Severity tells you how bad one account is. Paths cut tells you how many accounts share the same door. The priority table uses paths cut first so the shared door is at the top.
