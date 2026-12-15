# How it works

## Beginner explanation

Active Directory is the list of users, computers, and groups for a Windows network. Some of those accounts are allowed to change other accounts. If you follow those "allowed to change" links, you sometimes reach the small set of accounts that control the whole domain. That set is called [Tier 0](tier-0.md). A chain of links from an ordinary account to Tier 0 is an [attack path](attack-path.md).

This program never talks to the network. You give it a file that some other collector already wrote: [BloodHound JSON](bloodhound-json.md) or an [LDIF](ldif.md) text file. It builds a graph, finds the shortest and the lowest-cost paths, and writes one finding per problem it can prove from that file.

## A simple example

In the sample, the user `fiona` has the right to reset the password of `Administrator`. Administrator is Tier 0. The report shows one hop:

`fiona@viveka.lab -ForceChangePassword-> administrator@viveka.lab`

The fix in the report is to remove that right. The report does not say how to use the right.

## Why it matters

A person can review one export the same way every time, and a CI job can fail when a high finding appears. The cost of each link is a fixed number (membership is cheaper than local admin), so "lowest cost" and "fewest hops" can differ. The sample's unit tests cover that difference.

The order of work in one run is: read the file, mark Tier 0, add certificate edges, find paths, find [choke points](choke-point.md), then run each rule. Findings sort by how many paths that one relationship cuts, then by severity.
