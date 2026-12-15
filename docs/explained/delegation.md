# What is delegation?

## Beginner explanation

Delegation means "this computer may log on to another service as the person who just logged on here." It is useful for a web server that must open a file on behalf of the user. It is dangerous when the computer is allowed to do that for any service, or for a domain controller.

Three forms show up in an export:

- Unconstrained: the computer may reuse the user's ticket anywhere. Domain controllers are excluded from the finding, because they are expected to have this flag.
- Constrained: the computer may reuse the ticket only for named services. Protocol transition means it can do that even when the user did not use Kerberos to arrive.
- Resource-based (RBCD): the target computer stores a list of who may delegate to it.

MITRE ATT&CK places this family under T1558. RBCD is also account manipulation, T1098.

## A simple example

In the generated export, these are directory objects, not hosts that were booted. `VIVEKA-FTS` is an enabled file-server object with unconstrained delegation, so it is a high finding. `VIVEKA-DC` also has the flag and is a domain controller object, so it is not an unconstrained finding. `VIVEKA-SQL` has protocol transition to `cifs` and `ldap` on `VIVEKA-DC`, which is critical constrained delegation. `VIVEKA-WEB` delegates only to its own HTTP name and is not Tier 0, so that row is a labelled negative. `VIVEKA-CL1` is allowed to act on `VIVEKA-DC`, which is critical RBCD.

On the live Samba domain controller, the only computer is `VIVEKA-DC` itself. Unconstrained delegation on that DC is not a finding. The planted user `heidi` is unconstrained. `ivan` has protocol transition to `cifs/VIVEKA-DC.viveka.lab`. `legacy-deleg` has the same target without protocol transition. No resource-based delegation was written, because there was no second computer.

## Why it matters

A computer that may impersonate users to a domain controller is a short path to Tier 0. The fix is to clear the delegation flag or to remove the target service from the allowed list. The report stops at that configuration change.
