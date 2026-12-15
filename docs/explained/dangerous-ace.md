# What is a dangerous ACE?

## Beginner explanation

An ACE is one line in an access control list. It says who may do what to an object. Most lines are harmless (read a phone number). A dangerous ACE lets someone change the object itself: full control, change the permissions, take ownership, reset the password, or add themselves to a group.

The tool ignores deny ACEs and audit ACEs. It treats `S-1-5-18` (LOCAL SYSTEM), `S-1-5-9` (Enterprise Domain Controllers), and the domain's own domain controllers as Tier 0, so their ACEs are not findings. Account Operators full control on a user, group, or computer is a stock default. It is listed for review and is not scored. The list is [baseline stock-ad-1](default-ace-baseline.md).

## A simple example

`fiona` has ForceChangePassword on `Administrator`. That is critical, because the target is Tier 0. `uma` has AllExtendedRights on `carol`, who is not privileged, so the finding is medium. A GenericRead ACE does not match this rule. On a user, the mask `0x1` is not full control. On an enterprise CA, that same mask means Manage CA and is handled by the certificate rules instead.

## Why it matters

One forgotten help-desk right on Domain Admins is enough for every member of the help-desk group to become a path. In the sample that right cuts 3 principals. Remove the ACE.
