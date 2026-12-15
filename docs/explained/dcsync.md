# What is DCSync?

## Beginner explanation

Domain controllers copy the directory to each other. The right that allows that copy is a pair of replication permissions, often called GetChanges and GetChangesAll. If some other account holds both, it can ask a domain controller for the password data the controllers share. That abuse is called DCSync. MITRE ATT&CK calls it T1003.006.

GetChanges by itself is not enough. The tool reports the finding only when both rights are present on the domain object, and the holder is not already Tier 0.

## A simple example

`victor@viveka.lab` holds both rights, so the finding is critical. `wendy@viveka.lab` holds only GetChanges, so there is no finding. The three public training zips do not contain the GetChangesAll GUID at all, and they produce no DCSync finding.

## Why it matters

This right is normal for a domain controller and abnormal for a user. Remove both replication ACEs from any user or group that is not a domain controller.
