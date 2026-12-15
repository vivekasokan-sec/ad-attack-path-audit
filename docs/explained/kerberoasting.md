# What is Kerberoasting?

## Beginner explanation

Kerberos is the login system Active Directory uses. A service account can have a service principal name (SPN), which is a label like `MSSQLSvc/viveka-sql.viveka.lab`. Anyone who can talk to the domain can ask for a ticket for that name, and the ticket is encrypted with the account's password. If the password is weak, it can be guessed offline later. That guessing is called Kerberoasting. MITRE ATT&CK calls it T1558.003.

This tool does not ask for a ticket and does not guess a password. It only reports enabled user accounts that have an SPN.

## A simple example

`svc-sql@viveka.lab` has an SPN and is in Domain Admins, so the finding is `KERBEROAST_PRIVILEGED`, critical. `svc-web@viveka.lab` has an SPN and is not privileged, so the finding is `KERBEROAST_SERVICE`, medium. `bob` has an SPN but the account is disabled, so there is no finding. `krbtgt` is skipped even though it has a service name. A group managed service account is skipped.

## Why it matters

The September 2024 joint guide from the Australian Signals Directorate and CISA names Kerberoasting as a technique defenders should detect. The configuration fix is to use a long random password, remove the account from privileged groups, or remove the SPN if the service does not need it.
