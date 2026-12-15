# What is AS-REP roasting?

## Beginner explanation

Normal Kerberos login starts with a step called pre-authentication. The user proves they know the password before the domain sends data that is encrypted with that password. If the account flag "do not require pre-authentication" is set, the domain sends that data to anyone who asks. Guessing the password offline from that data is AS-REP roasting. MITRE ATT&CK calls it T1558.004.

The tool does not request that data. It reports enabled accounts whose export says pre-authentication is not required.

## A simple example

`carol@viveka.lab` has the flag and is an ordinary user, so the finding is medium. `sam@viveka.lab` has the flag and is in Account Operators, so the finding is high. `asrep-disabled` has the flag and is disabled, so there is no finding.

## Why it matters

The flag is sometimes turned on for an old application and then forgotten. Turn pre-authentication back on, or disable the account if nothing still needs it.
