# What is AD CS, and what is ESC1?

## Beginner explanation

Active Directory Certificate Services (AD CS) is the part of the domain that issues certificates. A template is the recipe for a certificate: who may request it, and what the certificate is allowed to do. ESC1, ESC2, and the later ESC numbers are names from the SpecterOps certificate research for recipes that let a normal user end up authenticated as someone else. The September 2024 ASD and CISA guide describes the ESC1 shape directly: the enrollee supplies the subject, the certificate can be used to log on, and ordinary users are allowed to enroll.

This tool reports a condition only when the export contains the fields that prove it. Missing approval data does not count as "approval is off."

## A simple example

`vulnuser@viveka.lab` lets the enrollee supply the subject, has a client-authentication use, has no manager approval and no required signatures, and the non-Tier-0 group `contractors` can enroll it. The CA publishes it. That is `ADCS_ESC1`, critical, and it cuts 4 paths.

`schema1` is an older schema-version-1 template that supplies a subject but is not already a client-authentication template. That is `ADCS_ESC15` (the condition discussed with CVE-2024-49019). The audit cannot see whether the CA patch is installed, so the finding stays at high when the template still looks like that.

`ADCS_ESC6` fires only when the CA registry field says the requester may supply a subject alternative name. The public ESSOS export has that field set to true. The `viveka.lab` CA does not, so ESC6 is a negative there.

## Why it matters

A bad template is a path that does not look like a group membership. The fix is to turn off "supply in the request," require approval, or remove the enroll right from ordinary users. The report does not include enrollment steps.
