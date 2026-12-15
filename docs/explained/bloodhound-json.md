# What is a BloodHound JSON file?

## Beginner explanation

SharpHound and BloodHound.py write one JSON file per kind of object: users, computers, groups, domains, certificate templates, and so on. Each file has a `data` list and a `meta` object. Older files put the type in `meta.type` (version 4). Newer files use `meta.dataType` (version 6). This tool accepts both. It also accepts a zip of those files.

The names "BloodHound" and "SharpHound" belong to their projects. This repository does not copy their code, their queries, or their scores.

## A simple example

A computer in the generated sample has `Properties.name` set to `viveka-dc.viveka.lab` and `Properties.domain` set to `viveka.lab`. The displayed object key is `viveka-dc.viveka.lab`. A user key is `viveka.admin@viveka.lab`. Those strings are what you see in the report. The live Samba export is LDIF, not this JSON format.

A CA file may include `CARegistryData`. When `IsUserSpecifiesSanEnabled` is true, the ESC6 rule can fire. When `HttpEnrollmentEndpoints` lists HTTP, or HTTPS without extended protection, the ESC8 rule can fire. If those blocks are absent, the rules do not guess.

## Why it matters

You can point `--input` at the folder, at one JSON file, or at the zip the collector wrote, and review it on a machine that is not in the domain. The public training zips checked in [VALIDATION.md](../../VALIDATION.md) are this format, collected with SharpHound 2.3.3.
