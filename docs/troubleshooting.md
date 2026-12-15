# Troubleshooting

## `ad-audit: command not found`

The install put the script on `PATH` for that Python. Run the module instead:

```bash
python3 -m ad_attack_path_audit measure --input samples/lab/bloodhound --labels samples/lab/expected.json --as-of 2026-12-15
```

Expected standard output is the seven-line measurement block in the README. Exit code 0.

## Exit code 2

The input could not be parsed, or a flag was wrong. Read the message on standard error.

- A directory input must contain SharpHound JSON (`data` plus `meta`) or a `.ldif` file.
- LDIF must be content, not a change file. A `changetype:` line is rejected.
- A zip entry whose name contains `..` or an absolute path is rejected.

## Exit code 1 on the sample

That is expected for `audit`. The sample has critical findings. Use `measure` when you want exit 0 on that same sample.

## The measurement numbers do not match the README

1. Check `--as-of 2026-12-15` for the generated directory, and the same date for the live LDIF. Another date changes who counts as stale. The generated directory's logon dates were moved so that 2026-12-15 keeps the same stale and not-stale accounts as the old 2026-06-01 clock.
2. Regenerate the export with `python3 samples/lab/generate_lab.py` and do not edit `expected.json` to match the tool. If you changed a rule, update the answer key by hand and then update the README from the new run.
3. Run `make verify`. It fails when stdout drifts from the README block.

## JSON and LDIF reports differ

Compare object names first. A computer is `viveka-dc.viveka.lab` in both. A template is `vulnuser@viveka.lab`. If the LDIF domain suffix is wrong, the DN was not `DC=viveka,DC=lab`.

ESC6 and ESC8 are the exception. They need fields an LDIF file does not carry.

## Mermaid or the Markdown table looks escaped

A name that contained `|`, `<`, or a newline is escaped on purpose. The raw name is still in `report.json`. Do not turn escaping off to make the diagram prettier.

## `make verify` cannot download the public zips

The public check needs network access to `raw.githubusercontent.com`. The labelled measurement does not. A hash mismatch deletes the bad file and stops. Do not commit the zip.

## The release workflow

`.github/workflows/release.yml` runs only on a version tag. The build job reads the repo and uploads the wheel, sdist, and SBOM. The attest job downloads those artifacts and signs them; it does not install or build. Nothing in `make verify` builds a release or asks a signing service to run.

## Rebuilding the live domain controller

These are the failures hit while provisioning `VIVEKA-DC` on 2026-12-15. The working commands are in [Lab setup](lab-setup.md).

### systemd will not start Samba

`/usr/sbin/policy-rc.d` on this VM denies service starts. `invoke-rc.d samba-ad-dc start` does nothing useful. Start the daemon yourself, inside the network namespace, with the provisioned config:

```bash
sudo ip netns exec viveka samba -D -s /var/lib/viveka-lab/dc/etc/smb.conf
```

Expected result: the command prints nothing and exits 0. Inside the namespace, `ss -lnt` shows listeners on `:389` and `:636`.

### Simple LDAP bind is rejected

```text
ldap_bind: Strong(er) authentication required (8)
        additional info: BindSimple: Transport encryption required.
```

Use `ldaps://192.0.2.10` and `LDAPTLS_REQCERT=never`. The certificate is the private CA created by `samba-tool domain provision`. Do not point the tool at a host name. The auditor still reads the LDIF file only.

### `samba-tool` over LDAPS looks for the wrong CA file

Provision used `--targetdir=/var/lib/viveka-lab/dc`, so the CA is `/var/lib/viveka-lab/dc/private/tls/ca.pem`. A later `samba-tool` LDAPS connection failed with:

```text
TLS failed to missing cafile /var/lib/samba/private/tls/ca.pem
```

Create users and edit attributes with `-H /var/lib/viveka-lab/dc/private/sam.ldb` instead of an LDAPS URL.

### BloodHound.py cannot bind (known Samba interop issue)

This is a known Samba interop issue with BloodHound.py, not a failure of the LDIF export. `bloodhound-python` 1.9.0 (the legacy ingestor) and `bloodhound-ce-python` from the `bloodhound-ce` branch (`f7c0144902f8cacaf16af7beaf1064ee79d0c56b`) both failed against this Samba 4.19.5 DC:

- NTLM: `ldap3.core.exceptions.LDAPSessionTerminatedByServerError: session terminated by server`. Setting `ldap server require strong auth = no` made a simple `ldapsearch` bind succeed, and the NTLM bind from BloodHound.py still failed. That setting was removed afterwards. The running DC again requires transport encryption for a simple bind.
- Kerberos: `kinit administrator@VIVEKA.LAB` obtained a TGT. The LDAP service ticket then failed with `KRB_AP_ERR_INAPP_CKSUM` (inappropriate type of checksum in message).

No BloodHound JSON was produced. The audit input is the LDIF.

### DNS update from inside the namespace fails

`samba_dnsupdate` cannot use the forwarder `192.0.2.53`. Nothing on the lab subnet answers at that address. LDAP on `192.0.2.10` still answers. Do not treat a failed DNS update as a failed domain.

### Docker is not required

Docker was not installed. An earlier request for a Docker Hub base image returned HTTP 429. The domain controller was installed with `apt` (`samba`, `winbind`, `krb5-user`, `ldap-utils`) and did not use a container.
