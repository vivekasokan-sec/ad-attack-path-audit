# Lab setup

Two exports live in this repository. The first is a trimmed export of the Samba domain that was actually running on 2026-12-15. The second is a generated file. Names in the generated file are directory objects. They are not extra machines.

## Machines that ran

| Name you will see | What it was |
| --- | --- |
| `VIVEKA-DC` | The Samba process. NetBIOS name `VIVEKA-DC`, realm `VIVEKA.LAB`, address `192.0.2.10` inside network namespace `viveka`. This is a domain controller. |
| `VIVEKA-CL1` | The LDAP client. Network namespace `viveka-cl1`, address `192.0.2.1`, UTS hostname `VIVEKA-CL1`. Not joined to the domain. The capture prompt is `viveka@VIVEKA-CL1:~$`. The audit prompt `viveka@viveka-lab:~$` is the analyst workstation in the recording. The VM's own hostname is not used as the client name. |

`VIVEKA-FTS`, `VIVEKA-WEB`, `VIVEKA-SQL`, and `VIVEKA-CL2` were not started. The computer object named `VIVEKA-CL1` in the generated directory is not the client namespace. Do not add those names for a service principal string or for a directory object unless you also say it is not a host.

Packages on the client VM: `samba` `2:4.19.5+dfsg-4ubuntu9.10` (`samba -V` prints `Version 4.19.5-Ubuntu`), `winbind` at the same version, `krb5-user` `1.20.1-6ubuntu2.12`, `ldap-utils` `2.6.10+dfsg-0ubuntu0.24.04.1`, `ldb-tools` `2:2.8.0+samba4.19.5+dfsg-4ubuntu9.10`.

## 1. Install Samba

```bash
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y samba winbind krb5-user ldap-utils ldb-tools
samba -V
```

Expected output of `samba -V`:

```text
Version 4.19.5-Ubuntu
```

`policy-rc.d` on this VM refuses to start the systemd service. That is fine. The domain controller is started by hand in the next steps.

## 2. Make a network namespace

The DC must not take port 53 or 389 on the host. [TEST-NET-1](https://datatracker.ietf.org/doc/html/rfc5737) addresses `192.0.2.1` and `192.0.2.10` stay inside the namespace link.

```bash
sudo ip netns add viveka
sudo ip link add veth-host type veth peer name veth-dc
sudo ip link set veth-dc netns viveka
sudo ip addr add 192.0.2.1/24 dev veth-host
sudo ip link set veth-host up
sudo ip netns exec viveka ip addr add 192.0.2.10/24 dev veth-dc
sudo ip netns exec viveka ip link set veth-dc up
sudo ip netns exec viveka ip link set lo up
```

Expected result: each command exits 0. `ip -br addr show veth-host` shows `192.0.2.1/24` until step 4a moves that interface into `viveka-cl1`.

## 3. Provision the domain

Write the administrator password to a file and do not print it. The provision below reads that file.

```bash
sudo install -d -m 700 /var/lib/viveka-lab
sudo sh -c 'umask 077; openssl rand -base64 24 > /var/lib/viveka-lab/admin.pass'
sudo samba-tool domain provision \
  --realm=VIVEKA.LAB \
  --domain=VIVEKA \
  --server-role=dc \
  --dns-backend=SAMBA_INTERNAL \
  --use-rfc2307 \
  --host-name=VIVEKA-DC \
  --host-ip=192.0.2.10 \
  --adminpass="$(sudo cat /var/lib/viveka-lab/admin.pass)" \
  --targetdir=/var/lib/viveka-lab/dc
```

Expected output includes:

```text
Server Role:           active directory domain controller
Hostname:              VIVEKA-DC
NetBIOS Domain:        VIVEKA
DNS Domain:            viveka.lab
```

The domain created on 2026-12-15 has SID `S-1-5-21-3521553651-1994502970-772877846`. A new provision gets a different SID. The checked-in LDIF is the export of that one domain, not a promise that a rebuild produces the same SID.

`--targetdir` keeps this config off `/etc/samba/smb.conf`. The generated `krb5.conf` stays under the target directory. Do not replace the system Kerberos config with it.

## 4. Start the domain controller

```bash
sudo ip netns exec viveka samba -D -s /var/lib/viveka-lab/dc/etc/smb.conf
sudo ip netns exec viveka ss -lnt | awk '/:389|:636/'
```

Expected result: `samba` prints nothing. `ss` shows listeners on `:389` and `:636`.

`samba_dnsupdate` then fails because the forwarder `192.0.2.53` does not answer from the namespace. LDAP still answers. See [Troubleshooting](troubleshooting.md).

## 4a. Put the LDAP client in its own namespace

Move the host end of the veth into a second network namespace, then set the hostname only inside a new UTS namespace. The VM hostname does not change.

```bash
sudo ip netns add viveka-cl1
sudo ip link set veth-host netns viveka-cl1
sudo ip netns exec viveka-cl1 ip link set lo up
sudo ip netns exec viveka-cl1 ip link set veth-host up
sudo ip netns exec viveka-cl1 ip addr add 192.0.2.1/24 dev veth-host
sudo ip netns exec viveka-cl1 unshare --uts bash -c 'hostname VIVEKA-CL1; hostname'
```

Expected output of the last command: `VIVEKA-CL1`. `ping -c 1 192.0.2.10` from that same `unshare` prints one reply. `hostname` on the VM still prints the VM name.

## 5. Prove LDAPS works

A simple bind on `ldap://` is rejected:

```text
ldap_bind: Strong(er) authentication required (8)
        additional info: BindSimple: Transport encryption required.
```

```bash
sudo ip netns exec viveka-cl1 unshare --uts bash -c 'hostname VIVEKA-CL1; LDAPTLS_REQCERT=never ldapsearch -H ldaps://192.0.2.10 -x -LLL \
  -D administrator@viveka.lab \
  -w "$(cat /var/lib/viveka-lab/admin.pass)" \
  -b "OU=Domain Controllers,DC=viveka,DC=lab" "(cn=VIVEKA-DC)" cn dNSHostName'
```

Expected output:

```text
dn: CN=VIVEKA-DC,OU=Domain Controllers,DC=viveka,DC=lab
cn: VIVEKA-DC
dNSHostName: VIVEKA-DC.viveka.lab
```

## 6. Plant the accounts

`samba-tool` over LDAPS looks for `/var/lib/samba/private/tls/ca.pem`, which does not exist when provision used `--targetdir`. Talk to the database file instead.

One worked example, the user who does not require Kerberos pre-authentication:

```bash
sudo samba-tool user create carol "$(sudo cat /var/lib/viveka-lab/admin.pass)" \
  --use-username-as-cn -H /var/lib/viveka-lab/dc/private/sam.ldb
sudo ldbmodify -H /var/lib/viveka-lab/dc/private/sam.ldb << 'EOF'
dn: CN=carol,CN=Users,DC=viveka,DC=lab
changetype: modify
replace: userAccountControl
userAccountControl: 4194816
EOF
```

Expected output ends with `Modified 1 records successfully`. `userAccountControl` 4194816 is a normal account plus `DONT_REQUIRE_PREAUTH` (`0x400000`).

Repeat that shape for the other accounts. The password file is only there so the command has a value. It is not committed.

| Account | Extra fact |
| --- | --- |
| `sam` | Same `4194816`, then `samba-tool group addmembers "Account Operators" sam`. |
| `asrep-disabled` | `4194818` (disabled plus the pre-authentication flag). Negative. |
| `bob` | `514` (disabled) and `servicePrincipalName: HTTP/retired.viveka.lab`. Negative. The name is a service principal, not a host. |
| `svc-sql` | `512` and `servicePrincipalName: MSSQLSvc/db.viveka.lab`, member of Domain Admins. |
| `svc-web` | `512` and `servicePrincipalName: HTTP/app.viveka.lab`. |
| `heidi` | `524800` (unconstrained delegation on a user). |
| `ivan` | `16777728` (protocol transition) and `msDS-AllowedToDelegateTo: cifs/VIVEKA-DC.viveka.lab`. |
| `legacy-deleg` | `512` and the same delegation target, no protocol transition. |
| `viveka.admin` | Member of Domain Admins. `lastLogonTimestamp: 134234496000000000` (2026-05-17). |
| `svc-viveka-backup` | Member of Backup Operators, same timestamp. |
| `newadmin` | Member of Backup Operators, no `lastLogonTimestamp`. Negative for stale. |
| `fiona` | `GenericAll` on `CN=Administrator` via `samba-tool dsacl set --sddl '(A;;GA;;;<fiona-sid>)'`. |
| `victor` | `samba-tool dsacl set --car=get-changes` and `--car=get-changes-all` on `DC=viveka,DC=lab`. |
| `wendy` | `--car=get-changes` only. Negative for DCSync. |

`--car="Reset Password"` is rejected. The valid `--car` names include `get-changes` and `get-changes-all`.

## 7. Plant two certificate templates

The schema class is `CN=PKI-Certificate-Template` (`lDAPDisplayName` `pKICertificateTemplate`). The container starts empty. This adds two template objects and one enrollment-service object. No certificate service process is started. `VIVEKA-CA` here is that directory object.

```bash
sudo ldbmodify -H /var/lib/viveka-lab/dc/private/sam.ldb << 'EOF'
dn: CN=VivekaUser,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=viveka,DC=lab
changetype: add
objectClass: top
objectClass: pKICertificateTemplate
cn: VivekaUser
displayName: VivekaUser
flags: 2
msPKI-Certificate-Name-Flag: 1
msPKI-Enrollment-Flag: 0
msPKI-RA-Signature: 0
msPKI-Template-Schema-Version: 2
pKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2
msPKI-Certificate-Application-Policy: 1.3.6.1.5.5.7.3.2

dn: CN=VivekaUserSafe,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=viveka,DC=lab
changetype: add
objectClass: top
objectClass: pKICertificateTemplate
cn: VivekaUserSafe
displayName: VivekaUserSafe
flags: 2
msPKI-Certificate-Name-Flag: 0
msPKI-Enrollment-Flag: 0
msPKI-RA-Signature: 0
msPKI-Template-Schema-Version: 2
pKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2
msPKI-Certificate-Application-Policy: 1.3.6.1.5.5.7.3.2

dn: CN=VIVEKA-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=viveka,DC=lab
changetype: add
objectClass: top
objectClass: pKIEnrollmentService
cn: VIVEKA-CA
displayName: VIVEKA-CA
certificateTemplates: VivekaUser
EOF
```

Expected output: `Modified 3 records successfully`.

Grant `carol` the Certificate-Enrollment extended right (`0e10c968-78fb-11d2-90d4-00c04f79dc55`) on both templates with `samba-tool dsacl set --sddl`. On this domain her SID is `S-1-5-21-3521553651-1994502970-772877846-1103`. A rebuild has a different SID; read it with `samba-tool user show carol` before the `dsacl` command. Expected result: the new descriptor begins with `(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;` that SID.

`VivekaUser` is the published template (enrollee supplies the subject). `VivekaUserSafe` is not listed on the CA object, and its name flag is 0.

## 8. Export LDIF

Search the domain partition and the Public Key Services subtree. Ask for `nTSecurityDescriptor` with the SD control. Do not request `unicodePwd`, `ntPwdHistory`, or `supplementalCredentials`.

```bash
sudo ip netns exec viveka-cl1 unshare --uts bash -c 'hostname VIVEKA-CL1; LDAPTLS_REQCERT=never ldapsearch -H ldaps://192.0.2.10 -x -LLL \
  -D administrator@viveka.lab \
  -w "$(cat /var/lib/viveka-lab/admin.pass)" \
  -E "1.2.840.113556.1.4.801=::MAMCAQc=" -E pr=500/noprompt \
  -b "OU=Domain Controllers,DC=viveka,DC=lab" "(cn=VIVEKA-DC)" cn'
```

Expected output contains `cn: VIVEKA-DC`. The file checked in at `samples/live/directory.ldif` is a trimmed copy of that kind of export. It keeps the planted objects and the stock default ACE rows the tests score, including `cn: VivekaUser`. Samba 4.19.5 provisioned the domain. The provenance note is in [THIRD_PARTY.md](../THIRD_PARTY.md).

## 9. Score the export

From the repository root:

```bash
python3 -m ad_attack_path_audit measure \
  --input samples/live/directory.ldif \
  --labels samples/live/expected.json \
  --as-of 2026-12-15
```

Expected standard output starts with:

```text
detection_rate: 1.000
false_positive_rate: 0.000
true_positives: 12
false_negatives: 0
false_positives: 0
true_negatives: 16
unexpected: 0
```

The process exits 0. The meaning of those numbers is in [VALIDATION.md](../VALIDATION.md). Stock default ACEs are informational. See [the baseline note](explained/default-ace-baseline.md).

## 10. What was not collected

BloodHound.py, both the legacy 1.9.0 package and the `bloodhound-ce` branch, failed to bind. There is no BloodHound JSON for this domain. The reason is in [Troubleshooting](troubleshooting.md).

No client was joined to the domain. `VIVEKA-CL1` is the LDAP client's hostname inside its UTS namespace, not a computer account.

## Generated directory

This rebuilds the file behind the 35/24 rate. It does not start a domain controller.

```bash
python3 samples/lab/generate_lab.py
```

Expected output: the command prints nothing and exits 0. It writes `samples/lab/bloodhound/*.json` and `samples/lab/directory.ldif`. It does not write `samples/lab/expected.json`.

```bash
python3 -c "import json; print(json.load(open('samples/lab/bloodhound/computers.json'))['data'][0]['Properties']['name'])"
```

Expected output:

```text
viveka-dc.viveka.lab
```

```bash
python3 -m ad_attack_path_audit measure --input samples/lab/bloodhound --labels samples/lab/expected.json --as-of 2026-12-15
```

Expected standard output:

```text
detection_rate: 1.000
false_positive_rate: 0.000
true_positives: 35
false_negatives: 0
false_positives: 0
true_negatives: 24
unexpected: 0
```

Repeat with `--input samples/lab/directory.ldif`. The same block is the expected output.

The computer objects inside that file use the names `VIVEKA-DC`, `VIVEKA-FTS`, `VIVEKA-SQL`, `VIVEKA-WEB`, `VIVEKA-CL1`, `VIVEKA-CL2`, `VIVEKA-CA`, `VIVEKA-OLD`, and `VIVEKA-DLG`. Each name matches the role planted in the file. None of those objects was a running host in this lab, except that the separate Samba section above really did run a domain controller named `VIVEKA-DC`.
