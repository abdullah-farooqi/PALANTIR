"""Name, tactic and first response step for each MITRE ATT&CK technique the detectors emit (used by the PDF report)."""
import re

ATTACK: dict[str, tuple[str, str, str]] = {
    "T1021.002": ("SMB / Windows Admin Shares", "Lateral Movement",
                  "Confirm the admin-share access was authorised. Limit SMB between workstations and review the accounts used."),
    "T1036": ("Masquerading", "Defense Evasion",
              "Quarantine the file, search other hosts for its SHA-256 and block executables that carry document names."),
    "T1040": ("Network Sniffing", "Credential Access",
              "Change the passwords that crossed the network unencrypted and move those services to TLS or SSH."),
    "T1046": ("Network Service Discovery", "Discovery",
              "Identify the scanning host. If it is not an approved scanner, isolate it and close unneeded ports."),
    "T1070.002": ("Indicator Removal: Clear Linux or Mac System Logs", "Defense Evasion",
                  "Find who ran the command and why, restore the logs from backup or a log server, and ship host logs off the machine."),
    "T1071": ("Application Layer Protocol", "Command and Control",
              "Identify the process behind the connection and block the destination if it is not expected."),
    "T1071.004": ("Application Layer Protocol: DNS", "Command and Control",
                  "Block the queried domain at the resolver and allow DNS only through approved servers."),
    "T1095": ("Non-Application Layer Protocol", "Command and Control",
              "Inspect the sending host for tunnelling tools and restrict outbound ICMP to what is needed."),
    "T1110": ("Brute Force", "Credential Access",
              "Lock or reset the targeted accounts, enforce lockout and multi-factor authentication, and check for a success."),
    "T1110.003": ("Password Spraying", "Credential Access",
                  "Reset weak passwords on the tried accounts, enforce multi-factor authentication and check for a success."),
    "T1105": ("Ingress Tool Transfer", "Command and Control",
              "Quarantine the file, search other hosts for its SHA-256 and find what fetched it."),
    "T1190": ("Exploit Public-Facing Application", "Initial Access",
              "Patch the targeted application, check it for signs of compromise and restrict access to it meanwhile."),
    "T1498": ("Network Denial of Service", "Impact",
              "Rate-limit or filter the source upstream and confirm the service stayed available."),
    "T1557": ("Adversary-in-the-Middle", "Credential Access, Collection",
              "Verify the server's certificate and the network path. Reset credentials sent over the suspect connection."),
    "T1557.002": ("ARP Cache Poisoning", "Credential Access, Collection",
                  "Locate the device claiming the address and enable dynamic ARP inspection on the switch."),
    "T1557.003": ("DHCP Spoofing", "Credential Access, Collection",
                  "Locate the unapproved DHCP server and enable DHCP snooping on the switch."),
    "T1558.003": ("Kerberoasting", "Credential Access",
                  "Give the service accounts long random passwords and require AES encryption for their tickets."),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", "Defense Evasion",
                  "Treat the host as suspect: find who stopped the logging service, restart it and review what happened while it was off."),
    "T1573": ("Encrypted Channel", "Command and Control",
              "Isolate the host that connected, block the listed server and search other hosts for the same certificate."),
}


# The closest technique for findings whose detector does not name one. Hygiene findings (expired or weak certificates)
# are not attacker techniques and stay unmapped on purpose.
DEFAULT_TECHNIQUE = {
    "known_bad_domain": "T1071",
    "threat_list_contact": "T1071",
    "known_bad_tls_fingerprint": "T1573",
    "known_malware": "T1105",
}

_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")


def technique_of(value: object) -> str | None:
    """A technique id an author wrote (a rule's metadata, a YARA meta) when it is well formed, else None."""
    text = value.strip() if isinstance(value, str) else ""
    return text if _TECHNIQUE.fullmatch(text) else None
