# 🛡️ SOC Home Lab: Detecting a Password Spray with a Custom Wazuh Rule

A self-built Security Operations Center lab where I stood up a Windows Active Directory domain, deployed a SIEM, launched real attacks against it, discovered a detection gap, and wrote and validated my own detection rule mapped to MITRE ATT&CK.

> **TL;DR:** A password spraying attack slipped past Wazuh's default rules as low-severity noise. I built a custom correlation rule that promotes it to a **Level 12 (High)** alert tagged **MITRE T1110.003**, then proved it fires against a live attack.

---

## 📌 Table of Contents
- [Objective](#-objective)
- [Lab Architecture](#-lab-architecture)
- [Tech Stack](#-tech-stack)
- [How It Was Built](#-how-it-was-built)
- [Attack Simulation](#-attack-simulation)
- [The Detection Gap](#-the-detection-gap)
- [The Custom Detection Rule](#-the-custom-detection-rule)
- [Validation](#-validation-before--after)
- [Key Takeaways](#-key-takeaways)
- [Skills Demonstrated](#-skills-demonstrated)
- [Future Work](#-future-work)

---

## 🎯 Objective

Build an enterprise-style environment from scratch to practice the **full blue-team loop**: collect logs, simulate an adversary, detect the activity, and close the gaps that default tooling misses. The goal was not just to *run* attacks, but to **engineer the detection** for them, the skill that defines a real SOC analyst.

---

## 🏗️ Lab Architecture

The entire lab runs on a single workstation using VMware Fusion, on an isolated host-only network (`vmnet2`) segmented behind a firewall. No lab traffic touches the home network.

```
                        Internet
                           |
                    +------+------+
                    |  OPNsense   |  fw01.lab.internal
                    |  Firewall   |  WAN (NAT) / LAN 10.10.10.254
                    +------+------+
                           |  Isolated LAN  10.10.10.0/24
      +------------+-------+--------+--------------+
      |            |                |              |
  DC01         WS01            WAZUH01          KALI
  AD DC        Win 11          SIEM             Attacker
  .10          .195            .20              .157
  corp.lab.internal domain     Wazuh mgr        recon + attack
```

| Host | Role | IP | OS |
|------|------|-----|-----|
| **fw01** | Firewall / router / DHCP / DNS | 10.10.10.254 | OPNsense (FreeBSD) |
| **DC01** | Domain Controller (`corp.lab.internal`) | 10.10.10.10 | Windows Server 2025 |
| **WS01** | Domain-joined workstation | 10.10.10.195 | Windows 11 Enterprise |
| **WAZUH01** | SIEM manager + indexer + dashboard | 10.10.10.20 | Amazon Linux 2023 |
| **KALI** | Attacker | 10.10.10.157 | Kali Linux |

![Wazuh agents active](screenshots/01-wazuh-agents-active.png)
*Both endpoints (DC01 + WS01) reporting to the SIEM as Active.*

---

## 🧰 Tech Stack

- **Virtualization:** VMware Fusion
- **Firewall:** OPNsense (segmentation, DHCP, DNS, DHCP reservations)
- **Directory:** Microsoft Active Directory (forest `corp.lab.internal`, OUs, tiered users)
- **SIEM:** Wazuh 4.14 (manager, indexer, dashboard, agents)
- **Telemetry:** Sysmon (SwiftOnSecurity config) + Windows Security event channel
- **Offensive tooling:** Kali Linux, Nmap, NetExec, smbclient
- **Detection:** Custom Wazuh rules (XML), MITRE ATT&CK mapping

---

## 🔧 How It Was Built

| Phase | What I Did |
|-------|-----------|
| **1. Network** | Isolated `vmnet2` segment behind OPNsense; configured LAN, DHCP, DNS, DHCP reservations; verified segmentation |
| **2. Active Directory** | Promoted DC01, built the `corp.lab.internal` domain, created OUs and users (HR, IT, Finance, Sales), joined WS01 to the domain |
| **3. SIEM + Telemetry** | Deployed Wazuh, installed agents on DC01 & WS01, added Sysmon and pointed the agents at its event channel; verified logs flowing end to end |
| **4. Attack** | Built the Kali attacker, mapped the network, enumerated the DC, ran a password spray |
| **5. Detect** | Found the detection gap, wrote a custom rule, mapped it to MITRE, and validated it against a live attack |

![Wazuh agent dashboard](screenshots/06-wazuh-agent-dashboard.png)
*Per-agent dashboard: telemetry flowing, events auto-mapped to MITRE ATT&CK tactics, and a CIS benchmark compliance scan running.*

---

## ⚔️ Attack Simulation

All attacks were launched from Kali against the domain.

### 1. Network Reconnaissance — `T1046 Network Service Discovery`
```bash
nmap -sn 10.10.10.0/24          # host discovery (ARP sweep, bypasses host firewalls)
nmap -sV 10.10.10.10            # service/version scan of the DC
```
The service scan exposed the classic Domain Controller fingerprint, **Kerberos (88), LDAP (389), SMB (445), Global Catalog (3268), DNS (53)**, and leaked the domain name `corp.lab.internal`, hostname `DC01`, and an open **WinRM (5985)** port (a remote-access path if credentials are obtained).

![nmap service scan of DC01](screenshots/02-nmap-dc01-services.png)
*`nmap -sV` fingerprints DC01: Kerberos, LDAP, SMB, Global Catalog and open WinRM, plus the leaked domain name.*

### 2. Password Spraying — `T1110.003`
Instead of hammering one account (which triggers lockouts), I tried passwords across **many** accounts, one at a time, to stay quiet:
```bash
# user list harvested from enumeration
for i in $(seq 1 12); do
  smbclient -L //10.10.10.10 -W corp.lab.internal -U "sjohnson%Wrong$i"
done
```
Every attempt generated a **failed-logon event (Windows Event ID 4625)** on DC01.

![Password spray via smbclient](screenshots/03-password-spray-smbclient.png)
*Each `NT_STATUS_LOGON_FAILURE` is a failed domain logon (Event ID 4625) landing on DC01.*

---

## 🕳️ The Detection Gap

Wazuh **logged** every failed login, but each one landed as **rule 60122, Level 5 (Low)**, buried among hundreds of benign events. Querying the built-in brute-force rule returned nothing:

```
rule.id: 60204   ->   0 hits
```

**Why?** Password spraying is *designed* to evade brute-force detection. Classic rules fire on **many failures against a single account** in a short window. A spray deliberately spreads one attempt across *many* accounts, so no single account crosses the threshold. The attack was effectively **invisible** to default tuning.

![Detection gap: failures at Level 5](screenshots/04-detection-gap-level5.png)
*25 failed logons captured, but each sits at Level 5 (Low), buried in the noise. The built-in brute-force rule never fired.*

---

## 🛠️ The Custom Detection Rule

I wrote a correlation rule in `/var/ossec/etc/rules/local_rules.xml` that flags a **burst of Windows logon failures regardless of which accounts they target**, the signature of a spray, and mapped it to MITRE **T1110.003**.

```xml
<group name="local,authentication_failures,">
  <rule id="100100" level="12" frequency="5" timeframe="120">
    <if_matched_sid>60122</if_matched_sid>
    <description>Possible Password Spraying: 5+ Windows logon failures in under 2 minutes</description>
    <mitre>
      <id>T1110.003</id>
    </mitre>
  </rule>
</group>
```

**Logic:**
- `if_matched_sid 60122` — watch the failed-logon rule
- `frequency 5 / timeframe 120` — fire if it happens 5+ times within 120 seconds
- `level 12` — escalate to **High** severity
- `mitre T1110.003` — officially tag the technique

Loaded with `sudo systemctl restart wazuh-manager`.

---

## ✅ Validation (Before → After)

I re-ran the spray with the new rule live:

| | Before custom rule | After custom rule |
|---|---|---|
| **Rule** | 60122 (built-in) | 100100 (mine) |
| **Severity** | Level 5 (Low) | **Level 12 (High)** |
| **Visibility** | Buried in noise | Surfaced as an alert |
| **MITRE tag** | none | **T1110.003** |
| **Analyst impact** | Scrolled past | Actioned |

Result: **9 hits on rule 100100**, "Possible Password Spraying," firing in real time against the live attack.

![Custom rule firing at Level 12](screenshots/05-custom-rule-level12-alert.png)
*Custom rule 100100 firing: the same attack now surfaces as a Level 12 (High) "Possible Password Spraying" alert.*

---

## 💡 Key Takeaways

- **Logging is not detecting.** Wazuh captured the attack from day one, but raw logs aren't alerts. Detection is about surfacing the signal.
- **Attacker TTPs are built to evade defaults.** Understanding *why* spraying dodges brute-force rules is what let me close the gap.
- **Detection engineering is a writable skill.** A dozen lines of XML turned an invisible attack into an actionable, MITRE-tagged alert.

---

## 🧠 Skills Demonstrated

`Active Directory` · `Network Segmentation` · `Firewall Configuration` · `SIEM Deployment (Wazuh)` · `Sysmon / Windows Event Logging` · `Threat Hunting` · `MITRE ATT&CK` · `Detection Engineering` · `Password Spraying (offensive)` · `Nmap / NetExec` · `Incident Analysis`

---

## 🔮 Future Work

- **Phishing campaign (GoPhish)** against WS01 mapped to `T1566`, tied to my graduate research on phishing detection
- Detection rules for **Kerberoasting (T1558.003)** and **AS-REP Roasting**
- A **"spray that succeeded"** rule (failures followed by a success from the same source) at Level 14+
- Automated active response (auto-block source IP on detection)

---

*Built as a hands-on blue-team project to demonstrate practical SOC and detection-engineering skills.*
