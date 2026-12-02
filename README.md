# Monitoring & Threat Detection Lab (Splunk SIEM)
This repository documents a home lab setup designed to collect, parse, and analyze Windows security logs using Splunk Enterprise and Splunk Universal Forwarder. The goal of this project is to simulate common endpoint attacks and build detection rules and dashboards using standard Splunk Processing Language (SPL).

# lab
* **SIEM Server:** Ubuntu Server (CLI) running on VirtualBox (`192.168.56.101`).
  * Splunk Enterprise Web UI on port `8000`.
  * Log receiving enabled on port `9997` (allowed via `ufw`).
* **Monitored Endpoint:** Windows 11.
  * Splunk Universal Forwarder installed and running as `LocalSystem`.
  * Configured `inputs.conf` to forward `WinEventLog:Security` and `WinEventLog:System` to `index=main`.
  * Enabled Windows local security policies (`auditpol`) for Logon and Account Management events.


# Attack Simulations
To test log ingestion and detection logic, the following activities were executed on the Windows 11 host:
1. **Brute Force / Failed Logons (Event ID 4625):** Executed multiple failed logon and PIN attempts until Windows triggered its local lockout protection.
2. **Account Creation & Deletion (Event IDs 4720, 4726):** Created and deleted a test user account (`ahmed2`) via `net user` to verify account management auditing.
3. **Group Membership Changes (Event ID 4732):** Monitored additions to privileged local groups.

# SPL Queries & Dashboard
Because the Splunk Add-on for Microsoft Windows was not installed in this lab, queries were written using standard SPL commands (`eval`, `case`, `stats`, `timechart`) to normalize and classify raw events directly.

# Critical Security Events Table
```splunk
index=main source="WinEventLog:Security" (EventCode=4625 OR EventCode=4720 OR EventCode=4726 OR EventCode=4732)
| eval Attack_Type=case(
    EventCode==4625, "Failed Logon",
    EventCode==4720, "Account Created",
    EventCode==4726, "Account Deleted",
    EventCode==4732, "Added to Admin Group"
)
| table _time, host, EventCode, Attack_Type, _raw
| sort - _time
```

# Brute Force Detection Rule (Scheduled Alert)
Configured a scheduled alert running every 5 minutes (`*/5 * * * *`) to flag hosts with 5 or more failed logon attempts:

```splunk
index=main source="WinEventLog:Security" EventCode=4625
| stats count as Failed_Attempts by host
| where Failed_Attempts >= 5
```

## Lessons Learned
* Configuring Splunk forwarders and troubleshooting network/firewall connectivity between Linux and Windows VMs.
* Tuning Windows `auditpol` settings to capture relevant security telemetry without flooding the index.
* Writing standard SPL queries to classify events and build scheduled alerts from scratch.
