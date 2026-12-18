``
# Home Network Reconnaissance — Findings

**Assessment date:** 17 December 2026
**Performed by:** Tanisha Deshmukh — own network, authorised

## 1. Severity Rubric

| Severity | Meaning |
|---|---|
| Critical | A severe exposure that could lead to major compromise of the network or devices. |
| High | A significant security weakness with a realistic risk of unauthorised access or compromise. |
| Medium | An exposure or configuration concern that requires investigation or mitigation. |
| Low | A limited security concern with relatively low immediate impact. |
| Info | An observation recorded for awareness; not necessarily a security weakness. |

**Assessment summary:** 0 Critical, 0 High, 0 Medium, 1 Low, 2 Info.

Three findings cover six service-level observations. No Medium or above findings were identified because the assessment did not demonstrate unauthorised access or a confirmed security weakness of that severity.

Ratings reflect observations from devices already connected to the LAN. WAN exposure was not tested, so these ratings do not represent internet-facing risk.

Each finding is marked **remediable** or **report-only**. Report-only findings are documented for awareness but could not be corrected through the access available during this assessment.

## 2. Asset Inventory

The network sweep identified five hosts besides the Kali scanning VM.

| Device | IP | Hostname | MAC / vendor | Open ports | Assessment | Risk note |
|---|---|---|---|---|---|---|
| JioFiber router / ONT | `192.168.31.1` | `jiofiber.local.html` | `78:46:5C:26:AA:DA` / Cloud Network Technology Singapore PTE | TCP 53, 80, 443, 7443, 8080, 8443 | Gateway. 994 of 1,000 scanned ports closed. | Three JIDU-related services of unconfirmed purpose (F-01). |
| OnePlus Nord CE4 Lite 5G | `192.168.31.29` | — | `5A:53:3E:76:8D:38` / Unknown (randomised MAC) | None found in top 100 | Smartphone; nothing listening in tested range. | No exposure identified in tested range. |
| Realme GT Master Edition | `192.168.31.87` | — | `A2:97:E5:C8:C4:30` / Unknown (randomised MAC) | None found in top 100 | Smartphone; nothing listening in tested range. | No exposure identified in tested range. |
| MacBook Air | `192.168.31.136` | `Tanisha-Air.lan` | `64:C7:53:D5:EA:DC` / Apple | None found in top 100; all 100 filtered on recheck | Laptop; filtered rather than closed. | Filtering mechanism unconfirmed. |
| Nothing Phone 2a | `192.168.31.226` | — | `92:53:B7:D0:48:EC` / Unknown (randomised MAC) | None found in top 100 | Smartphone; nothing listening in tested range. | No exposure identified in tested range. |
| Kali Linux VM | `192.168.31.181` | `kali.lan` | `08:00:27:5A:87:BC` / VirtualBox | N/A | Scanning machine. | Not scanned as a target. |

The three phones present locally administered MAC addresses. Vendor identification from the OUI is therefore not possible, and these privacy addresses may differ across networks. The router's OUI resolves to a hardware vendor.

The exact hardware model of the JioFiber router / ONT could not be confirmed.

### Addressing note

The Kali VM had a global-scope IPv6 address assigned to its network interface, in addition to its private IPv4 address. External reachability over IPv6 was not tested, so no conclusion can be made about internet-facing exposure.

## 3. Findings

### F-01 — Unidentified JIDU-related router services

**Severity:** Low
**Remediable:** No — ISP-controlled
**Asset:** JioFiber router / ONT — `192.168.31.1`
**Affected ports:** TCP 8080, 7443, 8443

**Observation:**

Nmap identified the following services on the router:

- TCP 8080 — HTTP service reporting `JIDU6811/JUICEJFV-1.5.5`.
- TCP 7443 — HTTPS service associated with the same JIDU-related firmware string.
- TCP 8443 — HTTPS service associated with the same JIDU-related firmware string.

Additional HTTP response checks using `curl` returned:

- Port 7443: HTTP `503`.
- Port 8443: HTTP `400`, including when the request used a trailing slash.

**Impact:**

Three services are listening on the gateway, but their purpose, access restrictions, and authentication requirements could not be confirmed.

The finding is rated Low because these services are identifiable on the LAN, but the assessment did not establish that they provide unauthorised access or contain a vulnerability. The HTTP error responses do not establish whether authentication is required or whether other endpoints are available.

Their presence alone does not prove that they are vulnerable. If further testing establishes unauthenticated management access or WAN accessibility, this finding should be reassessed.

**Evidence:**

- `shots/04-router.png`
- `shots/11-curl-https-ports.png`

**Recommendation:**

Ask the ISP to clarify the purpose of these services and whether they are intended to be reachable by LAN devices. No router administrator access was available to investigate or change the settings, so this finding is report-only.

### F-02 — Router HTTPS certificate

**Severity:** Info
**Remediable:** No — ISP-controlled
**Asset:** JioFiber router / ONT — `192.168.31.1`
**Affected port:** TCP 443

**Observation:**

The router's HTTPS service presented a certificate with the following details:

- Subject: `C=IN, ST=MAHARASHTRA, L=MUMBAI, O=RJIL, OU=RJIL, CN=RJILDEVICESROOT`
- Issuer: `C=IN, ST=Maharashtra, L=Mumbai, O=RJIL, OU=RJIL, CN=RJILDEVICESROOT`
- Valid from: 1 January 2023
- Expires: 24 December 2052

The subject and issuer are identical, which is consistent with a self-issued certificate. Its validity period is approximately 30 years. The certificate's signature and trust chain were not independently verified.

**Impact:**

A browser certificate warning was observed when accessing the router's HTTPS interface.

The warning means the browser could not establish trust in the certificate for that connection. Possible reasons include an untrusted certificate authority or a mismatch between the certificate identity and the address being accessed. The exact cause was not independently established.

HTTPS provides encryption, but a certificate warning means the browser cannot reliably verify the server's identity.

Rated Info because the certificate is ISP-controlled and no separate exploitable weakness was demonstrated.

**Evidence:**

- `shots/12-cert.png`

**Recommendation:**

Ask the ISP whether this is the intended certificate for the administration interface and whether a browser-trusted certificate can be provisioned.

### F-03 — Router DNS service

**Severity:** Info
**Remediable:** No — expected function
**Asset:** JioFiber router / ONT — `192.168.31.1`
**Affected port:** TCP 53

**Observation:**

The router exposed a DNS service on TCP port 53.

A lookup was performed using the router as the DNS server:

```bash
dig @192.168.31.1 example.com +short
````

The query returned:

```
172.66.147.243
104.20.23.154
```

A zone-transfer attempt was then made against `jio.com`:

```
dig @192.168.31.1 jio.com AXFR
```

The result was:

```
Transfer failed.
```

**Impact:**

The router resolves DNS for the LAN, which is its expected function.

The zone transfer failed, but `jio.com` was never established as a zone controlled by the router. Therefore, this is not a conclusive test of the router's own AXFR restrictions. The result should be interpreted as no zone data being returned, not proof that AXFR is correctly restricted.

**Evidence:**

\- `shots/13-dns-tests.png`

**Recommendation:**

No immediate action follows from these results. A conclusive AXFR test would require targeting a DNS zone actually controlled by the router. The ISP can confirm the intended DNS behaviour.

## **4. Positive Findings**

- The HTTP service on port 80 redirected requests toward HTTPS.
- No Telnet service on port 23 was identified in the router's top 1,000 TCP-port scan.
- The MacBook's 100 tested TCP ports remained filtered during the additional scan using `-Pn`.

## **5. Actions Within My Control**

1. Use a strong, unique router administrator password.
2. Keep router firmware current through ISP-supported updates.
3. Use a guest network for IoT or less-trusted devices, if the router supports it.
4. Disable AirPlay Receiver on the MacBook when it is not needed.

## **6. Limitations**

- Router administrator access and the connected-device / DHCP list were unavailable through the available JioHome app.
- The exact router hardware model could not be confirmed.
- The purpose and authentication requirements of the JIDU-related services remain unknown.
- The full 65,535-port router scan exceeded the available time and was interrupted. The top 1,000 TCP ports were scanned instead.
- Other personal devices were scanned across the top 100 TCP ports only.
- The MacBook's filtered ports do not confirm which specific filtering mechanism caused the result.
- The DNS zone-transfer attempt against `jio.com` was not a conclusive test of a router-controlled DNS zone.
- Internet-facing / WAN exposure was not tested, including whether the router's IPv6 configuration exposes LAN hosts.
- No exploitation, credential testing, router configuration changes, or device configuration changes were performed.

## **7. Conclusion**

The assessment identified five hosts besides the scanning VM: the router and four personal devices. The router exposed six TCP ports within the top 1,000 ports scanned, while the personal devices had no open ports in their respective top 100 TCP-port scans.

No findings rated Medium or above. The main observations to carry forward are the three JIDU-related router services and the router's HTTPS certificate. Both require clarification from the ISP rather than direct changes by the customer. The DNS service responded to a lookup as expected, while the zone-transfer test was inconclusive.

The assessment was limited to reconnaissance and exposure identification on my own network. No exploitation, credential testing, or configuration changes were performed. The highest-value practical action remains using a strong, unique router administrator password.

```
```
