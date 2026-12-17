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

**Assessment summary:** 0 Critical, 0 High, 3 Medium, 1 Low, 2 Info.

The six service-level observations are grouped under three findings below.

Ratings assume exposure to devices already on the LAN. Nothing was tested from the WAN, so no rating reflects internet-facing risk.

## 2. Asset Inventory

The network sweep identified five hosts besides the Kali scanning VM.

| Device | IP | MAC / vendor | Open ports | What it is | Should this be open? | Risk note |
|---|---|---|---|---|---|---|
| JioFiber router / ONT | `192.168.31.1` | `78:46:5C:26:AA:DA` / Cloud Network Technology Singapore PTE | TCP 53, 80, 443, 7443, 8080, 8443 | Home network gateway and DNS service | Some expected. JIDU services need ISP clarification — cannot be changed. | Three JIDU-related services have an unconfirmed purpose and access requirements. |
| OnePlus Nord CE4 Lite 5G | `192.168.31.29` | `5A:53:3E:76:8D:38` / Unknown (randomised MAC) | None found in top 100 | Personal smartphone | N/A — nothing listening in the tested range. | No open TCP ports identified in the tested range. |
| Realme GT Master Edition | `192.168.31.87` | `A2:97:E5:C8:C4:30` / Unknown (randomised MAC) | None found in top 100 | Personal smartphone | N/A — nothing listening in the tested range. | No open TCP ports identified in the tested range. |
| MacBook Air | `192.168.31.136` | `64:C7:53:D5:EA:DC` / Apple | None found in top 100; all 100 filtered in recheck | Personal laptop | N/A — all filtered; firewall behaviour, not exposure. | The specific filtering mechanism was not confirmed. |
| Nothing Phone 2a | `192.168.31.226` | `92:53:B7:D0:48:EC` / Unknown (randomised MAC) | None found in top 100 | Personal smartphone | N/A — nothing listening in the tested range. | No open TCP ports identified in the tested range. |
| Kali Linux VM | `192.168.31.181` | — | N/A | Scanning machine | N/A — scan source. | Not scanned as a target. |

The three phones present locally administered MAC addresses. Vendor identification from the OUI is therefore not possible; these privacy addresses may differ across networks.

The exact hardware model of the JioFiber router / ONT could not be confirmed.

## 3. Findings

### F-01 — Unidentified JIDU-related router services

**Severity:** Medium  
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

These services are exposed on the local network, but their exact purpose, intended access restrictions, and authentication requirements could not be confirmed. Their presence alone does not establish that they are vulnerable.

**Evidence:**

- `shots/04-router.png`
- `shots/11-curl-https-ports.png`

**Recommendation:**

Ask the ISP to clarify the purpose of these services and whether they are intended to be accessible to devices on the local network. No router administrator access was available to investigate or change these settings.

### F-02 — Self-issued HTTPS certificate on the router

**Severity:** Low  
**Asset:** JioFiber router / ONT — `192.168.31.1`  
**Affected port:** TCP 443

**Observation:**

The router's HTTPS service presented a certificate with the following details:

- Subject: `C=IN, ST=MAHARASHTRA, L=MUMBAI, O=RJIL, OU=RJIL, CN=RJILDEVICESROOT`
- Issuer: `C=IN, ST=Maharashtra, L=Mumbai, O=RJIL, OU=RJIL, CN=RJILDEVICESROOT`
- Valid from: 1 January 2023
- Expires: 24 December 2052

The subject and issuer are the same, indicating a self-issued certificate. Its validity period is approximately 30 years.

**Impact:**

A browser certificate warning was observed. The subject is a fixed identifier rather than the router's IP, so the warning recurs on every visit; repeated warnings encourage users to dismiss them without checking.

**Evidence:**

- `shots/12-cert.png`

**Recommendation:**

The ISP should clarify whether this certificate is the intended certificate for the router's administration interface and whether a certificate trusted by browsers can be provided.

### F-03 — Router DNS service

**Severity:** Info  
**Asset:** JioFiber router / ONT — `192.168.31.1`  
**Affected port:** TCP 53

**Observation:**

The router exposed a DNS service on TCP port 53.

A DNS lookup was performed using the router as the DNS server:

```bash
dig @192.168.31.1 example.com +short
```

The query returned:

```text
172.66.147.243
104.20.23.154
```

A DNS zone-transfer attempt was also made:

```bash
dig @192.168.31.1 jio.com AXFR
```

The result was:

```text
Transfer failed.
```

**Impact:**

The router responded to a DNS resolution request. The zone-transfer attempt did not return zone data. However, `jio.com` was not established as a zone controlled by the router, so this is not a conclusive test of the router's own zone-transfer restrictions.

**Evidence:**

- `shots/13-dns-tests.png`

**Recommendation:**

No immediate action is established by these results. The ISP can clarify the intended DNS behaviour of the router.

## 4. Positive Findings

- The HTTP service on port 80 redirected requests toward HTTPS.
- The HTTPS root page on port 443 returned HTTP `200`.
- No Telnet service on port 23 was identified in the router's top 1,000 TCP-port scan.
- The router had 994 closed ports out of the 1,000 TCP ports scanned.
- The MacBook's 100 tested TCP ports remained filtered during the additional scan using `-Pn`.
- The DNS lookup for `example.com` returned IP addresses successfully.

## 5. Actions Within My Control

The following practical actions can help improve home-network security:

1. Use a strong, unique router administrator password.
2. Keep router firmware current through ISP-supported updates.
3. Use a guest network for IoT or less-trusted devices, if the router supports it.
4. Disable AirPlay Receiver on the MacBook when it is not needed.

## 6. Limitations

- Router administrator access and the connected-device / DHCP list were unavailable through the available JioHome app.
- The exact router hardware model could not be confirmed.
- The purpose and authentication requirements of the JIDU-related services remain unknown.
- The full 65,535-port router scan exceeded the available time and was interrupted. The top 1,000 TCP ports were scanned instead.
- Other personal devices were scanned across the top 100 TCP ports only.
- The MacBook's filtered ports do not confirm which specific filtering mechanism caused the result.
- The DNS zone-transfer attempt against `jio.com` was not a conclusive test of a router-controlled DNS zone.
- Internet-facing / WAN exposure was not tested.
- No exploitation, credential testing, router configuration changes, or device configuration changes were performed.

## 7. Conclusion

The assessment identified five hosts besides the scanning VM: the router and four personal devices. The router exposed six TCP ports within the top 1,000 ports scanned, while the personal devices had no open ports in their respective top 100 TCP-port scans.

The main observations requiring further clarification were the three JIDU-related router services and the router's self-issued HTTPS certificate. The DNS service responded to a lookup, while the attempted zone transfer did not return zone data.

The assessment was limited to reconnaissance and exposure identification on my own home network. No exploitation, credential testing, or configuration changes were performed.

The highest-value practical security action is to use a strong, unique router administrator password.


