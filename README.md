# Home Network Reconnaissance

Reconnaissance and exposure assessment of my own home LAN, performed from a Kali VirtualBox guest with Nmap and curl. No exploitation and no configuration changes.

**Full findings: [findings.md](findings.md)**

## Executive Summary

Five hosts were identified on the LAN: the router and four personal devices. The router exposed six TCP ports; the personal devices exposed none in the scanned range. The router's LAN address is private and is not directly routable from the public internet. Whether any of these services are also exposed through port forwarding was not tested. Three unidentified ISP-related services (8080, 7443, 8443) advertise a firmware string and require clarification from the ISP, and the router's HTTPS interface uses an approximately 30-year self-issued certificate that triggered a browser warning during testing. Router administrator access was unavailable to verify the services' settings or authentication requirements. The highest-value action available to me is a strong, unique router administrator password.

## Objective

Determine what is visible on my home network from inside it, and record which of those exposures should not exist.

## Scope and Authorisation

- Own network, `192.168.31.0/24`, scanned from `192.168.31.181`.
- Reconnaissance and exposure assessment only: no exploitation, no credential attacks, and no router or device configuration changes.
- Personal devices scanned on the top 100 TCP ports; router scanned on the top 1,000 TCP ports.
- The full 65,535-port router scan was interrupted.

## Methodology

1. Host discovery with `nmap -sn`.
2. Service and version identification with `nmap -sS -sV`.
3. HTTP response inspection with `curl`.
4. Certificate inspection with `openssl s_client`.
5. DNS resolution and AXFR testing with `dig`.

**Tools and environment:** Nmap 7.99, curl, openssl, dig. Kali Linux in VirtualBox, bridged adapter.

## Findings

See [findings.md](findings.md) for the asset inventory, severity rubric, and per-service findings with evidence.

![Router scan](shots/04-router.png)

![Certificate](shots/12-cert.png)



## Recommendations

Router-level settings were not accessible during this assessment. Practical actions include using a strong, unique administrator password, keeping router firmware current through ISP-supported updates, using a guest network for IoT devices if supported, and disabling AirPlay Receiver when unused.

## Positive Findings

- HTTP on port 80 redirected requests toward HTTPS.
- The HTTPS root page on port 443 responded with HTTP `200`.
- No Telnet service was identified in the router's top 1,000 TCP-port scan.
- The MacBook's 100 tested TCP ports remained filtered; the specific filtering mechanism was not confirmed.
- 994 of the router's 1,000 scanned TCP ports were reported closed.

## Limitations

See [findings.md](findings.md#6-limitations). In summary: router administrator access was unavailable, the full port scan was interrupted, WAN exposure was not tested, and the purpose of the JIDU-related services remains unknown.

## Ethics

Own network only. No exploitation, credential testing, or router or device configuration changes. Performed 17 December 2026.

