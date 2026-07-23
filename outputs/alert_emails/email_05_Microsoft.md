# [ANSSI/CVE] Microsoft - 1555 alerte(s), 142 critique(s), top CVE-2025-24813

**Destinataire :** Équipe SSI <equipe.ssi@example.com>

```text
Bonjour Équipe SSI,

Voici la synthèse des vulnérabilités prioritaires détectées pour le périmètre : Microsoft.

Nombre total d'alertes : 1555
Critiques : 142
Elevees : 1413

Vulnerabilites prioritaires :

- CVE-2025-24813 | Priorite Critique | score 95.05
  Bulletin : CERTFR-2026-AVI-0395 (Avis)
  CVSS : 9.8 | EPSS : 0.941
  Produit/Vendor : Apache Software Foundation / Apache Tomcat
  Résumé : Path Equivalence: 'file.Name' (Internal Dot) leading to Remote Code Execution and/or Information disclosure and/or malicious content added to uploaded files via write enabled Default Servlet in Apache Tomcat. This issue affects Apache Tomcat: from 11.0.0-M1 t...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0395/

- CVE-2023-44487 | Priorite Critique | score 74.79
  Bulletin : CERTFR-2026-AVI-0339 (Avis)
  CVSS : 7.5 | EPSS : 0.944
  Produit/Vendor : VMware / Platform Services, Tanzu, Tanzu Gemfire, Tanzu Kubernetes Runtime
  Résumé : The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0339/

- CVE-2025-11953 | Priorite Critique | score 64.81
  Bulletin : CERTFR-2026-AVI-0667 (Avis)
  CVSS : 9.8 | EPSS : 0.306
  Produit/Vendor : IBM / Cloud Pak, Cognos Analytics, N/A, QRadar SIEM, QRadar Suite Software, Sterling Control Center, Tivoli Monitoring
  Résumé : The Metro Development Server, which is opened by the React Native Community CLI, binds to external interfaces by default. The server exposes an endpoint that is vulnerable to OS command injection. This allows unauthenticated network attackers to send a POST r...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0667/

- CVE-2024-45337 | Priorite Critique | score 64.47
  Bulletin : CERTFR-2026-AVI-0339 (Avis)
  CVSS : 9.1 | EPSS : 0.386
  Produit/Vendor : golang.org/x/crypto / golang.org/x/crypto/ssh
  Résumé : Applications and libraries which misuse connection.serverAuthenticate (via callback field ServerConfig.PublicKeyCallback) may be susceptible to an authorization bypass. The documentation for ServerConfig.PublicKeyCallback says that "A call to this function do...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0339/

- CVE-2024-27983 | Priorite Elevee | score 63.48
  Bulletin : CERTFR-2026-AVI-0326 (Avis)
  CVSS : 8.2 | EPSS : 0.759
  Produit/Vendor : Node.js / Node
  Résumé : An attacker can make the Node.js HTTP/2 server completely unavailable by sending a small amount of HTTP/2 frames packets with a few HTTP/2 frames inside. It is possible to leave some data in nghttp2 memory after reset when headers with HTTP/2 CONTINUATION fra...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0326/

- CVE-2023-45288 | Priorite Elevee | score 58.22
  Bulletin : CERTFR-2026-AVI-0339 (Avis)
  CVSS : 7.5 | EPSS : 0.699
  Produit/Vendor : Go standard library, golang.org/x/net / golang.org/x/net/http2, net/http
  Résumé : An attacker may cause an HTTP/2 endpoint to read arbitrary amounts of header data by sending an excessive number of CONTINUATION frames. Maintaining HPACK state requires parsing and processing all HEADERS and CONTINUATION frames on a connection. When a reques...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0339/

- CVE-2026-50751 | Priorite Critique | score 55.99
  Bulletin : CERTFR-2026-AVI-0711 (Avis)
  CVSS : 9.3 | EPSS : 0.118
  Produit/Vendor : checkpoint / Quantum Security Gateway, Spark Firewalls
  Résumé : A logic flow weakness in Remote Access and Mobile Access certificate validation in deprecated IKEv1 key exchange allows an unauthenticated remote attacker to bypass user authentication and establish a remote access VPN connection without a valid user password.
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0711/

- CVE-2026-0257 | Priorite Elevee | score 55.68
  Bulletin : CERTFR-2026-AVI-0596 (Avis)
  CVSS : 7.8 | EPSS : 0.588
  Produit/Vendor : Palo Alto Networks / Cloud NGFW, PAN-OS, Prisma Access
  Résumé : Authentication bypass vulnerabilities in the GlobalProtect portal and gateway of Palo Alto Networks PAN-OS® software allows the attacker to bypass security restrictions and establish an unauthorized VPN connection. Panorama and Cloud NGFW are not impacted by ...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0596/

Actions recommandees :
- verifier si les produits/versions cites sont presents dans le parc ;
- prioriser les CVE critiques ou avec EPSS élevé ;
- consulter les bulletins éditeur et ANSSI avant remédiation ;
- documenter les decisions de patch, contournement ou acceptation du risque.

Cordialement,
Équipe de veille cyber
```
