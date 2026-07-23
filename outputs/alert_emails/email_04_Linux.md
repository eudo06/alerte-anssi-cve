# [ANSSI/CVE] Linux - 1137 alerte(s), 126 critique(s), top CVE-2023-2640

**Destinataire :** Équipe SSI <equipe.ssi@example.com>

```text
Bonjour Équipe SSI,

Voici la synthèse des vulnérabilités prioritaires détectées pour le périmètre : Linux.

Nombre total d'alertes : 1137
Critiques : 126
Elevees : 1011

Vulnerabilites prioritaires :

- CVE-2023-2640 | Priorite Critique | score 75.46
  Bulletin : CERTFR-2026-AVI-0663 (Avis)
  CVSS : 7.8 | EPSS : 0.925
  Produit/Vendor : Canonical / Ubuntu Kernel
  Résumé : On Ubuntu kernels carrying both c914c0e27eb0 and "UBUNTU: SAUCE: overlayfs: Skip permission checking for trusted.overlayfs.* xattrs", an unprivileged user may set privileged extended attributes on the mounted files, leading them to be set on the upper files w...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0663/

- CVE-2023-44487 | Priorite Critique | score 74.79
  Bulletin : CERTFR-2026-AVI-0339 (Avis)
  CVSS : 7.5 | EPSS : 0.944
  Produit/Vendor : VMware / Platform Services, Tanzu, Tanzu Gemfire, Tanzu Kubernetes Runtime
  Résumé : The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0339/

- CVE-2024-45337 | Priorite Critique | score 64.47
  Bulletin : CERTFR-2026-AVI-0627 (Avis)
  CVSS : 9.1 | EPSS : 0.386
  Produit/Vendor : golang.org/x/crypto / golang.org/x/crypto/ssh
  Résumé : Applications and libraries which misuse connection.serverAuthenticate (via callback field ServerConfig.PublicKeyCallback) may be susceptible to an authorization bypass. The documentation for ServerConfig.PublicKeyCallback says that "A call to this function do...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0627/

- CVE-2023-32629 | Priorite Elevee | score 61.82
  Bulletin : CERTFR-2026-AVI-0663 (Avis)
  CVSS : 7.8 | EPSS : 0.763
  Produit/Vendor : Canonical / Ubuntu Kernel
  Résumé : Local privilege escalation vulnerability in Ubuntu Kernels overlayfs ovl_copy_up_meta_inode_data skip permission checks when calling ovl_do_setxattr on Ubuntu kernels
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0663/

- CVE-2024-6387 | Priorite Elevee | score 59.48
  Bulletin : CERTFR-2026-AVI-0471 (Avis)
  CVSS : 8.1 | EPSS : 0.658
  Produit/Vendor : Red Hat / Red Hat Ceph Storage 5, Red Hat Ceph Storage 6, Red Hat Ceph Storage 7, Red Hat Enterprise Linux 6, Red Hat Enterprise Linux 7, Red Hat Enterprise Linux 8, Red...
  Résumé : A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0471/

- CVE-2023-45288 | Priorite Elevee | score 58.22
  Bulletin : CERTFR-2026-AVI-0339 (Avis)
  CVSS : 7.5 | EPSS : 0.699
  Produit/Vendor : Go standard library, golang.org/x/net / golang.org/x/net/http2, net/http
  Résumé : An attacker may cause an HTTP/2 endpoint to read arbitrary amounts of header data by sending an excessive number of CONTINUATION frames. Maintaining HPACK state requires parsing and processing all HEADERS and CONTINUATION frames on a connection. When a reques...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0339/

- CVE-2024-12084 | Priorite Critique | score 55.81
  Bulletin : CERTFR-2026-AVI-0627 (Avis)
  CVSS : 9.8 | EPSS : 0.049
  Produit/Vendor : Red Hat / Red Hat Enterprise Linux 10, Red Hat Enterprise Linux 6, Red Hat Enterprise Linux 7, Red Hat Enterprise Linux 8, Red Hat Enterprise Linux 9, Red Hat OpenShift ...
  Résumé : A heap-based buffer overflow flaw was found in the rsync daemon. This issue is due to improper handling of attacker-controlled checksum lengths (s2length) in the code. When MAX_DIGEST_LEN exceeds the fixed SUM_LENGTH (16 bytes), an attacker can write out of b...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0627/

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
