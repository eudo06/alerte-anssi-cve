# [ANSSI/CVE] Google Chrome - 878 alerte(s), 79 critique(s), top CVE-2026-0257

**Destinataire :** Équipe SSI <equipe.ssi@example.com>

```text
Bonjour Équipe SSI,

Voici la synthèse des vulnérabilités prioritaires détectées pour le périmètre : Google Chrome.

Nombre total d'alertes : 878
Critiques : 79
Elevees : 799

Vulnerabilites prioritaires :

- CVE-2026-0257 | Priorite Elevee | score 55.68
  Bulletin : CERTFR-2026-AVI-0596 (Avis)
  CVSS : 7.8 | EPSS : 0.588
  Produit/Vendor : Palo Alto Networks / Cloud NGFW, PAN-OS, Prisma Access
  Résumé : Authentication bypass vulnerabilities in the GlobalProtect portal and gateway of Palo Alto Networks PAN-OS® software allows the attacker to bypass security restrictions and establish an unauthorized VPN connection. Panorama and Cloud NGFW are not impacted by ...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0596/

- CVE-2026-26030 | Priorite Critique | score 55.04
  Bulletin : CERTFR-2026-AVI-0274 (Avis)
  CVSS : 10.0 | EPSS : 0.001
  Produit/Vendor : microsoft / semantic-kernel
  Résumé : Semantic Kernel, Microsoft's semantic kernel Python SDK, has a remote code execution vulnerability in versions prior to 1.39.4, specifically within the `InMemoryVectorStore` filter functionality. The problem has been fixed in version `python-1.39.4`. Users sh...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0274/

- CVE-2026-42898 | Priorite Critique | score 54.58
  Bulletin : CERTFR-2026-AVI-0588 (Avis)
  CVSS : 9.9 | EPSS : 0.001
  Produit/Vendor : Microsoft / Microsoft Dynamics 365 (on-premises) version 9.1
  Résumé : Improper control of generation of code ('code injection') in Microsoft Dynamics 365 (on-premises) allows an authorized attacker to execute code over a network.
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0588/

- CVE-2026-5902 | Priorite Critique | score 54.14
  Bulletin : CERTFR-2026-AVI-0427 (Avis)
  CVSS : 9.8 | EPSS : 0.001
  Produit/Vendor : Google / Chrome
  Résumé : Race in Media in Google Chrome on Android prior to 147.0.7727.55 allowed a remote attacker who had compromised the renderer process to corrupt media stream metadata via a crafted HTML page. (Chromium security severity: Low)
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0427/

- CVE-2026-11021 | Priorite Critique | score 53.26
  Bulletin : CERTFR-2026-AVI-0700 (Avis)
  CVSS : 9.6 | EPSS : 0.002
  Produit/Vendor : Google / Chrome
  Résumé : Insufficient validation of untrusted input in GPU in Google Chrome on Windows prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severit...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0700/

- CVE-2026-11047 | Priorite Critique | score 53.25
  Bulletin : CERTFR-2026-AVI-0700 (Avis)
  CVSS : 9.6 | EPSS : 0.001
  Produit/Vendor : Google / Chrome
  Résumé : Inappropriate implementation in Base in Google Chrome on Windows prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: Medium)
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0700/

- CVE-2026-3545 | Priorite Critique | score 53.25
  Bulletin : CERTFR-2026-AVI-0627 (Avis)
  CVSS : 9.6 | EPSS : 0.001
  Produit/Vendor : Google / Chrome
  Résumé : Insufficient data validation in Navigation in Google Chrome prior to 145.0.7632.159 allowed a remote attacker to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0627/

- CVE-2026-11651 | Priorite Critique | score 53.24
  Bulletin : CERTFR-2026-AVI-0708 (Avis)
  CVSS : 9.6 | EPSS : 0.001
  Produit/Vendor : Google / Chrome
  Résumé : Use after free in Network in Google Chrome prior to 149.0.7827.103 allowed a remote attacker to execute arbitrary code inside a sandbox via a crafted HTML page. (Chromium security severity: High)
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0708/

Actions recommandees :
- verifier si les produits/versions cites sont presents dans le parc ;
- prioriser les CVE critiques ou avec EPSS élevé ;
- consulter les bulletins éditeur et ANSSI avant remédiation ;
- documenter les decisions de patch, contournement ou acceptation du risque.

Cordialement,
Équipe de veille cyber
```
