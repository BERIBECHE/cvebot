"""Savoir-faire par produit et par type de faille : priorité, protection en attendant, version installée.

Des règles écrites à la main, sans service externe. Principe : ne rien afficher plutôt qu'un conseil passe-partout.
Les clés de PRODUCTS sont les noms de config/watchlist.yml.
"""
from __future__ import annotations

import html
from typing import Dict, Tuple

# produit -> (où lire sa version, protection si la faille s'attaque au service à distance)
# Dans « où lire », le texte entre ` ` est une commande.
PRODUCTS: Dict[str, Tuple[str, str]] = {
    "Microsoft Windows": ("`winver`, puis Paramètres > Windows Update > Historique", ""),
    "Linux Kernel": ("`uname -r`", ""),
    "Red Hat / RHEL": ("`rpm -q <paquet>`, et `dnf updateinfo list security`", ""),
    "Debian / Ubuntu": ("`apt list --upgradable`", ""),
    "macOS": ("`sw_vers`", ""),
    "glibc / sudo / systemd": ("`ldd --version`, `sudo --version` ou `systemctl --version`", ""),
    "Fortinet": ("`get system status`", "couper l'administration (HTTPS/SSH) depuis Internet, et le SSL-VPN s'il ne sert pas"),
    "Cisco": ("`show version`", "réserver l'administration web et SSH au réseau de gestion"),
    "Palo Alto Networks": ("`show system info`", "n'ouvrir l'interface de gestion qu'au réseau interne d'administration"),
    "Juniper": ("`show version`", "désactiver J-Web ou le réserver au réseau de gestion"),
    "Check Point": ("`fw ver`", "restreindre l'accès de gestion et les accès VPN inutilisés"),
    "SonicWall": ("", "couper l'administration et le SSL-VPN depuis Internet s'ils ne servent pas"),
    "Ivanti / Pulse Secure": ("", "limiter l'exposition de la passerelle et surveiller ses journaux"),
    "Citrix NetScaler": ("`show ns version`", "ne jamais exposer l'interface de gestion (NSIP) à Internet"),
    "F5 BIG-IP": ("`tmsh show sys version`", "réserver l'interface de gestion et iControl REST au réseau d'administration"),
    "MikroTik": ("`/system resource print`", "fermer Winbox et l'interface web côté Internet"),
    "Aruba / HPE": ("`show version`", "réserver l'interface d'administration au réseau de gestion"),
    "OpenVPN / WireGuard / strongSwan": ("`openvpn --version` ou `ipsec version`", ""),
    "VMware / Broadcom": ("`vmware -v` sur ESXi, page « À propos » dans vCenter",
                          "isoler vCenter et ESXi sur un réseau de gestion sans accès utilisateur"),
    "Proxmox": ("`pveversion`", "limiter l'interface web (port 8006) au réseau d'administration"),
    "Docker / Kubernetes": ("`docker version` ou `kubectl version`", "ne pas exposer l'API Docker ou Kubernetes hors du réseau d'administration"),
    "Zabbix": ("`zabbix_server -V`, ou en bas des pages web", "réserver l'interface web au réseau interne et désactiver le compte invité"),
    "Centreon": ("", "réserver l'interface web au réseau interne ou au VPN"),
    "Nagios": ("", "réserver l'interface web au réseau interne ou au VPN"),
    "Grafana": ("`grafana server -v`, ou le menu Aide", "couper l'accès anonyme et réserver l'interface au réseau interne"),
    "Prometheus": ("`prometheus --version`", "ne pas exposer Prometheus : il n'a pas d'authentification par défaut"),
    "Elastic / Kibana": ("`curl <serveur>:9200`, champ version", "ne jamais exposer les ports 9200 et 5601 hors du réseau interne"),
    "PRTG": ("", "réserver l'interface web au réseau interne ou au VPN"),
    "SolarWinds": ("en bas des pages de la console web", "retirer la console web d'Internet et la réserver au réseau interne"),
    "WhatsUp Gold": ("", "réserver la console web au réseau interne"),
    "Checkmk": ("`omd version`", "réserver l'interface web au réseau interne ou au VPN"),
    "Icinga": ("`icinga2 --version`", "réserver l'interface web et l'API (port 5665) au réseau interne"),
    "LibreNMS / Cacti / Observium": ("", "réserver l'interface web au réseau interne ou au VPN"),
    "ManageEngine": ("", "réserver la console web au réseau interne"),
    "OpenSSH": ("`ssh -V`", "limiter le port SSH aux adresses d'administration"),
    "OpenSSL": ("`openssl version`", ""),
    "Apache HTTP Server": ("`apache2 -v` ou `httpd -v`", ""),
    "Apache Tomcat": ("`version.sh` dans le dossier bin de Tomcat", "bloquer le connecteur AJP (8009) et l'application Manager depuis l'extérieur"),
    "Nginx": ("`nginx -v`", ""),
    "Microsoft Exchange / IIS": ("`Get-ExchangeServer | fl Name,AdminDisplayVersion`", "publier OWA et ECP seulement derrière un VPN ou un reverse proxy"),
    "BIND / Unbound / DNS": ("`named -v` ou `unbound -V`", "réserver la récursion DNS aux clients internes"),
    "Samba / OpenLDAP": ("`smbd -V` ou `slapd -V`", "bloquer SMB (445) et LDAP (389) hors du réseau interne"),
    "Postfix / Exim": ("`postconf mail_version` ou `exim -bV`", ""),
    "Bases de données": ("", "n'ouvrir le port de la base qu'aux serveurs d'application"),
    "Veeam": ("", "isoler le serveur de sauvegarde : aucun accès Internet, comptes hors du domaine"),
    "GLPI": ("", "réserver GLPI au réseau interne ou au VPN"),
    "Ansible / Jenkins / GitLab": ("`ansible --version` ou `gitlab-rake gitlab:env:info`", "réserver l'interface au réseau interne et fermer l'inscription libre"),
    "Gestion de secrets": ("`vault version`", "limiter l'accès au coffre aux seules machines qui en ont besoin"),
}
# Quand la famille regroupe plusieurs logiciels, le nom exact donne une commande plus précise
BY_LABEL = {
    "postgresql": "`SELECT version();`", "mysql": "`SELECT version();`", "mariadb": "`SELECT version();`",
    "sql server": "`SELECT @@VERSION`", "redis": "`redis-server --version`", "mongodb server": "`mongod --version`",
    "jenkins": "en bas des pages de Jenkins", "gitlab": "`gitlab-rake gitlab:env:info`, ou la page /help",
    "splunk": "`splunk version`", "podman": "`podman version`",
}


def check_version(family: str, label: str) -> str:
    """Où lire la version installée (HTML), ou vide si on n'en est pas sûr."""
    low = label.lower()
    text = next((c for k, c in BY_LABEL.items() if k in low), "") or PRODUCTS.get(family, ("", ""))[0]
    parts = html.escape(text, quote=False).split("`")
    return "".join(f"<code>{p}</code>" if i % 2 else p for i, p in enumerate(parts))


def shield(family: str, label: str, impact: str, vector: Dict[str, str], exploited: bool) -> str:
    """Protection concrète en attendant la mise à jour ; vide s'il n'y a rien d'utile à dire."""
    av, ui, pr = vector.get("AV"), vector.get("UI"), vector.get("PR")
    if ui and ui != "N" and impact in ("rce", "mem", "cmd", "path"):
        return "prévenir les utilisateurs de ne pas ouvrir de fichier ou de lien inattendu"
    if impact in ("xss", "csrf"):
        return "ne pas naviguer ailleurs pendant une session administrateur, et se déconnecter ensuite"
    if av in ("N", "A") and (not ui or ui == "N"):
        own = PRODUCTS.get(family, ("", ""))[1]
        if own:
            return own
        if pr == "N":
            return "limiter l'accès réseau au service, surtout depuis Internet"
        return "vérifier qui a un compte sur le service et retirer ceux qui ne servent plus"
    if av == "L" and impact == "privesc" and exploited:
        return "limiter les comptes qui peuvent ouvrir une session, serveurs partagés et bureaux à distance d'abord"
    return ""


def priority(cve, exploited: bool, exploit_public: bool, vector: Dict[str, str]) -> str:
    """Quand corriger, et pourquoi, à partir de faits publics (jamais de ce qui est installé chez toi)."""
    remote = vector.get("AV") == "N"
    open_door = remote and (vector.get("PR") == "N" or vector.get("Au") == "N")
    no_click = vector.get("UI", "N") == "N"
    epss = cve.epss or 0
    if (cve.kev or {}).get("knownRansomwareCampaignUse", "").lower() == "known":
        return "sans attendre — utilisée par des ransomwares"
    if exploited:
        return "sans attendre — des attaques sont en cours"
    if exploit_public and open_door:
        return "sans attendre — exploit public, attaque à distance sans compte"
    if epss >= 0.1:
        return f"cette semaine — exploitation probable ({epss * 100:.0f} %)"
    if exploit_public:
        return "cette semaine — un exploit public existe"
    if open_door and no_click and (cve.cvss or 0) >= 7:
        return "cette semaine — attaque à distance, sans compte ni clic"
    if remote and no_click and (cve.cvss or 0) >= 9 and vector.get("PR") == "L":
        return "cette semaine — très grave, et un simple compte suffit"
    if not vector and cve.cvss is None:
        return "à évaluer — pas encore de score"
    why = ("il faut qu'un utilisateur soit piégé" if open_door and not no_click else
           "il faut déjà un compte" if remote else "il faut déjà un accès à la machine ou au réseau local" if vector else "")
    return "prochaine maintenance" + (f" — {why}" if why else "")
