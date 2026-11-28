"""Service name lookup utilities.

`socket.getservbyport` is unreliable across platforms: on Windows it resolves
only the handful of ports listed in ``C:\\Windows\\System32\\drivers\\etc\\services``,
returning nothing for very common ones (8080, 631/IPP, 9100/JetDirect, 8443,
5555/ADB, 62078/iPhone-sync…). That single gap is what filled the dashboard's
"Services Distribution" chart with a giant "unknown" bar — the port was open and
identified, but had no name.

So the canonical map below is checked *first* (curated, platform-independent,
covers everything the scanner probes plus the common extras), and the OS
services file is only a fallback for anything the table doesn't know. Names use
the IANA short form the rest of the app already keys on ("http", "ssh", "ftp").
"""
import socket

# Curated port → service name. Deliberately the authoritative source so results
# are identical on Windows, Linux and macOS. Keep names lowercase / IANA-style.
_PORT_SERVICES: dict[int, str] = {
    7: "echo", 19: "chargen", 20: "ftp-data", 21: "ftp", 22: "ssh",
    23: "telnet", 25: "smtp", 37: "time", 43: "whois", 53: "domain",
    67: "dhcp", 68: "dhcp", 69: "tftp", 70: "gopher", 79: "finger",
    80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind", 113: "ident",
    119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    162: "snmptrap", 179: "bgp", 389: "ldap", 427: "svrloc", 443: "https",
    445: "microsoft-ds", 465: "smtps", 500: "isakmp", 514: "syslog",
    515: "printer", 520: "rip", 523: "db2", 540: "uucp", 548: "afp",
    554: "rtsp", 587: "submission", 593: "http-rpc-epmap", 623: "ipmi",
    631: "ipp", 636: "ldaps", 660: "mac-srvr-admin", 873: "rsync",
    902: "vmware-auth", 989: "ftps-data", 990: "ftps", 993: "imaps",
    995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "ms-sql",
    1434: "ms-sql-m", 1521: "oracle", 1723: "pptp", 1883: "mqtt",
    1900: "upnp", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl",
    2181: "zookeeper", 2222: "ssh-alt", 2375: "docker", 2376: "docker-ssl",
    3000: "http-dev", 3128: "squid-proxy", 3260: "iscsi", 3306: "mysql",
    3389: "ms-wbt-server", 3478: "stun", 3690: "svn", 4444: "krb524",
    4500: "ipsec-nat-t", 5000: "upnp-http", 5060: "sip", 5061: "sips",
    5222: "xmpp-client", 5228: "android-gcm", 5353: "mdns", 5432: "postgresql",
    5555: "adb", 5601: "kibana", 5672: "amqp", 5683: "coap", 5900: "vnc",
    5938: "teamviewer", 5984: "couchdb", 6000: "x11", 6379: "redis",
    6443: "kubernetes-api", 6633: "openflow", 6653: "openflow", 6667: "irc",
    7000: "afs3", 7070: "realserver", 7547: "cwmp", 8000: "http-alt",
    8006: "proxmox", 8008: "http-alt", 8009: "ajp13", 8080: "http-proxy",
    8081: "http-alt", 8086: "influxdb", 8088: "http-alt", 8123: "home-assistant",
    8181: "http-alt", 8291: "winbox", 8443: "https-alt", 8500: "consul",
    8583: "proxy", 8728: "mikrotik-api", 8888: "http-alt", 9000: "http-alt",
    9042: "cassandra", 9090: "http-alt", 9100: "jetdirect", 9200: "elasticsearch",
    9999: "http-alt", 10000: "webmin", 11211: "memcached", 27017: "mongodb",
    32400: "plex", 49152: "upnp", 51820: "wireguard", 62078: "iphone-sync",
}


def get_service_name(port: int) -> str:
    """Return a human-readable service name for *port*, or 'unknown'.

    Curated table first (authoritative, cross-platform), then the OS services
    database, then 'unknown'. This ordering is what keeps common ports like
    8080 / 631 / 9100 from showing as "unknown" on Windows.
    """
    name = _PORT_SERVICES.get(port)
    if name:
        return name
    try:
        return socket.getservbyport(port)
    except OSError:
        return "unknown"
