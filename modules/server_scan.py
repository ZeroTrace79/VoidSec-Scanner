"""Bounded, non-exploitative TCP exposure review for an explicitly authorized IP."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time


PORTS = {
    21: ("FTP", "plaintext_service", "FTP may transmit credentials without encryption."),
    22: ("SSH", "remote_access", "SSH is reachable; confirm access is restricted and key/password policy is strong."),
    23: ("Telnet", "plaintext_service", "Telnet sends traffic without encryption."),
    25: ("SMTP", "mail_service", "SMTP is reachable; confirm relay and authentication restrictions."),
    53: ("DNS TCP", "dns_service", "DNS over TCP is reachable; confirm recursion is restricted as intended."),
    80: ("HTTP", "web_service", "Plain HTTP is reachable; sensitive traffic should use HTTPS."),
    110: ("POP3", "plaintext_service", "POP3 may transmit mail credentials without encryption."),
    143: ("IMAP", "plaintext_service", "IMAP may transmit mail credentials without encryption."),
    443: ("HTTPS", "web_service", "HTTPS is reachable."),
    445: ("SMB", "sensitive_service", "SMB is reachable; restrict it to trusted networks and review firewall rules."),
    1433: ("Microsoft SQL Server", "database_service", "A database service is reachable; restrict it to trusted application hosts."),
    1521: ("Oracle Database", "database_service", "A database service is reachable; restrict it to trusted application hosts."),
    3306: ("MySQL", "database_service", "A database service is reachable; restrict it to trusted application hosts."),
    3389: ("Remote Desktop", "sensitive_service", "Remote Desktop is reachable; restrict it with firewall/VPN and strong authentication."),
    5432: ("PostgreSQL", "database_service", "A database service is reachable; restrict it to trusted application hosts."),
    5900: ("VNC", "sensitive_service", "VNC is reachable; restrict it to trusted networks and require secure authentication."),
    6379: ("Redis", "database_service", "Redis is reachable; bind it to trusted interfaces and require network controls."),
    8000: ("HTTP alternate", "web_service", "An alternate HTTP service is reachable."),
    8080: ("HTTP alternate", "web_service", "An alternate HTTP service is reachable."),
    8443: ("HTTPS alternate", "web_service", "An alternate HTTPS service is reachable."),
    9200: ("Elasticsearch", "database_service", "A search/data service is reachable; restrict access and review authentication."),
    2375: ("Docker API", "sensitive_service", "Docker API is reachable without its usual TLS port; restrict immediately if unintended."),
    5985: ("WinRM HTTP", "sensitive_service", "WinRM over HTTP is reachable; restrict access and prefer protected management channels."),
    27017: ("MongoDB", "database_service", "A database service is reachable; restrict it to trusted application hosts."),
}

SENSITIVE_CATEGORIES = {"database_service", "sensitive_service"}
PLAINTEXT_CATEGORIES = {"plaintext_service"}
WEB_PORTS = {80, 8000, 8080}
TLS_PORTS = {443, 8443}
CONNECT_TIMEOUT = 0.65
PORT_DELAY = 0.06


def _validate_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError("Enter a valid IPv4 or IPv6 address (hostnames are not accepted).") from exc


def _finding(severity, name, category, message, port=None, evidence=None):
    item = {
        "severity": severity,
        "name": name,
        "type": category,
        "message": message,
    }
    if port is not None:
        item["port"] = port
    if evidence:
        item["evidence"] = evidence
    return item


def _read_banner(sock, port):
    if port == 22:
        sock.settimeout(0.35)
        try:
            data = sock.recv(256)
            return data.decode("ascii", errors="replace").strip()
        except OSError:
            return ""
    if port in WEB_PORTS:
        sock.settimeout(0.4)
        try:
            request = f"HEAD / HTTP/1.0\r\nHost: {sock.getpeername()[0]}\r\nConnection: close\r\n\r\n"
            sock.sendall(request.encode("ascii", errors="ignore"))
            data = sock.recv(4096).decode("iso-8859-1", errors="replace")
            return " | ".join(data.splitlines()[:8])[:700]
        except OSError:
            return ""
    return ""


def _tls_observation(ip, port):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=ip) as secure:
                return secure.version(), secure.cipher()[0] if secure.cipher() else "unknown"
    except (OSError, ssl.SSLError):
        return None


def scan_server(ip, progress=None):
    """Check only the listed common TCP ports; no UDP, exploit, or login attempts."""
    target = _validate_ip(ip)
    open_ports = []
    findings = []
    ports = sorted(PORTS)

    for index, port in enumerate(ports, 1):
        try:
            with socket.create_connection((target, port), timeout=CONNECT_TIMEOUT) as sock:
                service, category, guidance = PORTS[port]
                banner = _read_banner(sock, port)
                entry = {"port": port, "service": service, "protocol": "tcp", "banner": banner}
                open_ports.append(entry)

                severity = "medium" if category in SENSITIVE_CATEGORIES else "low" if category in PLAINTEXT_CATEGORIES else "info"
                findings.append(_finding(
                    severity,
                    f"Reachable {service} service",
                    category,
                    guidance,
                    port,
                    banner or None,
                ))
        except (OSError, TimeoutError):
            pass

        if progress:
            progress(index, len(ports), port)
        time.sleep(PORT_DELAY)

    for port in sorted(TLS_PORTS.intersection(entry["port"] for entry in open_ports)):
        observation = _tls_observation(target, port)
        if observation:
            version, cipher = observation
            findings.append(_finding(
                "info",
                "TLS connection details",
                "tls_configuration",
                "TLS handshake completed. This check does not validate the certificate hostname or test every TLS configuration.",
                port,
                f"{version}; {cipher}",
            ))

    return {
        "target": target,
        "ports_checked": len(ports),
        "open_ports": open_ports,
        "findings": findings,
        "errors": [],
        "scope_note": "Common TCP ports only. No UDP scan, exploit, authentication attempt, or exhaustive vulnerability test was performed.",
    }

