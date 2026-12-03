import re

# Salida de consola (masscan ... > scan.txt):
#   Discovered open port 22/tcp on 192.0.2.10
CONSOLE_RE = re.compile(
    r"Discovered open port (\d+)/(tcp|udp) on (\d+\.\d+\.\d+\.\d+)"
)

# Salida grepable (masscan ... -oG scan.txt), la que genera scripts/recon_pipeline.py:
#   Timestamp: 1796313600	Host: 192.0.2.10 ()	Ports: 22/open/tcp//ssh//
GREPABLE_RE = re.compile(
    r"Host: (\d+\.\d+\.\d+\.\d+) \([^)]*\)\s+Ports: (\d+)/(\w+)/(tcp|udp)/"
)


class MasscanParser:
    def __init__(self, filepath: str):
        self.filepath = filepath

    def parse(self) -> list:
        try:
            with open(self.filepath, "r") as f:
                lines = f.readlines()
        except FileNotFoundError:
            print(f"[ERROR] File not found: {self.filepath}")
            return []

        hosts = {}

        for line in lines:
            open_port = self._parse_line(line.strip())
            if not open_port:
                continue

            port, protocol, ip = open_port

            if ip not in hosts:
                hosts[ip] = {"target": ip, "ip": ip, "ports": []}

            hosts[ip]["ports"].append({
                "port":     port,
                "protocol": protocol,
                "state":    "open",
                "service":  "unknown",
                "version":  ""
            })

        return list(hosts.values())

    @staticmethod
    def _parse_line(line: str):
        """Devuelve (puerto, protocolo, ip) si la línea es un puerto abierto; si no, None."""
        match = CONSOLE_RE.match(line)
        if match:
            return match.group(1), match.group(2), match.group(3)

        # En -oG también hay comentarios (#), puertos cerrados y líneas de banner
        # ("Host: ... Port: 80  Service: ..."); solo cuentan las de puertos abiertos.
        match = GREPABLE_RE.search(line)
        if match and match.group(3) == "open":
            return match.group(2), match.group(4), match.group(1)

        return None
