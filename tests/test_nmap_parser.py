from pathlib import Path

from parser.nmap_parser import NmapParser

FIXTURES = Path(__file__).parent / "fixtures"
RAIZ = Path(__file__).parent.parent


def test_extrae_hosts_con_puertos_y_omite_los_que_no_tienen():
    hosts = NmapParser(str(FIXTURES / "nmap_varios_hosts.txt")).parse()

    assert [h["ip"] for h in hosts] == ["192.0.2.10", "192.0.2.12"]


def test_separa_hostname_e_ip():
    host = NmapParser(str(FIXTURES / "nmap_varios_hosts.txt")).parse()[0]

    assert host["target"] == "objetivo.example (192.0.2.10)"
    assert host["ip"] == "192.0.2.10"


def test_sin_hostname_la_ip_es_el_target():
    host = NmapParser(str(FIXTURES / "nmap_varios_hosts.txt")).parse()[1]

    assert host["target"] == "192.0.2.12"
    assert host["ip"] == "192.0.2.12"


def test_lee_puerto_protocolo_estado_servicio_y_version():
    puertos = NmapParser(str(FIXTURES / "nmap_varios_hosts.txt")).parse()[0]["ports"]

    assert puertos[0] == {
        "port": "21",
        "protocol": "tcp",
        "state": "open",
        "service": "ftp",
        "version": "vsftpd 2.3.4",
    }
    assert puertos[2]["version"] == "Apache httpd 2.2.8 ((Ubuntu) DAV/2)"


def test_incluye_puertos_filtrados_sin_version():
    puertos = NmapParser(str(FIXTURES / "nmap_varios_hosts.txt")).parse()[0]["ports"]

    assert puertos[3] == {
        "port": "139",
        "protocol": "tcp",
        "state": "filtered",
        "service": "netbios-ssn",
        "version": "",
    }


def test_el_ejemplo_del_readme_se_puede_parsear():
    hosts = NmapParser(str(RAIZ / "scan.txt")).parse()

    assert len(hosts) == 1
    assert hosts[0]["ip"] == "192.0.2.10"
    assert hosts[0]["ports"]


def test_archivo_inexistente_devuelve_lista_vacia(tmp_path):
    assert NmapParser(str(tmp_path / "no_existe.txt")).parse() == []
