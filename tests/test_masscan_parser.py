import importlib.util
from pathlib import Path

import pytest

from parser.masscan_parser import MasscanParser

FIXTURES = Path(__file__).parent / "fixtures"
RAIZ = Path(__file__).parent.parent

ESPERADO = [
    {
        "target": "192.0.2.10",
        "ip": "192.0.2.10",
        "ports": [
            {"port": "22", "protocol": "tcp", "state": "open", "service": "unknown", "version": ""},
            {"port": "80", "protocol": "tcp", "state": "open", "service": "unknown", "version": ""},
        ],
    },
    {
        "target": "192.0.2.20",
        "ip": "192.0.2.20",
        "ports": [
            {"port": "53", "protocol": "udp", "state": "open", "service": "unknown", "version": ""},
        ],
    },
]


def test_salida_de_consola():
    """masscan ... > scan.txt"""
    assert MasscanParser(str(FIXTURES / "masscan_consola.txt")).parse() == ESPERADO


def test_salida_grepable_oG():
    """masscan ... -oG scan.txt, el formato que usa scripts/recon_pipeline.py.

    Ignora comentarios, puertos cerrados y las líneas de banner.
    """
    assert MasscanParser(str(FIXTURES / "masscan_grepable.txt")).parse() == ESPERADO


def test_archivo_inexistente_devuelve_lista_vacia(tmp_path):
    assert MasscanParser(str(tmp_path / "no_existe.txt")).parse() == []


def _cargar_pipeline():
    ruta = RAIZ / "scripts" / "recon_pipeline.py"
    spec = importlib.util.spec_from_file_location("recon_pipeline", ruta)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def test_pipeline_lee_los_puertos_del_oG_de_masscan():
    pipeline = _cargar_pipeline()

    puertos = pipeline.parse_masscan_ports(str(FIXTURES / "masscan_grepable.txt"))

    assert puertos == {"192.0.2.10": ["22", "80"], "192.0.2.20": ["53"]}


def test_pipeline_sin_output_de_masscan_termina_con_error(tmp_path):
    pipeline = _cargar_pipeline()

    with pytest.raises(SystemExit):
        pipeline.parse_masscan_ports(str(tmp_path / "no_existe.txt"))
