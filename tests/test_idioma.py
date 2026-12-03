"""El idioma elegido con --lang decide si se traduce la descripción de cada CVE.

NVD y Google Translate están simulados: estos tests no salen a la red.
"""
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import spectr
from recon import nvd

FIXTURES = Path(__file__).parent / "fixtures"

DESCRIPCION_EN = "vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor."
DESCRIPCION_ES = "vsftpd 2.3.4 descargado entre el 20110630 y el 20110703 contiene una puerta trasera."

RESPUESTA_NVD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2011-2523",
                "published": "2019-11-27T21:15:11.000",
                "descriptions": [{"lang": "en", "value": DESCRIPCION_EN}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseSeverity": "CRITICAL", "baseScore": 9.8}}
                    ]
                },
            }
        }
    ]
}


@pytest.fixture
def nvd_falso(monkeypatch):
    respuesta = MagicMock()
    respuesta.json.return_value = RESPUESTA_NVD
    get = MagicMock(return_value=respuesta)
    monkeypatch.setattr(nvd.requests, "get", get)
    monkeypatch.setattr(nvd.time, "sleep", lambda segundos: None)
    return get


@pytest.fixture
def traductor(monkeypatch):
    clase = MagicMock()
    clase.return_value.translate.return_value = DESCRIPCION_ES
    monkeypatch.setattr(nvd, "GoogleTranslator", clase)
    return clase


def test_en_ingles_no_llama_a_google_translate(nvd_falso, traductor):
    cves = nvd.search_cves("vsftpd", "2.3.4", lang="en")

    traductor.assert_not_called()
    assert cves[0]["description"] == DESCRIPCION_EN
    assert cves[0]["description_es"] is None


def test_en_espanol_traduce_la_descripcion(nvd_falso, traductor):
    cves = nvd.search_cves("vsftpd", "2.3.4", lang="es")

    traductor.assert_called_once_with(source="en", target="es")
    assert cves[0]["description"] == DESCRIPCION_EN
    assert cves[0]["description_es"] == DESCRIPCION_ES


def test_si_la_traduccion_falla_queda_el_texto_original(nvd_falso, traductor):
    traductor.return_value.translate.side_effect = Exception("sin servicio")

    cves = nvd.search_cves("vsftpd", "2.3.4", lang="es")

    assert cves[0]["description_es"] == DESCRIPCION_EN


def test_servicio_sin_identificar_no_consulta_nvd(nvd_falso, traductor):
    assert nvd.search_cves("tcpwrapped", lang="es") == []
    nvd_falso.assert_not_called()


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_el_cli_pasa_el_idioma_a_search_cves(monkeypatch, idioma):
    busqueda = MagicMock(return_value=[])
    monkeypatch.setattr(spectr, "search_cves", busqueda)
    monkeypatch.setattr(spectr, "search_exploits", MagicMock(return_value=[]))
    monkeypatch.setattr(spectr, "get_default_creds", MagicMock(return_value=[]))
    monkeypatch.setattr(
        sys, "argv", ["spectr", str(FIXTURES / "nmap_varios_hosts.txt"), "--lang", idioma]
    )

    spectr.main()

    assert busqueda.call_count == 5
    for llamada in busqueda.call_args_list:
        assert llamada.kwargs["lang"] == idioma
