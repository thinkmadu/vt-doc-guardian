import json

import pytest
import requests

import vt_doc_guardian as vdg

LIMPO = {"malicious": 0, "suspicious": 0, "undetected": 60, "harmless": 0, "timeout": 5}
RUIM = {"malicious": 2, "suspicious": 1, "undetected": 57, "harmless": 0}


def resposta(codigo, dados=None):
    r = requests.Response()
    r.status_code = codigo
    r._content = json.dumps({"data": dados}).encode()
    return r


def relatorio(placar):
    return resposta(200, {"attributes": {"last_analysis_stats": placar}})


def analise(estado, placar=None):
    return resposta(200, {"attributes": {"status": estado, "stats": placar or {}}})


@pytest.fixture
def api(monkeypatch):
    """Troca a rede por uma fila de respostas e o relógio por um que só anda no sleep."""

    class Api:
        fila, pedidos, agora = [], [], 100.0

        def request(self, _sessao, metodo, url, **opcoes):
            self.pedidos.append((metodo, url, self.agora, opcoes))
            proxima = self.fila.pop(0)
            if isinstance(proxima, Exception):
                raise proxima
            return proxima

        def sleep(self, segundos):
            self.agora += segundos

    falsa = Api()
    falsa.fila, falsa.pedidos = [], []
    monkeypatch.setenv("VT_API_KEY", "chave-de-teste")
    monkeypatch.setattr(requests.Session, "request", lambda s, m, u, **o: falsa.request(s, m, u, **o))
    monkeypatch.setattr(vdg.time, "sleep", falsa.sleep)
    monkeypatch.setattr(vdg.time, "monotonic", lambda: falsa.agora)
    return falsa


@pytest.fixture
def pdf(tmp_path):
    arquivo = tmp_path / "nota.pdf"
    arquivo.write_bytes(b"MZ executavel disfarcado")
    return arquivo


def rodar(*argumentos):
    return vdg.main([str(a) for a in argumentos])


def test_sem_deteccao_ignora_motores_inconclusivos(api, pdf, capsys):
    api.fila = [relatorio(LIMPO)]
    assert rodar(pdf.parent) == 0
    assert "SEM DETECÇÃO  nota.pdf (0/60 motores)" in capsys.readouterr().out


def test_detectado_so_avisa_sem_a_flag(api, pdf, capsys):
    api.fila = [relatorio(RUIM)]
    assert rodar(pdf.parent) == 1
    assert "3/60 motores" in capsys.readouterr().out
    assert pdf.exists()
    assert list(pdf.parent.iterdir()) == [pdf]


def test_quarentena_mantem_subpasta_e_nao_e_varrida_de_novo(api, tmp_path):
    arquivo = tmp_path / "sub" / "a.docx"
    arquivo.parent.mkdir()
    arquivo.write_bytes(b"x")
    api.fila = [relatorio(RUIM)]
    assert rodar(tmp_path, "-r", "--quarentena") == 1
    assert (tmp_path / vdg.PASTA_QUARENTENA / "sub" / "a.docx").read_bytes() == b"x"
    assert not arquivo.exists()
    assert rodar(tmp_path, "-r") == 0
    assert len(api.pedidos) == 1


def test_quarentena_nao_sobrescreve(api, pdf, capsys):
    anterior = pdf.parent / vdg.PASTA_QUARENTENA / pdf.name
    anterior.parent.mkdir()
    anterior.write_bytes(b"anterior")
    api.fila = [relatorio(RUIM)]
    assert rodar(pdf.parent, "--quarentena") == 1
    assert "já existe" in capsys.readouterr().out
    assert pdf.exists()
    assert anterior.read_bytes() == b"anterior"


@pytest.mark.parametrize("primeira", [resposta(404), relatorio({})])
def test_desconhecido_nao_e_enviado_sem_a_flag(api, pdf, capsys, primeira):
    api.fila = [primeira]
    assert rodar(pdf) == 0
    assert "DESCONHECIDO" in capsys.readouterr().out
    assert [p[0] for p in api.pedidos] == ["GET"]


def test_enviar_espera_a_analise_e_esconde_o_nome(api, pdf):
    api.fila = [resposta(404), resposta(200, {"id": "abc"}), analise("queued"), analise("completed", RUIM)]
    assert rodar(pdf, "--enviar") == 1
    assert [p[0] for p in api.pedidos] == ["GET", "POST", "GET", "GET"]
    assert "nota" not in api.pedidos[1][3]["files"]["file"][0]


def test_analise_que_nao_termina_vira_erro(api, pdf, capsys):
    api.fila = [resposta(404), resposta(200, {"id": "abc"})] + [analise("queued")] * vdg.MAX_CONSULTAS
    assert rodar(pdf, "--enviar") == 2
    assert "não terminou" in capsys.readouterr().out


def test_arquivo_grande_nao_e_enviado(api, pdf, monkeypatch):
    monkeypatch.setattr(vdg, "MAX_ENVIO", 3)
    api.fila = [resposta(404)]
    assert rodar(pdf, "--enviar") == 2
    assert len(api.pedidos) == 1


def test_erro_mostra_o_codigo_e_segue_para_o_proximo(api, tmp_path, capsys):
    for nome in ("a.pdf", "b.pdf", "c.pdf"):
        (tmp_path / nome).write_bytes(b"x")
    api.fila = [resposta(503), requests.ConnectionError(), relatorio(LIMPO)]
    assert rodar(tmp_path) == 2
    saida = capsys.readouterr().out
    assert "HTTP 503" in saida and "ConnectionError" in saida and "SEM DETECÇÃO" in saida


def test_chave_recusada_para_a_varredura(api, tmp_path, capsys):
    for nome in ("a.pdf", "b.pdf"):
        (tmp_path / nome).write_bytes(b"x")
    api.fila = [resposta(401)]
    assert rodar(tmp_path) == 2
    assert "401" in capsys.readouterr().err


def test_cota_espera_uma_vez_e_continua(api, pdf):
    api.fila = [resposta(429), relatorio(LIMPO)]
    assert rodar(pdf) == 0
    assert api.pedidos[1][2] - api.pedidos[0][2] == vdg.ESPERA_COTA


def test_cota_persistente_mostra_resumo_parcial(api, tmp_path, capsys):
    for nome in ("a.pdf", "b.pdf", "c.pdf"):
        (tmp_path / nome).write_bytes(b"x")
    api.fila = [relatorio(LIMPO), resposta(429), resposta(429)]
    assert rodar(tmp_path) == 2
    assert "Documentos: 3 (1 ERRO, 1 SEM DETECÇÃO)" in capsys.readouterr().out
    assert api.pedidos[1][2] - api.pedidos[0][2] == vdg.INTERVALO


def test_ignora_outros_tipos_links_e_subpastas(api, tmp_path, capsys):
    (tmp_path / "foto.png").write_bytes(b"x")
    (tmp_path / "link.pdf").symlink_to(tmp_path / "foto.png")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.pdf").write_bytes(b"x")
    assert rodar(tmp_path) == 0
    assert "Documentos: 0 (nada verificado). Ignorados: 2." in capsys.readouterr().out


def test_nome_com_escape_nao_chega_ao_terminal(api, tmp_path, capsys):
    (tmp_path / "a\x1b[2J.pdf").write_bytes(b"x")
    api.fila = [relatorio(LIMPO)]
    rodar(tmp_path)
    assert "\x1b" not in capsys.readouterr().out


def test_pasta_ilegivel_vira_erro(api, tmp_path, monkeypatch, capsys):
    falha = PermissionError(13, "Permission denied", str(tmp_path))
    monkeypatch.setattr(vdg.os, "walk", lambda _pasta, onerror: onerror(falha) or [])
    assert rodar(tmp_path) == 2
    assert "Permission denied" in capsys.readouterr().out


def test_sem_chave_ou_caminho_invalido(api, tmp_path, monkeypatch):
    with pytest.raises(SystemExit, match="2"):
        rodar(tmp_path / "nao-existe")
    monkeypatch.delenv("VT_API_KEY")
    with pytest.raises(SystemExit, match="2"):
        rodar(tmp_path)
