"""Consulta documentos no VirusTotal pelo hash e avisa quais foram detectados."""

import argparse
import hashlib
import os
import re
import shutil
import sys
import time
from collections import Counter
from pathlib import Path

import requests

API = "https://www.virustotal.com/api/v3"
EXTENSOES = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|ppsx?|od[tsp]|rtf)", re.IGNORECASE)
INTERVALO = 15  # segundos: a API pública aceita 4 requisições por minuto
ESPERA_COTA = 60
MAX_CONSULTAS = 20  # cerca de 5 minutos esperando uma análise
MAX_ENVIO = 32 * 1024 * 1024  # limite de POST /files
PASTA_QUARENTENA = "quarentena_vt"
CONCLUSIVOS = ("malicious", "suspicious", "undetected", "harmless")


class ErroConsulta(Exception):
    pass  # falha em um arquivo: a varredura continua


class Interrompida(Exception):
    pass  # falha que atinge todos: a varredura para


class VirusTotal:
    def __init__(self, chave: str):
        self.sessao = requests.Session()
        self.sessao.headers["x-apikey"] = chave
        self.liberado_em = 0.0

    def pedir(self, metodo: str, rota: str, **opcoes) -> dict | None:
        """Devolve o campo `data` da resposta, ou None quando o item consultado não existe."""
        for _ in range(2):
            time.sleep(max(0.0, self.liberado_em - time.monotonic()))
            self.liberado_em = time.monotonic() + INTERVALO
            try:
                resposta = self.sessao.request(metodo, API + rota, timeout=60, **opcoes)
                if resposta.ok:
                    return resposta.json()["data"]
            except (requests.RequestException, KeyError) as erro:
                raise ErroConsulta(type(erro).__name__) from erro
            if resposta.status_code == 404 and metodo == "GET":
                return None
            if resposta.status_code == 401:
                raise Interrompida("chave recusada (HTTP 401): confira a VT_API_KEY")
            if resposta.status_code != 429:
                raise ErroConsulta(f"HTTP {resposta.status_code}")
            self.liberado_em = time.monotonic() + ESPERA_COTA
        raise Interrompida("cota do VirusTotal esgotada (HTTP 429): tente mais tarde")

    def enviar(self, arquivo: Path, sha256: str) -> dict:
        """Envia o conteúdo (sem o nome original) e espera o placar da análise."""
        if arquivo.stat().st_size > MAX_ENVIO:
            raise ErroConsulta("maior que 32 MB, não enviado")
        envio = self.pedir("POST", "/files", files={"file": (sha256 + arquivo.suffix, arquivo.read_bytes())})
        for _ in range(MAX_CONSULTAS):
            analise = self.pedir("GET", f"/analyses/{envio['id']}")
            if analise and analise["attributes"]["status"] == "completed":
                return analise["attributes"]["stats"]
        raise ErroConsulta("a análise não terminou a tempo")


def verificar(vt: VirusTotal, arquivo: Path, enviar: bool) -> tuple[str, str]:
    with arquivo.open("rb") as conteudo:
        sha256 = hashlib.file_digest(conteudo, "sha256").hexdigest()
    dados = vt.pedir("GET", f"/files/{sha256}")
    placar = dados["attributes"].get("last_analysis_stats", {}) if dados else {}
    if not any(placar.get(c) for c in CONCLUSIVOS):
        if not enviar:
            return "DESCONHECIDO", "o VirusTotal não tem análise; use --enviar"
        placar = vt.enviar(arquivo, sha256)
    total = sum(placar.get(c, 0) for c in CONCLUSIVOS)
    if total == 0:
        raise ErroConsulta("nenhum motor concluiu a análise")
    alertas = placar.get("malicious", 0) + placar.get("suspicious", 0)
    return ("DETECTADO" if alertas else "SEM DETECÇÃO"), f"{alertas}/{total} motores"


def listar(pasta: Path, recursivo: bool) -> tuple[list[Path], int, list[OSError]]:
    """Separa os documentos, conta os ignorados e guarda as pastas ilegíveis."""
    arquivos, falhas = [], []
    for raiz, subpastas, nomes in os.walk(pasta, onerror=falhas.append):
        subpastas[:] = sorted(s for s in subpastas if recursivo and s != PASTA_QUARENTENA)
        arquivos += [Path(raiz, nome) for nome in sorted(nomes)]
    documentos = [a for a in arquivos if EXTENSOES.fullmatch(a.suffix) and a.is_file() and not a.is_symlink()]
    return documentos, len(arquivos) - len(documentos), falhas


def isolar(arquivo: Path, base: Path) -> str:
    destino = base / PASTA_QUARENTENA / arquivo.relative_to(base)
    if destino.exists():
        return "não movido: já existe na quarentena"
    try:
        destino.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(arquivo, destino)
    except OSError as erro:
        return f"não movido: {erro.strerror}"
    return f"movido para {PASTA_QUARENTENA}/"


def imprimir(estado: str, nome: object, detalhe: object) -> None:
    print("".join(c if c.isprintable() else "?" for c in f"{estado:<13} {nome} ({detalhe})"), flush=True)


def main(argumentos: list[str] | None = None) -> int:
    ajuda = argparse.ArgumentParser(prog="vt-doc-guardian", description=__doc__)
    ajuda.add_argument("caminho", type=Path, help="pasta ou arquivo a verificar")
    ajuda.add_argument("-r", "--recursivo", action="store_true", help="inclui as subpastas")
    ajuda.add_argument("--enviar", action="store_true", help="envia os desconhecidos; deixam de ser privados")
    ajuda.add_argument("--quarentena", action="store_true", help=f"move detectados para {PASTA_QUARENTENA}/")
    opcoes = ajuda.parse_args(argumentos)
    if not os.environ.get("VT_API_KEY", "").strip():
        ajuda.error("defina a variável VT_API_KEY")
    if not opcoes.caminho.exists():
        ajuda.error(f"caminho não encontrado: {opcoes.caminho}")
    alvo = opcoes.caminho.resolve()
    base = alvo if alvo.is_dir() else alvo.parent
    documentos, ignorados, falhas = listar(alvo, opcoes.recursivo) if alvo.is_dir() else ([alvo], 0, [])
    for falha in falhas:
        imprimir("ERRO", falha.filename, falha.strerror)
    resumo = Counter(ERRO=len(falhas))
    vt = VirusTotal(os.environ["VT_API_KEY"].strip())
    try:
        for arquivo in documentos:
            try:
                estado, detalhe = verificar(vt, arquivo, opcoes.enviar)
            except (ErroConsulta, OSError) as erro:
                estado, detalhe = "ERRO", str(erro)
            resumo[estado] += 1
            if estado == "DETECTADO" and opcoes.quarentena:
                detalhe += "; " + isolar(arquivo, base)
            imprimir(estado, arquivo.relative_to(base), detalhe)
    except (Interrompida, KeyboardInterrupt) as motivo:
        resumo["ERRO"] += 1
        print(f"Interrompido: {motivo or 'pedido do teclado'}", file=sys.stderr)
    contagem = ", ".join(f"{n} {estado}" for estado, n in resumo.items() if n) or "nada verificado"
    print(f"\nDocumentos: {len(documentos)} ({contagem}). Ignorados: {ignorados}.")
    return 1 if resumo["DETECTADO"] else 2 if resumo["ERRO"] else 0


if __name__ == "__main__":
    sys.exit(main())
