<h1 align="center">VT Doc Guardian</h1>

<p align="center">Terminal script that checks VirusTotal for known detections of the documents in a folder.</p>

<p align="center">
  <a href="https://github.com/thinkmadu/vt-doc-guardian/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/thinkmadu/vt-doc-guardian/actions/workflows/ci.yml/badge.svg"></a>
  <a href="pyproject.toml"><img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12+-3776AB?style=flat&logo=python&logoColor=white"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-green?style=flat"></a>
</p>

<p align="center">
  <a href="README.md" title="Ler em português" aria-label="Ler em português">Português</a> · <strong>English</strong>
</p>

---

By default, only the SHA-256 hash of each document leaves your machine. The script does not upload, move or delete anything unless you ask. Its messages are in Brazilian Portuguese.

```text
SEM DETECÇÃO  contrato.docx (0/64 motores)
DETECTADO     fatura.pdf (41/63 motores; movido para quarentena_vt/)
DESCONHECIDO  planilha.xlsx (o VirusTotal não tem análise; use --enviar)

Documentos: 3 (1 SEM DETECÇÃO, 1 DETECTADO, 1 DESCONHECIDO). Ignorados: 1.
```

<sub>Script output with `--quarentena` and simulated API responses.</sub>

## 🚀 Quick start

You need [uv](https://docs.astral.sh/uv/) and a [free VirusTotal API key](https://docs.virustotal.com/docs/please-give-me-an-api-key).

```bash
git clone https://github.com/thinkmadu/vt-doc-guardian.git
cd vt-doc-guardian
cp .env.example .env   # write your key in VT_API_KEY

# check the documents in a folder
uv run --env-file .env vt-doc-guardian ~/Downloads
```

## 📖 Usage

| Option | Effect |
|---|---|
| `-r`, `--recursivo` | includes subfolders |
| `--enviar` | uploads documents VirusTotal does not know and waits for the analysis |
| `--quarentena` | moves detected files to `quarentena_vt/`, inside the checked folder |

> [!WARNING]
> With `--enviar`, the content is no longer private: VirusTotal [may share the file](https://docs.virustotal.com/docs/how-it-works) with partners and premium customers. Do not use it with personal or confidential documents.

Each document gets a status:

| Status | Meaning |
|---|---|
| `SEM DETECÇÃO` | no detection: no engine flagged the file |
| `DETECTADO` | detected: at least one engine flagged it; check the score, since 1/70 may be a false positive |
| `DESCONHECIDO` | unknown: VirusTotal has no analysis of this file |
| `ERRO` | error: the check failed; the reason is shown next to it |

The exit code is `1` if something was detected, `2` if there was an error and `0` otherwise.

**Formats:** PDF, DOC, DOCX, XLS, XLSX, PPT, PPTX, PPS, PPSX, ODT, ODS, ODP and RTF. A file passed directly is checked whatever its extension.

## ⚠️ Limits

- `SEM DETECÇÃO` does not guarantee that a file is safe: a new threat may not be recognized yet.
- The [public API](https://docs.virustotal.com/reference/public-vs-premium-api) allows 4 requests per minute and 500 per day, and cannot be used in commercial products. The script therefore waits 15 seconds between requests: 20 documents take about 5 minutes.
- Uploads are limited to 32 MB per file. Hash lookups do not have this limit.

## 🤝 Development

```bash
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
```

The tests do not use the network. Commits follow [Conventional Commits](https://www.conventionalcommits.org/en/).

## 📄 License

[MIT](LICENSE).
