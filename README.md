<h1 align="center">VT Doc Guardian</h1>

<p align="center">Script de terminal que verifica no VirusTotal se os documentos de uma pasta já foram detectados como ameaça.</p>

<p align="center">
  <a href="https://github.com/thinkmadu/vt-doc-guardian/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/thinkmadu/vt-doc-guardian/actions/workflows/ci.yml/badge.svg"></a>
  <a href="pyproject.toml"><img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12+-3776AB?style=flat&logo=python&logoColor=white"></a>
  <a href="LICENSE"><img alt="Licença MIT" src="https://img.shields.io/badge/licen%C3%A7a-MIT-green?style=flat"></a>
</p>

<p align="center">
  <strong>Português</strong> · <a href="README.en.md" title="Read in English" aria-label="Read in English">English</a>
</p>

---

Por padrão, só o hash SHA-256 de cada documento sai da sua máquina. O script não envia o conteúdo, não move e não apaga nada sem você pedir.

```text
SEM DETECÇÃO  contrato.docx (0/64 motores)
DETECTADO     fatura.pdf (41/63 motores; movido para quarentena_vt/)
DESCONHECIDO  planilha.xlsx (o VirusTotal não tem análise; use --enviar)

Documentos: 3 (1 SEM DETECÇÃO, 1 DETECTADO, 1 DESCONHECIDO). Ignorados: 1.
```

<sub>Saída do script com `--quarentena` e respostas simuladas da API.</sub>

## 🚀 Início rápido

Você precisa do [uv](https://docs.astral.sh/uv/) e de uma [chave gratuita do VirusTotal](https://docs.virustotal.com/docs/please-give-me-an-api-key).

```bash
git clone https://github.com/thinkmadu/vt-doc-guardian.git
cd vt-doc-guardian
cp .env.example .env   # escreva sua chave em VT_API_KEY

# verifica os documentos de uma pasta
uv run --env-file .env vt-doc-guardian ~/Downloads
```

## 📖 Uso

| Opção | Efeito |
|---|---|
| `-r`, `--recursivo` | inclui as subpastas |
| `--enviar` | envia ao VirusTotal os documentos que ele não conhece e espera a análise |
| `--quarentena` | move os detectados para `quarentena_vt/`, dentro da pasta verificada |

> [!WARNING]
> Com `--enviar`, o conteúdo deixa de ser privado: o VirusTotal [pode compartilhar o arquivo](https://docs.virustotal.com/docs/how-it-works) com parceiros e clientes premium. Não use com documento pessoal ou confidencial.

Cada documento recebe um estado:

| Estado | Significado |
|---|---|
| `SEM DETECÇÃO` | nenhum motor acusou o arquivo |
| `DETECTADO` | ao menos um motor acusou; veja o placar, porque 1/70 pode ser falso positivo |
| `DESCONHECIDO` | o VirusTotal não tem análise desse arquivo |
| `ERRO` | a verificação falhou; o motivo aparece ao lado |

O código de saída é `1` se algo foi detectado, `2` se houve erro e `0` nos demais casos.

**Formatos:** PDF, DOC, DOCX, XLS, XLSX, PPT, PPTX, PPS, PPSX, ODT, ODS, ODP e RTF. Um arquivo passado diretamente é verificado com qualquer extensão.

## ⚠️ Limites

- `SEM DETECÇÃO` não garante que o arquivo é seguro: ameaça nova pode ainda não ser reconhecida.
- A [API pública](https://docs.virustotal.com/reference/public-vs-premium-api) aceita 4 requisições por minuto e 500 por dia, e não pode ser usada em produto comercial. Por isso o script espera 15 segundos entre requisições: 20 documentos levam cerca de 5 minutos.
- O envio aceita arquivos de até 32 MB. A consulta pelo hash não tem esse limite.

## 🤝 Desenvolvimento

```bash
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
```

Os testes não usam a rede. Os commits seguem [Conventional Commits](https://www.conventionalcommits.org/pt-br/).

## 📄 Licença

[MIT](LICENSE).
