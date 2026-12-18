#!/usr/bin/env python3
"""Analisador de logs de autenticação.

Lê um arquivo de log no estilo Linux auth.log (SSH) e procura sinais
comuns de ataque:

- força bruta: muitas tentativas de login que falharam vindas do mesmo IP
- login que deu certo depois de várias falhas do mesmo IP (pode ser
  que o atacante acertou a senha)
- tentativa de entrar com usuário que não existe
- IP com muita atividade no geral

No fim mostra um relatório na tela e, se você pedir, salva em JSON e CSV.
Cada achado vem com a técnica do MITRE ATT&CK relacionada.

Uso:
    python3 analisador.py exemplos/auth.log
    python3 analisador.py exemplos/auth.log --json relatorio.json --csv relatorio.csv
    python3 analisador.py exemplos/auth.log --limite-falhas 3
"""

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Parte 1: reconhecer as linhas do log
# ---------------------------------------------------------------------------
# Uma linha típica do auth.log é assim:
# Dec 17 10:15:01 servidor sshd[1234]: Failed password for root from 203.0.113.10 port 51234 ssh2
# Dec 17 10:16:02 servidor sshd[1235]: Accepted password for joao from 192.168.0.10 port 51240 ssh2
# Dec 17 10:17:03 servidor sshd[1236]: Invalid user admin from 203.0.113.10 port 51250

PADRAO_FALHA = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)
PADRAO_SUCESSO = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)
PADRAO_USUARIO_INVALIDO = re.compile(
    r"Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)"
)


@dataclass
class Evento:
    """Um evento de login lido do log."""

    tipo: str  # "falha", "sucesso" ou "usuario_invalido"
    usuario: str
    ip: str
    linha: int  # número da linha no arquivo, ajuda a conferir depois


def ler_log(caminho):
    """Lê o arquivo e devolve a lista de eventos reconhecidos.

    Linhas que não são de login SSH são ignoradas.
    """
    eventos = []
    with open(caminho, encoding="utf-8", errors="ignore") as arquivo:
        for numero, linha in enumerate(arquivo, start=1):
            achado = PADRAO_FALHA.search(linha)
            if achado:
                eventos.append(Evento("falha", achado.group(1), achado.group(2), numero))
                continue
            achado = PADRAO_SUCESSO.search(linha)
            if achado:
                eventos.append(Evento("sucesso", achado.group(1), achado.group(2), numero))
                continue
            achado = PADRAO_USUARIO_INVALIDO.search(linha)
            if achado:
                eventos.append(
                    Evento("usuario_invalido", achado.group(1), achado.group(2), numero)
                )
    return eventos


# ---------------------------------------------------------------------------
# Parte 2: as regras de detecção
# ---------------------------------------------------------------------------
# Cada achado é um dicionário com: regra, severidade, ip, detalhe e MITRE.
# Severidade: "alta", "media" ou "baixa".


def detectar(eventos, limite_falhas=5):
    """Aplica as regras sobre os eventos e devolve a lista de achados."""
    achados = []

    falhas_por_ip = Counter(e.ip for e in eventos if e.tipo == "falha")
    invalidos_por_ip = Counter(e.ip for e in eventos if e.tipo == "usuario_invalido")
    usuarios_por_ip = defaultdict(set)
    for evento in eventos:
        if evento.tipo in ("falha", "usuario_invalido"):
            usuarios_por_ip[evento.ip].add(evento.usuario)

    # Regra 1: força bruta — muitas falhas do mesmo IP.
    # MITRE ATT&CK T1110 (Brute Force).
    for ip, total in falhas_por_ip.most_common():
        if total >= limite_falhas:
            achados.append(
                {
                    "regra": "forca_bruta",
                    "severidade": "alta" if total >= limite_falhas * 3 else "media",
                    "ip": ip,
                    "detalhe": f"{total} falhas de login vindas deste IP",
                    "mitre": "T1110 - Brute Force",
                }
            )

    # Regra 2: sucesso depois de muitas falhas do mesmo IP.
    # É o sinal mais preocupante: pode ser que a senha foi descoberta.
    # MITRE ATT&CK T1078 (Valid Accounts) depois de T1110.
    for evento in eventos:
        if evento.tipo == "sucesso" and falhas_por_ip[evento.ip] >= limite_falhas:
            achados.append(
                {
                    "regra": "sucesso_apos_falhas",
                    "severidade": "alta",
                    "ip": evento.ip,
                    "detalhe": (
                        f"login do usuário '{evento.usuario}' deu certo depois de "
                        f"{falhas_por_ip[evento.ip]} falhas do mesmo IP "
                        f"(linha {evento.linha} do log)"
                    ),
                    "mitre": "T1078 - Valid Accounts",
                }
            )

    # Regra 3: tentativa com usuário que não existe.
    # Costuma ser varredura procurando conta válida.
    # MITRE ATT&CK T1110.001 (Password Guessing) / descoberta de contas.
    for ip, total in invalidos_por_ip.most_common():
        if total >= 3:
            achados.append(
                {
                    "regra": "usuario_inexistente",
                    "severidade": "media",
                    "ip": ip,
                    "detalhe": f"{total} tentativas com usuário que não existe",
                    "mitre": "T1110.001 - Password Guessing",
                }
            )

    # Regra 4: um IP testando muitos usuários diferentes (password spraying).
    # MITRE ATT&CK T1110.003 (Password Spraying).
    for ip, usuarios in usuarios_por_ip.items():
        if len(usuarios) >= 4:
            achados.append(
                {
                    "regra": "muitos_usuarios",
                    "severidade": "media",
                    "ip": ip,
                    "detalhe": (
                        f"testou {len(usuarios)} usuários diferentes: "
                        + ", ".join(sorted(usuarios))
                    ),
                    "mitre": "T1110.003 - Password Spraying",
                }
            )

    # Ordena: severidade alta primeiro.
    ordem = {"alta": 0, "media": 1, "baixa": 2}
    achados.sort(key=lambda a: ordem[a["severidade"]])
    return achados


def resumo(eventos):
    """Números gerais do log, para o topo do relatório."""
    return {
        "total_eventos": len(eventos),
        "falhas": sum(1 for e in eventos if e.tipo == "falha"),
        "sucessos": sum(1 for e in eventos if e.tipo == "sucesso"),
        "usuarios_invalidos": sum(1 for e in eventos if e.tipo == "usuario_invalido"),
        "ips_diferentes": len({e.ip for e in eventos}),
        "ips_com_mais_falhas": Counter(
            e.ip for e in eventos if e.tipo == "falha"
        ).most_common(5),
    }


# ---------------------------------------------------------------------------
# Parte 3: mostrar e salvar o relatório
# ---------------------------------------------------------------------------


def mostrar_relatorio(dados_resumo, achados):
    print("=" * 60)
    print("RELATÓRIO DE ANÁLISE DE LOG")
    print("=" * 60)
    print(f"Eventos de login lidos : {dados_resumo['total_eventos']}")
    print(f"Falhas de login        : {dados_resumo['falhas']}")
    print(f"Logins com sucesso     : {dados_resumo['sucessos']}")
    print(f"Usuário inexistente    : {dados_resumo['usuarios_invalidos']}")
    print(f"IPs diferentes         : {dados_resumo['ips_diferentes']}")

    if dados_resumo["ips_com_mais_falhas"]:
        print("\nIPs com mais falhas:")
        for ip, total in dados_resumo["ips_com_mais_falhas"]:
            print(f"  {ip:<18} {total} falhas")

    print(f"\nAchados: {len(achados)}")
    if not achados:
        print("  Nada suspeito encontrado com as regras atuais.")
    for achado in achados:
        print(f"\n  [{achado['severidade'].upper()}] {achado['regra']} — {achado['ip']}")
        print(f"      {achado['detalhe']}")
        print(f"      MITRE ATT&CK: {achado['mitre']}")
    print()


def salvar_json(caminho, dados_resumo, achados):
    relatorio = {"resumo": dados_resumo, "achados": achados}
    with open(caminho, "w", encoding="utf-8") as arquivo:
        json.dump(relatorio, arquivo, ensure_ascii=False, indent=2)


def salvar_csv(caminho, achados):
    with open(caminho, "w", encoding="utf-8", newline="") as arquivo:
        escritor = csv.DictWriter(
            arquivo, fieldnames=["severidade", "regra", "ip", "detalhe", "mitre"]
        )
        escritor.writeheader()
        escritor.writerows(achados)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analisador de logs de autenticação SSH")
    parser.add_argument("log", help="caminho do arquivo de log (ex.: exemplos/auth.log)")
    parser.add_argument(
        "--limite-falhas",
        type=int,
        default=5,
        help="falhas do mesmo IP para considerar força bruta (padrão: 5)",
    )
    parser.add_argument("--json", help="salvar o relatório neste arquivo JSON")
    parser.add_argument("--csv", help="salvar os achados neste arquivo CSV")
    args = parser.parse_args(argv)

    try:
        eventos = ler_log(args.log)
    except FileNotFoundError:
        print(f"Arquivo não encontrado: {args.log}", file=sys.stderr)
        return 1

    dados_resumo = resumo(eventos)
    achados = detectar(eventos, limite_falhas=args.limite_falhas)
    mostrar_relatorio(dados_resumo, achados)

    if args.json:
        salvar_json(args.json, dados_resumo, achados)
        print(f"Relatório JSON salvo em {args.json}")
    if args.csv:
        salvar_csv(args.csv, achados)
        print(f"Achados CSV salvos em {args.csv}")

    # Código de saída 2 quando há achado de severidade alta.
    # Isso ajuda se um dia o script rodar agendado e precisar alertar.
    if any(a["severidade"] == "alta" for a in achados):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
