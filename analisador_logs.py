"""Analisador de logs de login: detecta possíveis ataques de força bruta.

Formato esperado de cada linha do log:
    2026-12-03 14:05:11 LOGIN FALHA usuario=admin ip=203.0.113.5
    2026-12-03 14:05:20 LOGIN SUCESSO usuario=ana ip=198.51.100.7

Regra de detecção: um IP gera alerta se tiver LIMITE falhas de login
dentro de uma janela de JANELA segundos.
"""
import argparse
import re
from collections import defaultdict, deque
from datetime import datetime

PADRAO = re.compile(
    r"^(?P<data>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) LOGIN "
    r"(?P<resultado>FALHA|SUCESSO) usuario=(?P<usuario>\S+) ip=(?P<ip>\S+)$"
)


def interpretar_linha(linha):
    """Transforma uma linha do log em um dicionário. Retorna None se a linha for inválida."""
    encontrado = PADRAO.match(linha.strip())
    if not encontrado:
        return None
    return {
        "data": datetime.strptime(encontrado["data"], "%Y-%m-%d %H:%M:%S"),
        "resultado": encontrado["resultado"],
        "usuario": encontrado["usuario"],
        "ip": encontrado["ip"],
    }


def ler_log(caminho):
    """Lê o arquivo e devolve (eventos válidos, quantidade de linhas ignoradas)."""
    eventos = []
    ignoradas = 0
    with open(caminho, encoding="utf-8") as arquivo:
        for linha in arquivo:
            if not linha.strip():
                continue
            evento = interpretar_linha(linha)
            if evento is None:
                ignoradas += 1
            else:
                eventos.append(evento)
    return eventos, ignoradas


def detectar_forca_bruta(eventos, limite=5, janela=60):
    """Devolve um alerta por IP que teve `limite` falhas dentro de `janela` segundos.

    Cada alerta é um dicionário com: ip, quando (momento em que o limite foi
    atingido), tentativas (falhas na janela) e usuarios (usuários testados).
    """
    falhas_por_ip = defaultdict(deque)
    alertas = {}
    for evento in sorted(eventos, key=lambda e: e["data"]):
        if evento["resultado"] != "FALHA":
            continue
        ip = evento["ip"]
        fila = falhas_por_ip[ip]
        fila.append(evento)
        # Remove da fila as falhas que saíram da janela de tempo.
        while (evento["data"] - fila[0]["data"]).total_seconds() > janela:
            fila.popleft()
        if len(fila) >= limite and ip not in alertas:
            alertas[ip] = {
                "ip": ip,
                "quando": evento["data"],
                "tentativas": len(fila),
                "usuarios": sorted({e["usuario"] for e in fila}),
            }
    return list(alertas.values())


def sucessos_apos_alerta(eventos, alertas):
    """Logins com SUCESSO vindos de um IP depois do alerta: possível invasão."""
    momento_alerta = {a["ip"]: a["quando"] for a in alertas}
    return [
        e for e in eventos
        if e["resultado"] == "SUCESSO"
        and e["ip"] in momento_alerta
        and e["data"] >= momento_alerta[e["ip"]]
    ]


def montar_relatorio(eventos, alertas, suspeitos, ignoradas):
    falhas = sum(1 for e in eventos if e["resultado"] == "FALHA")
    linhas = [
        "RELATÓRIO DE SEGURANÇA",
        f"Eventos analisados: {len(eventos)} (falhas: {falhas})",
        f"Linhas ignoradas (formato inválido): {ignoradas}",
        f"Alertas de força bruta: {len(alertas)}",
    ]
    for a in alertas:
        linhas.append(
            f"  [ALERTA] IP {a['ip']}: {a['tentativas']} falhas em pouco tempo "
            f"(às {a['quando']:%H:%M:%S}), usuários testados: {', '.join(a['usuarios'])}"
        )
    for s in suspeitos:
        linhas.append(
            f"  [CRÍTICO] Login com sucesso do IP {s['ip']} (usuário {s['usuario']}) "
            f"às {s['data']:%H:%M:%S}, depois do alerta. Verifique essa conta."
        )
    return "\n".join(linhas)


def main():
    parser = argparse.ArgumentParser(description="Detecta força bruta em logs de login.")
    parser.add_argument("arquivo", help="caminho do arquivo de log")
    parser.add_argument("--limite", type=int, default=5, help="falhas para gerar alerta (padrão: 5)")
    parser.add_argument("--janela", type=int, default=60, help="janela em segundos (padrão: 60)")
    args = parser.parse_args()

    eventos, ignoradas = ler_log(args.arquivo)
    alertas = detectar_forca_bruta(eventos, args.limite, args.janela)
    suspeitos = sucessos_apos_alerta(eventos, alertas)
    print(montar_relatorio(eventos, alertas, suspeitos, ignoradas))


if __name__ == "__main__":
    main()
