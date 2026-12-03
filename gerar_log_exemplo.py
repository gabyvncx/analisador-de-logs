"""Gera um arquivo de log FICTÍCIO para testar o analisador.

Os IPs usados (203.0.113.x e 198.51.100.x) são faixas reservadas para
documentação e não pertencem a ninguém.
"""
from datetime import datetime, timedelta

inicio = datetime(2026, 12, 3, 14, 0, 0)
linhas = []


def registrar(segundos, resultado, usuario, ip):
    momento = inicio + timedelta(seconds=segundos)
    linhas.append(f"{momento:%Y-%m-%d %H:%M:%S} LOGIN {resultado} usuario={usuario} ip={ip}")


# Uso normal: usuários que acertam a senha ou erram de vez em quando.
registrar(5, "SUCESSO", "ana", "198.51.100.7")
registrar(40, "FALHA", "bruno", "198.51.100.8")
registrar(48, "SUCESSO", "bruno", "198.51.100.8")
registrar(300, "SUCESSO", "carla", "198.51.100.9")

# Ataque: o mesmo IP testa vários usuários e senhas em poucos segundos...
for i, usuario in enumerate(["admin", "root", "teste", "admin", "guest", "ana"]):
    registrar(120 + i * 4, "FALHA", usuario, "203.0.113.5")
# ...e depois consegue entrar.
registrar(150, "SUCESSO", "ana", "203.0.113.5")

linhas.append("linha quebrada que o analisador deve ignorar")
linhas.sort(key=lambda l: l[:19])

with open("log_exemplo.txt", "w", encoding="utf-8") as arquivo:
    arquivo.write("\n".join(linhas) + "\n")
print("Arquivo log_exemplo.txt criado.")
