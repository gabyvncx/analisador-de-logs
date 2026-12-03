import unittest
from datetime import datetime, timedelta

import analisador_logs as al


def evento(segundos, resultado="FALHA", usuario="x", ip="203.0.113.5"):
    base = datetime(2026, 12, 3, 14, 0, 0)
    return {"data": base + timedelta(seconds=segundos), "resultado": resultado,
            "usuario": usuario, "ip": ip}


class TestInterpretarLinha(unittest.TestCase):
    def test_linha_valida(self):
        e = al.interpretar_linha("2026-12-03 14:05:11 LOGIN FALHA usuario=admin ip=203.0.113.5")
        self.assertEqual(e["resultado"], "FALHA")
        self.assertEqual(e["usuario"], "admin")
        self.assertEqual(e["ip"], "203.0.113.5")

    def test_linha_invalida_retorna_none(self):
        self.assertIsNone(al.interpretar_linha("isso não é um log"))


class TestForcaBruta(unittest.TestCase):
    def test_detecta_ataque_dentro_da_janela(self):
        eventos = [evento(i * 5) for i in range(5)]  # 5 falhas em 20 s
        alertas = al.detectar_forca_bruta(eventos, limite=5, janela=60)
        self.assertEqual(len(alertas), 1)
        self.assertEqual(alertas[0]["ip"], "203.0.113.5")

    def test_nao_alerta_com_falhas_espalhadas(self):
        eventos = [evento(i * 100) for i in range(5)]  # uma falha a cada 100 s
        self.assertEqual(al.detectar_forca_bruta(eventos, limite=5, janela=60), [])

    def test_nao_alerta_abaixo_do_limite(self):
        eventos = [evento(i) for i in range(4)]
        self.assertEqual(al.detectar_forca_bruta(eventos, limite=5, janela=60), [])

    def test_ips_diferentes_nao_se_somam(self):
        eventos = [evento(i, ip=f"203.0.113.{i}") for i in range(5)]
        self.assertEqual(al.detectar_forca_bruta(eventos, limite=5, janela=60), [])


class TestSucessoAposAlerta(unittest.TestCase):
    def test_marca_sucesso_depois_do_alerta(self):
        eventos = [evento(i * 5) for i in range(5)] + [evento(60, "SUCESSO", "ana")]
        alertas = al.detectar_forca_bruta(eventos, limite=5, janela=60)
        suspeitos = al.sucessos_apos_alerta(eventos, alertas)
        self.assertEqual(len(suspeitos), 1)
        self.assertEqual(suspeitos[0]["usuario"], "ana")


if __name__ == "__main__":
    unittest.main()
