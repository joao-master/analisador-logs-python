"""Testes do analisador de logs.

Rodar de dentro da pasta do projeto:
    python3 -m unittest discover -s tests -v
"""

import os
import sys
import tempfile
import unittest

# Permite importar o analisador.py que está na pasta acima.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from analisador import detectar, ler_log, resumo


def escrever_log(linhas):
    """Cria um arquivo de log temporário e devolve o caminho."""
    arquivo = tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False, encoding="utf-8"
    )
    arquivo.write("\n".join(linhas))
    arquivo.close()
    return arquivo.name


def falha(usuario="root", ip="203.0.113.10"):
    return f"Dec 17 10:00:01 servidor sshd[1]: Failed password for {usuario} from {ip} port 50000 ssh2"


def sucesso(usuario="joao", ip="192.168.0.10"):
    return f"Dec 17 10:01:01 servidor sshd[2]: Accepted password for {usuario} from {ip} port 50001 ssh2"


class TestLeitura(unittest.TestCase):
    def test_le_falha_e_sucesso(self):
        caminho = escrever_log([falha(), sucesso()])
        eventos = ler_log(caminho)
        self.assertEqual(len(eventos), 2)
        self.assertEqual(eventos[0].tipo, "falha")
        self.assertEqual(eventos[0].usuario, "root")
        self.assertEqual(eventos[1].tipo, "sucesso")

    def test_ignora_linha_que_nao_e_login(self):
        caminho = escrever_log(["Dec 17 10:00:01 servidor cron[9]: job rodou", sucesso()])
        self.assertEqual(len(ler_log(caminho)), 1)

    def test_usuario_invalido(self):
        linha = "Dec 17 10:00:01 servidor sshd[3]: Invalid user admin from 203.0.113.10 port 50002"
        eventos = ler_log(escrever_log([linha]))
        self.assertEqual(eventos[0].tipo, "usuario_invalido")


class TestDeteccao(unittest.TestCase):
    def test_forca_bruta(self):
        eventos = ler_log(escrever_log([falha() for _ in range(6)]))
        regras = [a["regra"] for a in detectar(eventos, limite_falhas=5)]
        self.assertIn("forca_bruta", regras)

    def test_poucas_falhas_nao_alarma(self):
        eventos = ler_log(escrever_log([falha(), falha(), sucesso()]))
        self.assertEqual(detectar(eventos, limite_falhas=5), [])

    def test_sucesso_apos_falhas_e_alta(self):
        linhas = [falha() for _ in range(6)] + [sucesso(usuario="root", ip="203.0.113.10")]
        achados = detectar(ler_log(escrever_log(linhas)), limite_falhas=5)
        sucesso_achado = [a for a in achados if a["regra"] == "sucesso_apos_falhas"]
        self.assertEqual(len(sucesso_achado), 1)
        self.assertEqual(sucesso_achado[0]["severidade"], "alta")

    def test_muitos_usuarios(self):
        linhas = [falha(usuario=u) for u in ["root", "admin", "ubuntu", "oracle", "teste"]]
        regras = [a["regra"] for a in detectar(ler_log(escrever_log(linhas)))]
        self.assertIn("muitos_usuarios", regras)

    def test_achado_tem_mitre(self):
        eventos = ler_log(escrever_log([falha() for _ in range(20)]))
        for achado in detectar(eventos):
            self.assertTrue(achado["mitre"].startswith("T1"))


class TestResumo(unittest.TestCase):
    def test_contagens(self):
        eventos = ler_log(escrever_log([falha(), falha(), sucesso()]))
        dados = resumo(eventos)
        self.assertEqual(dados["falhas"], 2)
        self.assertEqual(dados["sucessos"], 1)
        self.assertEqual(dados["ips_diferentes"], 2)


if __name__ == "__main__":
    unittest.main()
