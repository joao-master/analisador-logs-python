# Analisador de logs de autenticação

Script em Python que lê um log de login SSH (estilo `auth.log` do Linux) e aponta sinais de ataque: força bruta, login que deu certo depois de várias falhas, tentativa com usuário que não existe e IP testando muitos usuários.

Fiz esse projeto estudando a rotina de um analista SOC júnior: ler log, separar o que é uso normal do que é suspeito e registrar o achado com a técnica do MITRE ATT&CK.

## O que ele detecta

| Regra | O que é | MITRE ATT&CK |
|---|---|---|
| `forca_bruta` | Muitas falhas de login vindas do mesmo IP | T1110 - Brute Force |
| `sucesso_apos_falhas` | Login certo depois de muitas falhas do mesmo IP | T1078 - Valid Accounts |
| `usuario_inexistente` | Tentativas com usuário que não existe | T1110.001 - Password Guessing |
| `muitos_usuarios` | Um IP testando vários usuários (password spraying) | T1110.003 - Password Spraying |

Cada achado sai com severidade (alta, média ou baixa), o IP, a explicação e a técnica do MITRE.

## Como rodar

Só precisa de Python 3. Não tem biblioteca externa para instalar.

```bash
python3 analisador.py exemplos/auth.log
```

Salvar o relatório em JSON e CSV:

```bash
python3 analisador.py exemplos/auth.log --json relatorio.json --csv relatorio.csv
```

Mudar o limite de falhas para considerar força bruta (o padrão é 5):

```bash
python3 analisador.py exemplos/auth.log --limite-falhas 3
```

Se tiver achado de severidade alta, o script termina com código de saída 2. Isso serve para alertar se um dia ele rodar agendado.

## Log de exemplo

Na pasta `exemplos/` tem um `auth.log` montado para teste: uso normal da equipe num IP interno e um ataque vindo de fora, com força bruta e um login de root que deu certo no fim. Rodando nele, o relatório aponta 5 achados, 2 de severidade alta.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

São 9 testes cobrindo a leitura do log, cada regra de detecção e o resumo.

## Como o código está organizado

Tudo num arquivo só, `analisador.py`, dividido em três partes comentadas:

1. **Reconhecer as linhas do log** — expressões regulares para falha, sucesso e usuário inválido.
2. **Regras de detecção** — cada regra é um bloco separado, fácil de ler e de criar regra nova.
3. **Relatório** — mostra na tela e salva em JSON/CSV.

## Próximos passos que quero fazer

- Ler também log do Apache/Nginx (procurar varredura de páginas e erro 404 em massa).
- Considerar a janela de tempo: 10 falhas em 1 minuto é diferente de 10 falhas no mês.
- Rodar num laboratório com Wazuh e comparar o que o SIEM alerta com o que esse script encontra.
