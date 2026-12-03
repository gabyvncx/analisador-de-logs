# Analisador de Logs de Login

Script em Python que lê um arquivo de log de autenticação e detecta **possíveis ataques de força bruta**: quando o mesmo IP erra o login várias vezes em pouco tempo. Também avisa quando esse mesmo IP consegue entrar depois das falhas, o que pode indicar uma conta invadida.

Projeto de estudo na área de cibersegurança. Usa apenas a biblioteca padrão do Python (sem instalar nada) e dados **fictícios**.

## Como funciona

1. Lê cada linha do log e extrai data, resultado (`FALHA` ou `SUCESSO`), usuário e IP com uma expressão regular.
2. Ignora linhas fora do formato e conta quantas foram ignoradas.
3. Para cada IP, mantém uma **janela deslizante** de tempo com as falhas recentes. Se houver `LIMITE` falhas dentro de `JANELA` segundos, gera um alerta.
4. Procura logins com sucesso vindos de um IP depois do alerta e marca como crítico.

Formato esperado das linhas:

```
2026-12-03 14:05:11 LOGIN FALHA usuario=admin ip=203.0.113.5
2026-12-03 14:05:20 LOGIN SUCESSO usuario=ana ip=198.51.100.7
```

## Como usar

Requer Python 3.8 ou superior.

```bash
# 1. Gerar um log de exemplo (fictício)
python gerar_log_exemplo.py

# 2. Analisar
python analisador_logs.py log_exemplo.txt

# Ajustando a sensibilidade (padrão: 5 falhas em 60 segundos)
python analisador_logs.py log_exemplo.txt --limite 3 --janela 30
```

Exemplo de saída:

```
RELATÓRIO DE SEGURANÇA
Eventos analisados: 11 (falhas: 7)
Linhas ignoradas (formato inválido): 1
Alertas de força bruta: 1
  [ALERTA] IP 203.0.113.5: 5 falhas em pouco tempo (às 14:02:16), usuários testados: admin, guest, root, teste
  [CRÍTICO] Login com sucesso do IP 203.0.113.5 (usuário ana) às 14:02:30, depois do alerta. Verifique essa conta.
```

## Testes

```bash
python -m unittest -v
```

Os testes cobrem a leitura de linhas, o ataque dentro e fora da janela de tempo, IPs diferentes que não se somam e o login com sucesso depois do alerta.

## Estrutura

| Arquivo | Função |
|---|---|
| `analisador_logs.py` | leitura do log, detecção e relatório |
| `gerar_log_exemplo.py` | cria um log fictício para teste |
| `test_analisador.py` | testes automatizados |

## Observações

- Os IPs do exemplo (`203.0.113.x` e `198.51.100.x`) são faixas reservadas para documentação e não pertencem a ninguém.
- Este projeto é educacional. Não substitui ferramentas profissionais de monitoramento.

## Ideias para evoluir

- Aceitar outros formatos de log (por exemplo, o de autenticação de servidores Linux).
- Exportar o relatório em CSV ou JSON.
- Bloquear/sugerir bloqueio de IPs reincidentes.
