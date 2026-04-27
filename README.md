# Sistema de Observabilidade e Inventário de Rede

Este repositório contém um script Python completo para descoberta de ativos de rede, classificação de dispositivos, monitoramento SNMP de switches, análise de desempenho e geração de relatório em terminal e arquivo `.txt`.

## Arquivos

- `observabilidade_rede.py` - script principal pronto para rodar no Windows via PowerShell.
- `relatorio_observabilidade_rede.txt` - arquivo gerado pelo script com resultados estruturados.

## Dependências

Instale as dependências no PowerShell:

```powershell
pip install python-nmap pysnmp pandas
```

## Requisitos adicionais

- `nmap` deve estar instalado no Windows e acessível via `PATH`.
- O script usa SNMP v1/2c para consultar os switches configurados.

## Configuração

No início do arquivo `observabilidade_rede.py`, ajuste as configurações:

- `REDE_ALVO` - rede alvo no formato CIDR.
- `SWITCHES` - lista de switches com `ip`, `community` e `nome`.
- `CAPACIDADE_PADRAO_PORTA_MB` - capacidade padrão de porta em megabits.
- `INTERVALO_COLETA_SEGUNDOS` - intervalo entre leituras SNMP para cálculo de taxa.
- `ARQUIVO_RELATORIO` - nome do arquivo `.txt` de saída.

## Como executar

No PowerShell, navegue até a pasta `observabilidade_rede` e execute:

```powershell
python observabilidade_rede.py
```

## O que o script faz

1. Descobre ativos na rede usando `python-nmap`.
2. Identifica IP, hostname, MAC, fabricante e status.
3. Classifica dispositivos em: Impressoras, PCs/Notebooks, Celulares, Switches e Outros.
4. Consulta switches via SNMP para `ifDescr`, `ifOperStatus`, `ifSpeed`, `ifHighSpeed`, `ifHCInOctets`, `ifHCOutOctets`, e fallback para `ifInOctets`/`ifOutOctets`.
5. Calcula utilização de porta em Bps e porcentagem.
6. Classifica saúde de interfaces como CRÍTICO, ALTO FLUXO ou SAUDÁVEL.
7. Gera topologia heurística com base em descrição de porta e ativos conhecidos.
8. Exibe resultado no terminal e grava o relatório em `.txt`.

## Observações

- A inferência de topologia é aproximada e usa heurísticas quando não há CAM table/LLDP disponível.
- Se faltar qualquer informação, o script usa fallback elegante e não falha de forma fatal.
- O script está escrito em português e organizado por classes para facilitar manutenção.
