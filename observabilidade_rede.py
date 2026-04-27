"""
Sistema de Observabilidade e Inventário de Rede
Pronto para executar no Windows via PowerShell.
"""

from dataclasses import dataclass, field
from datetime import datetime
from time import sleep
from typing import Any, Dict, List, Optional

import pandas as pd

try:
    import nmap
except ImportError:  # pragma: no cover
    nmap = None  # type: ignore

from pysnmp.hlapi import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    getCmd,
    nextCmd,
)


class Configuracao:
    """
    Configurações principais do script.
    Adapte esses valores para sua rede local.
    """

    REDE_ALVO: str = "192.168.1.0/24"
    SWITCHES: List[Dict[str, str]] = [
        {"ip": "192.168.1.2", "community": "public", "nome": "Switch-Core"},
        {"ip": "192.168.1.3", "community": "public", "nome": "Switch-Andar-1"},
    ]
    CAPACIDADE_PADRAO_PORTA_MB: int = 1000
    INTERVALO_COLETA_SEGUNDOS: int = 15
    ARQUIVO_RELATORIO: str = "relatorio_observabilidade_rede.txt"
    TIMEOUT_SNMP: int = 2
    RETENTATIVAS_SNMP: int = 2
    PORTAS_CLASSIFICACAO: List[int] = [22, 80, 443, 161, 515, 631, 9100, 5900, 8080]
    VELOCIDADE_PADRAO_BPS: int = CAPACIDADE_PADRAO_PORTA_MB * 1_000_000


@dataclass
class AtivoRede:
    ip: str
    hostname: str
    mac: str
    vendor: str
    status: str
    portas_abertas: List[int] = field(default_factory=list)
    categoria: str = "Outros"

    def como_dict(self) -> Dict[str, Any]:
        return {
            "IP": self.ip,
            "Hostname": self.hostname or "Desconhecido",
            "MAC": self.mac or "Desconhecido",
            "Fabricante": self.vendor or "Desconhecido",
            "Status": self.status,
            "Portas abertas": ",".join(str(p) for p in self.portas_abertas) if self.portas_abertas else "Nenhuma",
            "Categoria": self.categoria,
        }


class ScannerRede:
    """
    Descobre hosts na rede local usando python-nmap.
    """

    def __init__(self, config: Configuracao):
        self.config = config
        self.scanner = None
        if nmap is None:
            self._log_erro("Biblioteca python-nmap não encontrada.")
        else:
            try:
                self.scanner = nmap.PortScanner()
            except Exception as exc:  # pragma: no cover
                self._log_erro(f"Erro ao iniciar o Nmap: {exc}")
                self.scanner = None

    @staticmethod
    def _log_info(texto: str) -> None:
        print(f"[INFO] {texto}")

    @staticmethod
    def _log_erro(texto: str) -> None:
        print(f"[ERRO] {texto}")

    @staticmethod
    def _log_aviso(texto: str) -> None:
        print(f"[AVISO] {texto}")

    def descobrir_ativos(self) -> List[AtivoRede]:
        ativos: List[AtivoRede] = []
        if self.scanner is None:
            self._log_aviso("Scanner Nmap indisponível, pulando descoberta ativa.")
            return ativos

        self._log_info(f"Iniciando descoberta na rede {self.config.REDE_ALVO}...")
        try:
            self.scanner.scan(self.config.REDE_ALVO, arguments="-sn -T4")
        except Exception as exc:
            self._log_erro(f"Falha no Nmap ao escanear a rede: {exc}")
            return ativos

        hosts = self.scanner.all_hosts()
        if not hosts:
            self._log_aviso("Nenhum host descoberto no escopo informado.")
            return ativos

        for host in hosts:
            try:
                ativo = self._processar_host(host)
                ativos.append(ativo)
            except Exception as exc:
                self._log_aviso(f"Falha ao interpretar host {host}: {exc}")

        return ativos

    def _processar_host(self, host: str) -> AtivoRede:
        info = self.scanner[host]
        status = info.get("status", {}).get("state", "desconhecido").title()
        hostname = "Desconhecido"
        if info.get("hostnames"):
            hostname = info["hostnames"][0].get("name", "Desconhecido")
        mac = "Desconhecido"
        vendor = "Desconhecido"
        addresses = info.get("addresses", {})

        if "mac" in addresses:
            mac = addresses.get("mac", "Desconhecido")
            vendor = info.get("vendor", {}).get(mac, "Desconhecido")

        if vendor == "Desconhecido":
            vendor = self._extrair_vendor_host(hostname)

        portas_abertas = self._escaneamento_companion(host)
        return AtivoRede(
            ip=host,
            hostname=hostname,
            mac=mac,
            vendor=vendor,
            status=status,
            portas_abertas=portas_abertas,
        )

    def _extrair_vendor_host(self, hostname: str) -> str:
        if hostname and "." in hostname:
            partes = hostname.split(".")[0].lower()
            if any(x in partes for x in ["printer", "hp", "epson", "canon"]):
                return "Impressora"
        return "Desconhecido"

    def _escaneamento_companion(self, host: str) -> List[int]:
        if self.scanner is None:
            return []

        portas_abertas: List[int] = []
        argumentos = f"-sS -Pn -T4 -p {','.join(str(p) for p in self.config.PORTAS_CLASSIFICACAO)}"
        self._log_info(f"Escaneando portas comuns em {host} para classificação...")
        try:
            resultado = self.scanner.scan(host, arguments=argumentos)
            tcp = resultado.get("scan", {}).get(host, {}).get("tcp", {})
            for porta, dados in tcp.items():
                if dados.get("state", "") == "open":
                    portas_abertas.append(int(porta))
        except Exception as exc:
            self._log_aviso(f"Falha no escaneamento de portas de {host}: {exc}")
        return portas_abertas

    def criar_dataframe_ativos(self, ativos: List[AtivoRede]) -> pd.DataFrame:
        linhas = [ativo.como_dict() for ativo in ativos]
        return pd.DataFrame(linhas)


class ClassificadorDispositivos:
    """
    Classifica ativos descobertos em categorias de rede.
    """

    IMPRESSORAS = ["hp", "brother", "epson", "lexmark", "xerox", "ricoh", "kyocera", "canon"]
    PCS = ["dell", "lenovo", "asus", "acer", "intel", "microsoft", "msft", "toshiba"]
    CELULARES = ["apple", "samsung", "xiaomi", "motorola", "huawei", "oppo", "oneplus"]
    SWITCHES = ["cisco", "aruba", "juniper", "hpe", "tp-link", "tplink", "d-link", "dlink", "ubiquiti", "mikrotik"]

    @staticmethod
    def classificar(ativo: AtivoRede) -> str:
        nome = ativo.hostname.lower() if ativo.hostname else ""
        vendor = ativo.vendor.lower() if ativo.vendor else ""
        portas = ativo.portas_abertas

        if any(k in vendor for k in ClassificadorDispositivos.IMPRESSORAS) or any(
            k in nome for k in ["printer", "impressora", "hp", "epson", "canon", "xerox"]
        ):
            return "Impressoras"

        if any(k in vendor for k in ClassificadorDispositivos.SWITCHES) or any(
            k in nome for k in ["switch", "router", "bridge", "ap", "acesspoint"]
        ):
            return "Switches"

        if any(k in vendor for k in ClassificadorDispositivos.CELULARES) or any(
            k in nome for k in ["iphone", "ipad", "android", "pixel", "galaxy"]
        ):
            return "Celulares"

        if any(k in vendor for k in ClassificadorDispositivos.PCS) or any(
            k in nome for k in ["pc", "notebook", "workstation", "desktop", "laptop"]
        ):
            return "PCs/Notebooks"

        if any(p in [515, 631, 9100] for p in portas):
            return "Impressoras"

        return "Outros"

    def aplicar_classificacao(self, ativos: List[AtivoRede]) -> None:
        for ativo in ativos:
            ativo.categoria = self.classificar(ativo)


class ClienteSNMP:
    """
    Cliente SNMP para consultar tabelas de switches.
    """

    INFOS_OIDS = {
        "ifDescr": "1.3.6.1.2.1.2.2.1.2",
        "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
        "ifSpeed": "1.3.6.1.2.1.2.2.1.5",
        "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
        "ifHCInOctets": "1.3.6.1.2.1.31.1.1.1.6",
        "ifHCOutOctets": "1.3.6.1.2.1.31.1.1.1.10",
        "ifInOctets": "1.3.6.1.2.1.2.2.1.10",
        "ifOutOctets": "1.3.6.1.2.1.2.2.1.16",
    }

    def __init__(self, config: Configuracao):
        self.config = config

    def _log_info(self, texto: str) -> None:
        print(f"[INFO] {texto}")

    def _log_aviso(self, texto: str) -> None:
        print(f"[AVISO] {texto}")

    def _walk(self, switch: Dict[str, str], oid: str) -> Dict[str, Any]:
        dados: Dict[str, Any] = {}
        alvo = UdpTransportTarget((switch["ip"], 161), timeout=self.config.TIMEOUT_SNMP, retries=self.config.RETENTATIVAS_SNMP)
        comando = nextCmd(
            SnmpEngine(),
            CommunityData(switch["community"], mpModel=0),
            alvo,
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
            lexicographicMode=False,
        )
        try:
            for erro_indicador, erro_status, erro_indice, var_binds in comando:
                if erro_indicador:
                    self._log_aviso(f"SNMP erro indicador para {switch['nome']}: {erro_indicador}")
                    break
                if erro_status:
                    self._log_aviso(f"SNMP erro status para {switch['nome']}: {erro_status.prettyPrint()}")
                    break
                for nome_objeto, valor in var_binds:
                    indice = str(nome_objeto).split('.')[-1]
                    if isinstance(valor, int):
                        dados[indice] = valor
                    elif str(valor).isdigit():
                        dados[indice] = int(str(valor))
                    else:
                        dados[indice] = str(valor)
        except Exception as exc:
            self._log_aviso(f"Falha SNMP ao caminhar OID {oid} em {switch['nome']}: {exc}")
        return dados

    def coletar_tabela_interfaces(self, switch: Dict[str, str]) -> List[Dict[str, Any]]:
        self._log_info(f"Coletando dados SNMP de {switch['nome']} ({switch['ip']})...")
        tabelas = {nome: self._walk(switch, oid) for nome, oid in self.INFOS_OIDS.items()}
        interfaces: List[Dict[str, Any]] = []

        indices = set()
        for tabela in tabelas.values():
            indices.update(tabela.keys())

        for indice in sorted(indices, key=lambda x: int(x)):
            interfaces.append(
                {
                    "switch": switch["nome"],
                    "ip_switch": switch["ip"],
                    "indice": indice,
                    "ifDescr": tabelas["ifDescr"].get(indice, "Sem descrição"),
                    "ifOperStatus": tabelas["ifOperStatus"].get(indice, "Desconhecido"),
                    "ifSpeed": tabelas["ifSpeed"].get(indice),
                    "ifHighSpeed": tabelas["ifHighSpeed"].get(indice),
                    "ifHCInOctets": tabelas["ifHCInOctets"].get(indice),
                    "ifHCOutOctets": tabelas["ifHCOutOctets"].get(indice),
                    "ifInOctets": tabelas["ifInOctets"].get(indice),
                    "ifOutOctets": tabelas["ifOutOctets"].get(indice),
                }
            )
        return interfaces

    @staticmethod
    def _oper_status_descricao(valor: Any) -> str:
        if str(valor) == "1":
            return "up"
        if str(valor) == "2":
            return "down"
        return "Desconhecido"

    def calcular_utilizacao(
        self, leitura1: List[Dict[str, Any]], leitura2: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        resultados: List[Dict[str, Any]] = []
        mapa2 = {item["indice"]: item for item in leitura2}
        for item1 in leitura1:
            indice = item1["indice"]
            item2 = mapa2.get(indice, {})
            if not item2:
                continue

            if_descr = item1.get("ifDescr", "Sem descrição")
            if_oper_status = self._oper_status_descricao(item1.get("ifOperStatus", "Desconhecido"))
            velocidade_bps = self._definir_capacidade(item1)

            in1 = self._get_counter(item1, "ifHCInOctets", "ifInOctets")
            in2 = self._get_counter(item2, "ifHCInOctets", "ifInOctets")
            out1 = self._get_counter(item1, "ifHCOutOctets", "ifOutOctets")
            out2 = self._get_counter(item2, "ifHCOutOctets", "ifOutOctets")

            delta_in = max(0, in2 - in1) if in1 is not None and in2 is not None else 0
            delta_out = max(0, out2 - out1) if out1 is not None and out2 is not None else 0

            bps_in = (delta_in * 8) / self.config.INTERVALO_COLETA_SEGUNDOS
            bps_out = (delta_out * 8) / self.config.INTERVALO_COLETA_SEGUNDOS

            uso_in = min(100.0, (bps_in / velocidade_bps * 100.0) if velocidade_bps else 0.0)
            uso_out = min(100.0, (bps_out / velocidade_bps * 100.0) if velocidade_bps else 0.0)
            maior_uso = max(uso_in, uso_out)

            categoria = "SAUDÁVEL"
            if maior_uso > 80:
                categoria = "CRÍTICO"
            elif maior_uso > 50:
                categoria = "ALTO FLUXO"

            resultados.append(
                {
                    "Switch": item1["switch"],
                    "Porta": if_descr,
                    "Status": if_oper_status,
                    "Capacidade (bps)": velocidade_bps,
                    "Uso In (bps)": int(bps_in),
                    "Uso Out (bps)": int(bps_out),
                    "Uso In (%)": round(uso_in, 2),
                    "Uso Out (%)": round(uso_out, 2),
                    "Maior Uso (%)": round(maior_uso, 2),
                    "Classificacao": categoria,
                    "Observacao": self._criar_observacao(item1),
                }
            )
        return resultados

    def _get_counter(self, item: Dict[str, Any], *chaves: str) -> Optional[int]:
        for chave in chaves:
            valor = item.get(chave)
            if isinstance(valor, int):
                return valor
            if isinstance(valor, str) and valor.isdigit():
                return int(valor)
        return None

    def _definir_capacidade(self, item: Dict[str, Any]) -> int:
        high_speed = self._get_counter(item, "ifHighSpeed")
        if_speed = self._get_counter(item, "ifSpeed")
        if high_speed and high_speed > 0:
            return high_speed * 1_000_000
        if if_speed and if_speed > 0:
            return if_speed
        return self.config.VELOCIDADE_PADRAO_BPS

    @staticmethod
    def _criar_observacao(item: Dict[str, Any]) -> str:
        if_descr = item.get("ifDescr", "")
        if if_descr and "vlan" in if_descr.lower():
            return "Interface de VLAN ou trunk"
        return "Sem observação específica"


class GeradorTopologia:
    """
    Gera uma topologia textual baseada em dados SNMP e heurísticas.
    """

    @staticmethod
    def inferir_dispositivo(
        descricao: str, ativos: List[AtivoRede], switch_nome: str
    ) -> str:
        descricao_lower = descricao.lower()
        if "uplink" in descricao_lower or "trunk" in descricao_lower or "core" in descricao_lower:
            return "Link de tronco / uplink"
        if "ap" in descricao_lower or "wireless" in descricao_lower:
            return "Acesso wireless / ponto de acesso"

        for ativo in ativos:
            if ativo.hostname and ativo.hostname.lower() in descricao_lower:
                return f"{ativo.hostname} ({ativo.ip})"
            if ativo.vendor and ativo.vendor.lower() in descricao_lower:
                return f"{ativo.vendor} ({ativo.ip})"
            if ativo.mac != "Desconhecido" and ativo.mac.lower().replace(":", "") in descricao_lower.replace(":", ""):
                return f"{ativo.hostname} ({ativo.mac})"

        if any(key in descricao_lower for key in ["printer", "impressora", "hp", "epson", "canon", "xerox"]):
            return "Impressora possível"
        if any(key in descricao_lower for key in ["phone", "iphone", "android", "ipad", "samsung"]):
            return "Dispositivo móvel possível"

        return "Não inferido automaticamente"

    def gerar_topologia(self, interfaces: pd.DataFrame, ativos: List[AtivoRede]) -> pd.DataFrame:
        linhas: List[Dict[str, Any]] = []
        for _, linha in interfaces.iterrows():
            descricao = str(linha.get("Porta", "Sem descrição"))
            dispositivo = self.inferir_dispositivo(descricao, ativos, str(linha.get("Switch", "")))
            linhas.append(
                {
                    "Switch": linha["Switch"],
                    "Porta": descricao,
                    "Status": linha["Status"],
                    "Classificacao": linha["Classificacao"],
                    "Dispositivo conectado": dispositivo,
                    "Observacao": linha.get("Observacao", ""),
                }
            )
        return pd.DataFrame(linhas)


class GeradorRelatorio:
    """
    Compoe o relatório final e salva em arquivo.
    """

    def __init__(self, config: Configuracao):
        self.config = config

    def salvar_relatorio(self, conteudo: str) -> None:
        try:
            with open(self.config.ARQUIVO_RELATORIO, "w", encoding="utf-8") as arquivo:
                arquivo.write(conteudo)
            print(f"[OK] Relatório salvo em {self.config.ARQUIVO_RELATORIO}")
        except Exception as exc:
            print(f"[ERRO] Falha ao gravar arquivo {self.config.ARQUIVO_RELATORIO}: {exc}")

    def criar_texto(
        self,
        ativos_df: pd.DataFrame,
        interfaces_df: pd.DataFrame,
        topologia_df: pd.DataFrame,
        resumo_saude: pd.DataFrame,
        gargalos: pd.DataFrame,
    ) -> str:
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        inventario_totais = ativos_df["Categoria"].value_counts().to_dict()

        texto = [
            "RELATÓRIO DE OBSERVABILIDADE E INVENTÁRIO DE REDE",
            f"Data/Hora: {agora}",
            "=" * 80,
            "",
            "INVENTÁRIO GERAL",
            "-" * 80,
            f"Rede alvo: {self.config.REDE_ALVO}",
            f"Switches monitorados: {len(self.config.SWITCHES)}",
            "",
            "Totais por tipo:",
        ]

        for categoria in ["Impressoras", "PCs/Notebooks", "Celulares", "Switches", "Outros"]:
            texto.append(f"- {categoria}: {inventario_totais.get(categoria, 0)}")

        texto += [
            "",
            "INVENTÁRIO DE ATIVOS",
            "-" * 80,
            ativos_df.to_string(index=False),
            "",
            "TOPOLOGIA ESTIMADA",
            "-" * 80,
            topologia_df.to_string(index=False),
            "",
            "ANÁLISE DE SAÚDE DE INTERFACES",
            "-" * 80,
            resumo_saude.to_string(index=False),
            "",
            "GARGALOS E PORTAS CRÍTICAS",
            "-" * 80,
            gargalos.to_string(index=False) if not gargalos.empty else "Nenhum gargalo identificado.",
            "",
            "ESTATÍSTICAS POR SWITCH",
            "-" * 80,
        ]

        for switch in interfaces_df["Switch"].unique():
            subset = interfaces_df[interfaces_df["Switch"] == switch]
            texto.append(
                f"- {switch}: {len(subset)} portas monitoradas | Críticas: {len(subset[subset['Classificacao'] == 'CRÍTICO'])} | Alto fluxo: {len(subset[subset['Classificacao'] == 'ALTO FLUXO'])}"
            )

        texto += [
            "",
            "OBSERVAÇÕES DE LIMITAÇÕES",
            "-" * 80,
            "1. A inferência de dispositivo conectado usa apenas heurísticas de descrição de interface, hostname e vendor.",
            "2. Sem CAM table, LLDP ou BRIDGE-MIB ativos, o vínculo porta -> dispositivo é aproximado.",
            "3. Caso o switch não retorne ifHC counters, o script faz fallback para ifInOctets/ifOutOctets.",
            "4. Se houver informações ausentes, o relatório marca como 'Desconhecido' ou 'Não inferido automaticamente'.",
            "",
        ]

        return "\n".join(texto)

    def exibir_terminal(self, conteudo: str) -> None:
        print(conteudo)


class SistemaObservabilidade:
    """
    Orquestra o fluxo de descoberta, classificação, SNMP, análise e relatório.
    """

    def __init__(self, config: Configuracao):
        self.config = config
        self.scanner = ScannerRede(config)
        self.classificador = ClassificadorDispositivos()
        self.snmp = ClienteSNMP(config)
        self.topologia = GeradorTopologia()
        self.relatorio = GeradorRelatorio(config)

    def executar(self) -> None:
        ativos = self.scanner.descobrir_ativos()
        self.classificador.aplicar_classificacao(ativos)
        ativos_df = self.scanner.criar_dataframe_ativos(ativos)

        todas_interfaces: List[Dict[str, Any]] = []
        for switch in self.config.SWITCHES:
            leitura1 = self.snmp.coletar_tabela_interfaces(switch)
            sleep(self.config.INTERVALO_COLETA_SEGUNDOS)
            leitura2 = self.snmp.coletar_tabela_interfaces(switch)
            todas_interfaces += self.snmp.calcular_utilizacao(leitura1, leitura2)

        if not todas_interfaces:
            print("[AVISO] Nenhum dado SNMP coletado. Verifique conectividade e credenciais dos switches.")

        interfaces_df = pd.DataFrame(todas_interfaces)
        if interfaces_df.empty:
            interfaces_df = pd.DataFrame(
                columns=[
                    "Switch",
                    "Porta",
                    "Status",
                    "Capacidade (bps)",
                    "Uso In (bps)",
                    "Uso Out (bps)",
                    "Uso In (%)",
                    "Uso Out (%)",
                    "Maior Uso (%)",
                    "Classificacao",
                    "Observacao",
                ]
            )

        topologia_df = self.topologia.gerar_topologia(interfaces_df, ativos)

        resumo_saude = interfaces_df[
            ["Switch", "Porta", "Status", "Maior Uso (%)", "Classificacao"]
        ].copy()
        gargalos = interfaces_df[interfaces_df["Classificacao"].isin(["CRÍTICO", "ALTO FLUXO"])].copy()

        texto_relatorio = self.relatorio.criar_texto(
            ativos_df=ativos_df,
            interfaces_df=interfaces_df,
            topologia_df=topologia_df,
            resumo_saude=resumo_saude,
            gargalos=gargalos,
        )
        self.relatorio.exibir_terminal(texto_relatorio)
        self.relatorio.salvar_relatorio(texto_relatorio)


def main() -> None:
    config = Configuracao()
    sistema = SistemaObservabilidade(config)
    sistema.executar()


if __name__ == "__main__":
    main()
