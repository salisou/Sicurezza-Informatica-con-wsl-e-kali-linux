import ipaddress
import json
import shutil
import socket
from pathlib import Path

from .finding import Finding
from .listener import Listener
from .platform_inspector import PlatformInspector


class LinuxInspector(PlatformInspector):
    @staticmethod
    def _decode_proc_address(value: str, ipv6: bool) -> str:
        expected_length = 32 if ipv6 else 8
        if len(value) != expected_length:
            raise ValueError("Invalid address length in proc table")
        raw = bytes.fromhex(value)
        if ipv6:
            raw = b"".join(
                raw[index : index + 4][::-1] for index in range(0, 16, 4)
            )
            return socket.inet_ntop(socket.AF_INET6, raw)
        return socket.inet_ntop(socket.AF_INET, raw[::-1])

    @classmethod
    def read_listeners(cls, proc_root: Path = Path("/proc")) -> list[Listener] | None:
        listeners: list[Listener] = []
        found_table = False
        for filename, ipv6 in (("net/tcp", False), ("net/tcp6", True)):
            try:
                lines = (
                    (proc_root / filename)
                    .read_text(encoding="ascii")
                    .splitlines()[1:]
                )
            except OSError:
                continue
            found_table = True
            for line in lines:
                columns = line.split()
                if len(columns) < 4:
                    return None
                if columns[3] != "0A":
                    continue
                try:
                    address_hex, port_hex = columns[1].split(":")
                    if len(port_hex) != 4:
                        return None
                    address = cls._decode_proc_address(address_hex, ipv6)
                    port = int(port_hex, 16)
                except (IndexError, ValueError):
                    return None
                listeners.append({"address": address, "port": port})
        return listeners if found_table else None

    def get_listeners(self) -> list[Listener] | None:
        return self.read_listeners()

    def check_firewall(self) -> Finding:
        ufw = shutil.which("ufw")
        if ufw:
            output = self.commands.run([ufw, "status"])
            if output:
                normalized_output = output.lower()
                if "status: active" in normalized_output:
                    return Finding("firewall", "ok", "UFW risulta attivo.")
                if "status: inactive" in normalized_output:
                    return Finding(
                        "firewall",
                        "warning",
                        "UFW risulta inattivo.",
                        recommendation="Se previsto dalla tua distribuzione, configura e attiva un firewall.",
                    )

        firewalld = shutil.which("firewall-cmd")
        if firewalld:
            output = self.commands.run([firewalld, "--state"])
            if output == "running":
                return Finding("firewall", "ok", "firewalld risulta attivo.")
            if output == "not running":
                return Finding(
                    "firewall",
                    "warning",
                    "firewalld risulta inattivo.",
                    recommendation="Se previsto dalla tua distribuzione, configura e attiva un firewall.",
                )

        nft = shutil.which("nft")
        if nft:
            output = self.commands.run([nft, "list", "ruleset"])
            if output is not None:
                if output:
                    return Finding(
                        "firewall",
                        "info",
                        "Sono presenti regole nftables; l'effettiva protezione non è verificata.",
                        ["La presenza di regole non garantisce che il traffico non autorizzato sia bloccato."],
                    )
                return Finding(
                    "firewall",
                    "info",
                    "Il ruleset nftables risulta vuoto; altri firewall potrebbero comunque essere attivi.",
                    recommendation="Verifica la configurazione firewall prevista dalla tua distribuzione.",
                )

        return super().check_firewall()

    def check_antivirus(self) -> Finding:
        if shutil.which("clamd") or shutil.which("clamscan"):
            return Finding(
                "antivirus",
                "info",
                "Rilevata un'installazione di ClamAV; lo stato della protezione attiva non è verificato.",
                recommendation="Verifica che ClamAV sia aggiornato e che il servizio di scansione sia configurato.",
            )
        return Finding(
            "antivirus",
            "unknown",
            "Non è stato rilevato ClamAV; questo non determina se il sistema è protetto.",
            recommendation="Verifica le misure di sicurezza raccomandate dalla tua distribuzione.",
        )

    def check_wifi(self) -> Finding:
        nmcli = shutil.which("nmcli")
        if not nmcli:
            return self._unsupported("wifi_security", "Wi-Fi (NetworkManager non trovato)")

        output = self.commands.run(
            [
                nmcli,
                "--terse",
                "--escape",
                "yes",
                "--fields",
                "DEVICE,TYPE,STATE,CONNECTION",
                "device",
                "status",
            ]
        )
        if output is None:
            return self._unsupported("wifi_security", "Wi-Fi")

        active_device = None
        active_connection = None
        for line in output.splitlines():
            fields = line.split(":", 3)
            if (
                len(fields) == 4
                and fields[1] == "wifi"
                and fields[2] == "connected"
            ):
                active_device = fields[0]
                active_connection = fields[3].replace(r"\:", ":")
                break
        if not active_device or not active_connection:
            return Finding(
                "wifi_security",
                "info",
                "Nessuna connessione Wi-Fi attiva rilevata tramite NetworkManager.",
            )

        ssid = self.commands.run(
            [
                nmcli,
                "--get-values",
                "802-11-wireless.ssid",
                "connection",
                "show",
                "id",
                active_connection,
            ]
        )
        key_management = self.commands.run(
            [
                nmcli,
                "--get-values",
                "802-11-wireless-security.key-mgmt",
                "connection",
                "show",
                "id",
                active_connection,
            ]
        )
        if ssid is None or key_management is None:
            return self._unsupported("wifi_security", "sicurezza Wi-Fi")

        key_management = key_management.strip().casefold()
        security_names = {
            "sae": "WPA3-Personal",
            "wpa-psk": "WPA-Personal",
            "wpa-eap": "WPA-Enterprise",
            "wpa-eap-suite-b-192": "WPA3-Enterprise",
            "owe": "OWE",
            "none": "Rete aperta",
        }
        security = security_names.get(
            key_management,
            "Rete aperta" if not key_management else "non verificata",
        )

        network = self.commands.run(
            [
                nmcli,
                "--terse",
                "--fields",
                "IP4.GATEWAY,IP4.DNS,IP6.GATEWAY,IP6.DNS",
                "device",
                "show",
                active_device,
            ]
        )
        gateways = []
        resolvers = []
        if network:
            for line in network.splitlines():
                key, separator, value = line.partition(":")
                value = value.strip()
                if not separator or not value or value == "--":
                    continue
                if key.endswith(".GATEWAY"):
                    gateways.append(value)
                elif ".DNS" in key:
                    resolvers.append(value)

        details = []
        if ssid:
            details.append(f"SSID: {ssid}")
        details.append(f"Protezione: {security}")
        if gateways:
            details.append("Gateway: " + ", ".join(dict.fromkeys(gateways)))
        if resolvers:
            details.append("DNS: " + ", ".join(dict.fromkeys(resolvers)))

        if key_management in {"", "none"}:
            return Finding(
                "wifi_security",
                "warning",
                "La rete Wi-Fi attiva risulta aperta, senza autenticazione.",
                details,
                "Configura il punto di accesso con WPA2-AES o WPA3 e una password robusta.",
            )
        if security == "non verificata":
            return Finding(
                "wifi_security",
                "unknown",
                "La rete è connessa, ma il metodo di protezione non è riconosciuto.",
                details,
                "Verifica il protocollo di sicurezza nelle impostazioni del router.",
            )
        return Finding(
            "wifi_security",
            "info",
            "Connessione Wi-Fi e metodo di protezione rilevati localmente.",
            details,
        )

    @staticmethod
    def _inspect_block_devices(nodes: list[dict], encrypted_parent: bool = False) -> tuple[bool, bool, bool]:
        root_seen = False
        root_encrypted = False
        encrypted_device_seen = False
        for node in nodes:
            if not isinstance(node, dict):
                continue
            encrypted = (
                encrypted_parent
                or node.get("type") == "crypt"
                or node.get("fstype") == "crypto_LUKS"
            )
            encrypted_device_seen = encrypted_device_seen or encrypted
            mountpoints = node.get("mountpoints") or [node.get("mountpoint")]
            if "/" in mountpoints:
                root_seen = True
                root_encrypted = root_encrypted or encrypted
            children = node.get("children")
            if isinstance(children, list):
                child_root, child_encrypted, child_device = (
                    LinuxInspector._inspect_block_devices(children, encrypted)
                )
                root_seen = root_seen or child_root
                root_encrypted = root_encrypted or child_encrypted
                encrypted_device_seen = encrypted_device_seen or child_device
        return root_seen, root_encrypted, encrypted_device_seen

    def check_disk_encryption(self) -> Finding:
        lsblk = shutil.which("lsblk")
        if not lsblk:
            return self._unsupported("disk_encryption", "cifratura del disco")
        output = self.commands.run(
            [lsblk, "--json", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINTS"]
        )
        if output is None:
            return self._unsupported("disk_encryption", "cifratura del disco")
        try:
            devices = json.loads(output).get("blockdevices")
            if not isinstance(devices, list):
                raise ValueError("Block device list missing")
        except (json.JSONDecodeError, ValueError, AttributeError):
            return Finding(
                "disk_encryption",
                "unknown",
                "Informazioni sui dispositivi a blocchi non leggibili.",
            )

        root_seen, root_encrypted, encrypted_device_seen = (
            self._inspect_block_devices(devices)
        )
        if root_seen and root_encrypted:
            return Finding(
                "disk_encryption",
                "ok",
                "La partizione di root risulta su un dispositivo cifrato LUKS/device-mapper.",
            )
        if encrypted_device_seen:
            return Finding(
                "disk_encryption",
                "info",
                "Rilevato almeno un dispositivo cifrato; la copertura della partizione di root non è confermata.",
                recommendation="Verifica quali volumi contengono i dati personali.",
            )
        return Finding(
            "disk_encryption",
            "unknown",
            "Cifratura LUKS non rilevata; altri metodi di cifratura potrebbero non essere riconosciuti.",
            recommendation="Verifica manualmente se il disco e i volumi con dati personali sono cifrati.",
        )

    def check_automatic_updates(self) -> Finding:
        systemctl = shutil.which("systemctl")
        if not systemctl:
            return self._unsupported("automatic_updates", "aggiornamenti automatici")
        output = self.commands.run(
            [
                systemctl,
                "list-unit-files",
                "unattended-upgrades.service",
                "dnf-automatic.timer",
                "--no-legend",
            ]
        )
        if output is None:
            return self._unsupported("automatic_updates", "aggiornamenti automatici")

        unit_states = {}
        supported_units = {
            "unattended-upgrades.service",
            "dnf-automatic.timer",
        }
        for line in output.splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] in supported_units:
                unit_states[fields[0]] = fields[1]
        enabled_units = [
            unit for unit, state in unit_states.items()
            if state in {"enabled", "enabled-runtime"}
        ]
        if enabled_units:
            return Finding(
                "automatic_updates",
                "ok",
                "Rilevato un servizio comune per gli aggiornamenti automatici abilitato.",
                enabled_units,
                "Controlla regolarmente che gli aggiornamenti di sicurezza vengano applicati.",
            )
        if unit_states:
            return Finding(
                "automatic_updates",
                "info",
                "I servizi comuni per gli aggiornamenti automatici non risultano abilitati.",
                [f"{unit}: {state}" for unit, state in unit_states.items()],
                "Verifica la politica di aggiornamento prevista dalla tua distribuzione.",
            )
        return Finding(
            "automatic_updates",
            "unknown",
            "Non è stato possibile verificare il servizio di aggiornamento della distribuzione.",
        )

    @staticmethod
    def _read_resolvers(path: Path = Path("/etc/resolv.conf")) -> list[str] | None:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return None
        resolvers = []
        for line in lines:
            fields = line.split("#", 1)[0].split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                try:
                    address = str(ipaddress.ip_address(fields[1]))
                except ValueError:
                    continue
                if address not in resolvers:
                    resolvers.append(address)
        return resolvers

    def check_dns_configuration(self) -> Finding:
        resolvers = self._read_resolvers()
        if resolvers is None:
            return self._unsupported("dns_configuration", "configurazione DNS")
        if not resolvers:
            return Finding(
                "dns_configuration",
                "unknown",
                "Nessun resolver DNS valido trovato in /etc/resolv.conf.",
            )
        return Finding(
            "dns_configuration",
            "info",
            "Resolver DNS locali rilevati; la cifratura delle richieste DNS non è determinata.",
            [f"Resolver: {address}" for address in resolvers],
        )

    def check_secure_boot(self) -> Finding:
        mokutil = shutil.which("mokutil")
        if not mokutil:
            return self._unsupported("secure_boot", "Secure Boot")
        output = self.commands.run([mokutil, "--sb-state"])
        if output is None:
            return self._unsupported("secure_boot", "Secure Boot")
        normalized = output.casefold()
        if "secureboot enabled" in normalized or "secure boot enabled" in normalized:
            return Finding(
                "secure_boot",
                "ok",
                "Secure Boot risulta abilitato secondo mokutil.",
            )
        if "secureboot disabled" in normalized or "secure boot disabled" in normalized:
            return Finding(
                "secure_boot",
                "warning",
                "Secure Boot risulta disabilitato secondo mokutil.",
                recommendation="Verifica se il firmware e la configurazione del sistema supportano Secure Boot.",
            )
        return Finding(
            "secure_boot",
            "unknown",
            "Lo stato di Secure Boot non è riconosciuto o non è supportato dal firmware.",
            [output],
        )

    def check_remote_access(self) -> Finding:
        systemctl = shutil.which("systemctl")
        if not systemctl:
            return self._unsupported("remote_access", "accesso SSH remoto")
        service_states = []
        for service in ("ssh.service", "sshd.service"):
            output = self.commands.run(
                [
                    systemctl,
                    "show",
                    service,
                    "--property=LoadState,ActiveState",
                    "--value",
                ]
            )
            if output is None:
                continue
            fields = output.splitlines()
            if len(fields) >= 2 and fields[0] == "loaded":
                service_states.append((service, fields[1]))

        active_services = [
            service for service, state in service_states if state == "active"
        ]
        if active_services:
            return Finding(
                "remote_access",
                "info",
                "Un servizio SSH risulta attivo localmente; non sono stati esaminati accessi o client.",
                active_services,
                "Consenti SSH solo quando necessario e verifica l'autenticazione e le regole del firewall.",
            )
        if service_states:
            return Finding(
                "remote_access",
                "ok",
                "I servizi SSH rilevati non risultano attivi.",
                [f"{service}: {state}" for service, state in service_states],
            )
        return Finding(
            "remote_access",
            "unknown",
            "Stato dei servizi SSH non verificabile tramite systemd.",
        )
