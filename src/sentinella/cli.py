import argparse
import json
import os
import sys
import threading
from collections.abc import Callable
from typing import Literal, TypeVar

from .domain_intelligence import DomainIntelligence
from .ip_intelligence import IPIntelligence
from .report_writer import ReportWriter
from .sentinella import CheckName, Sentinella

T = TypeVar("T")


def _run_with_spinner(label: str, action: Callable[[], T]) -> T:
    if not sys.stderr.isatty():
        return action()

    frames = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
    color_enabled = "NO_COLOR" not in os.environ
    stopped = threading.Event()

    def render_frame(frame: str) -> None:
        spinner = f"\033[36m{frame}\033[0m" if color_enabled else frame
        print(f"\r{spinner} {label}", end="", file=sys.stderr, flush=True)

    def animate() -> None:
        frame_index = 1
        while not stopped.wait(0.08):
            render_frame(frames[frame_index % len(frames)])
            frame_index += 1

    render_frame(frames[0])
    animation = threading.Thread(target=animate, daemon=True)
    animation.start()
    try:
        return action()
    finally:
        stopped.set()
        animation.join()
        print("\r\033[K", end="", file=sys.stderr, flush=True)


def interactive_menu(
    scanner: Sentinella | None = None,
    input_fn: Callable[[str], str] | None = None,
    ip_intelligence: IPIntelligence | None = None,
    domain_intelligence: DomainIntelligence | None = None,
    report_writer: ReportWriter | None = None,
) -> int:
    scanner = scanner if scanner is not None else Sentinella()
    read_input = input_fn if input_fn is not None else input
    color_enabled = sys.stdout.isatty() and "NO_COLOR" not in os.environ

    def paint(text: str, color: str) -> str:
        if not color_enabled:
            return text
        return f"\033[{color}m{text}\033[0m"

    while True:
        print()
        for line in (
            "╭──────────────────────────────────────────────────────────╮",
            "│  SENTINELLA  //  MATRIX SECURITY CONSOLE                  │",
            "├──────────────────────────────────────────────────────────┤",
            "│  Scegli un controllo da eseguire:                         │",
            "│                                                          │",
            "│  [1] Analisi completa                                    │",
            "│  [2] Stato del firewall                                  │",
            "│  [3] Protezione antivirus                                │",
            "│  [4] Porte TCP in ascolto                                │",
            "│  [5] Analizza IP pubblico                                │",
            "│  [6] Il mio IP / un altro IP                             │",
            "│  [7] Analizza dominio                                    │",
            "│  [8] Sicurezza Wi-Fi (rete attiva)                       │",
            "│  [9] Cifratura del disco                                 │",
            "│  [10] Aggiornamenti automatici                           │",
            "│  [11] Resolver DNS                                       │",
            "│  [12] Secure Boot                                        │",
            "│  [13] Servizio SSH / accesso remoto                      │",
            "│  [0] Esci                                                │",
            "╰──────────────────────────────────────────────────────────╯",
        ):
            print(paint(line, "38;5;46"))

        try:
            choice = read_input(
                paint("  Seleziona un'opzione [0-13]: ", "1;32")
            ).strip()
        except EOFError:
            print("\nInput terminato. Chiusura di Sentinella.")
            return 0

        if choice == "0":
            print(paint("Sentinella chiusa.", "32"))
            return 0

        if choice == "1":
            report = _run_with_spinner(
                "Analisi locale in corso...",
                scanner.run_audit,
            )
            print("\n" + Sentinella.format_report(report))
        elif choice in {
            "2", "3", "4", "8", "9", "10", "11", "12", "13"
        }:
            check_name: CheckName = {
                "2": "firewall",
                "3": "antivirus",
                "4": "listening_ports",
                "8": "wifi_security",
                "9": "disk_encryption",
                "10": "automatic_updates",
                "11": "dns_configuration",
                "12": "secure_boot",
                "13": "remote_access",
            }[choice]
            finding = _run_with_spinner(
                f"Controllo {check_name.replace('_', ' ')}...",
                lambda: scanner.run_check(check_name),
            )
            report = {
                "tool": "Sentinella",
                "system": f"{scanner.system} {scanner.release}",
                "findings": [
                    {
                        "check": finding.check,
                        "status": finding.status,
                        "summary": finding.summary,
                        "details": finding.details,
                        "recommendation": finding.recommendation,
                    }
                ],
            }
            print("\n" + Sentinella.format_report(report))
        elif choice in {"5", "6"}:
            address = None
            if choice == "5":
                try:
                    address = IPIntelligence.normalize_public_ip(
                        read_input("Inserisci un IP pubblico da consultare: ")
                    )
                except EOFError:
                    print("\nInput terminato. Chiusura di Sentinella.")
                    return 0
                except ValueError as error:
                    print(paint(str(error), "33"))
                    continue
            else:
                try:
                    target_choice = read_input(
                        "  [1] Il mio IP pubblico  [2] Un altro IP  [0] Annulla: "
                    ).strip()
                except EOFError:
                    print("\nInput terminato. Chiusura di Sentinella.")
                    return 0
                if target_choice == "0":
                    print("Lookup annullato.")
                    continue
                if target_choice == "2":
                    try:
                        address = IPIntelligence.normalize_public_ip(
                            read_input("Inserisci l'IP pubblico da consultare: ")
                        )
                    except EOFError:
                        print("\nInput terminato. Chiusura di Sentinella.")
                        return 0
                    except ValueError as error:
                        print(paint(str(error), "33"))
                        continue
                elif target_choice != "1":
                    print(paint("Scelta non valida. Seleziona 0, 1 o 2.", "33"))
                    continue

            if address is None:
                consent_prompt = (
                    "La richiesta a ipinfo.io comunicherà il tuo IP pubblico per "
                    "restituirne i metadati. Continuare? [s/N]: "
                )
            else:
                consent_prompt = (
                    "L'indirizzo sarà inviato via HTTPS a ipinfo.io per dati di rete "
                    "e localizzazione approssimativa. Continuare? [s/N]: "
                )

            try:
                consent = read_input(paint(consent_prompt, "1;33")).strip().casefold()
            except EOFError:
                print("\nInput terminato. Chiusura di Sentinella.")
                return 0
            if consent not in {"s", "si", "sì", "y", "yes"}:
                print("Lookup annullato; nessun dato è stato inviato.")
                continue

            service = (
                ip_intelligence
                if ip_intelligence is not None
                else IPIntelligence()
            )
            try:
                result = _run_with_spinner(
                    "Consultazione IPinfo via HTTPS...",
                    lambda: (
                        service.lookup(address)
                        if address is not None
                        else service.lookup_my_public_ip()
                    ),
                )
            except (OSError, ValueError) as error:
                print(paint(f"Lookup IP non riuscito: {error}", "31"))
                continue
            print("\n" + service.format_report(result))
            if not _offer_report_save(
                "ip",
                str(result.get("ip", address or "public-ip")),
                IPIntelligence.report_data(result),
                read_input,
                paint,
                report_writer,
            ):
                return 0
        elif choice == "7":
            try:
                domain = DomainIntelligence.normalize_domain(
                    read_input("Inserisci il dominio da analizzare: ")
                )
            except EOFError:
                print("\nInput terminato. Chiusura di Sentinella.")
                return 0
            except ValueError as error:
                print(paint(str(error), "33"))
                continue

            try:
                consent = read_input(
                    paint(
                        "Il dominio verrà cercato tramite il DNS configurato nel sistema. "
                        "Continuare? [s/N]: ",
                        "1;33",
                    )
                ).strip().casefold()
            except EOFError:
                print("\nInput terminato. Chiusura di Sentinella.")
                return 0
            if consent not in {"s", "si", "sì", "y", "yes"}:
                print("Analisi annullata; nessuna richiesta DNS è stata inviata.")
                continue

            service = (
                domain_intelligence
                if domain_intelligence is not None
                else DomainIntelligence()
            )
            try:
                result = _run_with_spinner(
                    "Risoluzione DNS in corso...",
                    lambda: service.lookup(domain),
                )
            except (OSError, ValueError) as error:
                print(paint(f"Analisi dominio non riuscita: {error}", "31"))
                continue
            print("\n" + service.format_report(result))
            if not _offer_report_save(
                "domain",
                domain,
                result,
                read_input,
                paint,
                report_writer,
            ):
                return 0
        else:
            print(paint("Opzione non valida. Scegli un numero da 0 a 13.", "33"))
            continue

        try:
            read_input("\nPremi Invio per tornare al menu...")
        except EOFError:
            print("\nInput terminato. Chiusura di Sentinella.")
            return 0


def _offer_report_save(
    report_type: Literal["ip", "domain"],
    identifier: str,
    data: dict,
    read_input: Callable[[str], str],
    paint: Callable[[str, str], str],
    report_writer: ReportWriter | None,
) -> bool:
    try:
        answer = read_input(
            paint("Vuoi salvare un report JSON locale? [s/N]: ", "1;33")
        ).strip().casefold()
    except EOFError:
        print("\nInput terminato. Chiusura di Sentinella.")
        return False
    if answer not in {"s", "si", "sì", "y", "yes"}:
        print("Report non salvato.")
        return True

    writer = report_writer if report_writer is not None else ReportWriter()
    try:
        path = writer.save(report_type, identifier, data)
    except OSError as error:
        print(paint(f"Salvataggio report non riuscito: {error}", "31"))
        return True
    print(paint(f"Report salvato: {path}", "32"))
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Controlli locali in sola lettura; i lookup IP e dominio richiedono "
            "consenso esplicito."
        )
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="stampa il rapporto in formato JSON",
    )
    args = parser.parse_args(argv)
    if not args.json and sys.stdin.isatty() and sys.stdout.isatty():
        return interactive_menu()

    report = Sentinella().run_audit()
    print(
        json.dumps(report, ensure_ascii=False, indent=2)
        if args.json
        else Sentinella.format_report(report)
    )
    return 0
