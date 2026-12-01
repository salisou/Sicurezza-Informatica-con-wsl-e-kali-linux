# Sentinella su Kali Linux con WSL2

Questa guida installa e avvia Sentinella dentro Kali Linux eseguito tramite Windows Subsystem for Linux 2 (WSL2). I comandi sono pensati per una macchina di laboratorio autorizzata.

## 1. Verificare WSL da Windows

Apri PowerShell. Questi comandi sono di sola lettura:

```powershell
wsl --status
wsl --list --verbose
```

- `wsl --status`: mostra configurazione e versione predefinita di WSL.
- `wsl --list --verbose`: elenca le distribuzioni installate e indica se ciascuna usa WSL 1 o WSL 2.
- Verifica che `kali-linux` sia presente e che la colonna VERSION riporti 2.

Per avviare Kali:

```powershell
wsl -d kali-linux
```

Il nome deve corrispondere esattamente a quello mostrato da `wsl --list --verbose`.

## 2. Verificare la distribuzione Kali

Dentro il terminale Kali:

```bash
cat /etc/os-release
uname -a
python3 --version
command -v python3
```

- `cat /etc/os-release`: identifica distribuzione e versione.
- `uname -a`: mostra kernel e architettura. In WSL2 il kernel contiene normalmente un riferimento a Microsoft/WSL.
- `python3 --version`: verifica la versione Python.
- `command -v python3`: mostra il percorso dell'interprete disponibile.

Sentinella richiede Python 3.10 o successivo e non richiede librerie Python esterne.

## 3. Preparare i pacchetti di sistema

Aggiorna l'indice dei pacchetti e installa Python e gli strumenti opzionali usati da alcuni controlli:

```bash
sudo apt update
sudo apt install -y python3
sudo apt install -y network-manager nftables ufw mokutil
```

- `sudo apt update`: aggiorna l'indice locale dei pacchetti; non aggiorna da solo i programmi installati.
- `sudo apt install -y python3`: installa Python 3 se manca.
- Il terzo comando installa strumenti che possono essere utili in una normale installazione Linux. In WSL2 alcuni servizi o dispositivi non sono esposti: installare un pacchetto non significa che la relativa funzione sia disponibile o attiva.
- Non attivare servizi o firewall solo per far scomparire uno stato `UNKNOWN`. Prima comprendi il ruolo della funzione nel tuo ambiente.

## 4. Scaricare e avviare il progetto

Se Git è disponibile:

```bash
git clone https://github.com/salisou/Sicurezza-Informatica-con-wsl-e-kali-linux.git
cd Sicurezza-Informatica-con-wsl-e-kali-linux
python3 --version
python3 -m src.sentinella
```

Spiegazione:
- `git clone URL`: crea una copia locale del repository.
- `cd ...`: entra nella cartella del progetto.
- `python3 --version`: ricontrolla l'interprete usato.
- `python3 -m src.sentinella`: avvia il modulo Python come applicazione.

In alternativa, usa lo script:

```bash
chmod +x sentinella.sh
./sentinella.sh
```

- `chmod +x` aggiunge il permesso di esecuzione allo script.
- `./sentinella.sh` esegue lo script dalla cartella corrente.

Per un rapporto JSON:

```bash
python3 -m src.sentinella --json
```

## 5. Eseguire i test

Dalla radice del repository:

```bash
python3 -m compileall -q src tests
python3 -m unittest discover -s tests -v
```

- `compileall` verifica la sintassi dei file Python senza avviare l'applicazione.
- `unittest discover` individua ed esegue i test automatici nella cartella `tests`.
- Il flag `-v` mostra il nome di ciascun test e il relativo esito.

## 6. Interpretare correttamente i risultati in WSL2

WSL2 è un ambiente Linux virtualizzato integrato con Windows. Alcuni dati riguardano la distribuzione, altri appartengono all'host Windows o al firmware.

| Controllo | Cosa osserva Sentinella in WSL2 | Dove verificare il livello host |
|---|---|---|
| Firewall | Non certifica la protezione complessiva Windows dal solo ambiente Linux | Windows Defender Firewall |
| Wi-Fi | Non identifica in modo affidabile la scheda Wi-Fi fisica e il suo protocollo | Impostazioni Wi-Fi Windows |
| Cifratura disco | Non deduce BitLocker dai dischi virtuali visibili in Linux | BitLocker / Crittografia dispositivo |
| Secure Boot | Non certifica lo stato UEFI del PC | Firmware UEFI / Informazioni di sistema Windows |
| Porte TCP | Elenca i socket visibili nella distribuzione | `Get-NetTCPConnection` in PowerShell e firewall Windows |
| DNS | Legge il resolver configurato nella distribuzione | Configurazione DNS di Windows e rete WSL |
| SSH | Controlla i servizi SSH della distribuzione | Servizio OpenSSH di Windows, se installato |

Uno stato `UNKNOWN` significa che il dato non è verificabile da quel contesto; non equivale a una vulnerabilità. Uno stato `INFO` non è una certificazione di sicurezza.

## 7. Confrontare le porte Linux e Windows

In Kali, per vedere i socket TCP in ascolto:

```bash
ss -lnt
```

- `ss` mostra statistiche e socket.
- `-l` seleziona i socket in ascolto.
- `-n` mostra indirizzi e porte in formato numerico.
- `-t` limita il risultato a TCP.

In PowerShell di Windows:

```powershell
Get-NetTCPConnection -State Listen |
    Select-Object LocalAddress, LocalPort, OwningProcess
```

- `Get-NetTCPConnection` interroga le connessioni TCP viste da Windows.
- `-State Listen` filtra i socket in ascolto.
- `Select-Object` mostra indirizzo, porta e PID del processo proprietario.

I risultati possono essere diversi: WSL2 e Windows sono contesti distinti e possono avere meccanismi di inoltro delle porte. Non dedurre l'esposizione Internet dalla sola presenza di una porta in ascolto.

## 8. Verificare Windows Firewall e BitLocker

Da PowerShell, senza modificare la configurazione:

```powershell
Get-NetFirewallProfile |
    Select-Object Name, Enabled
Get-BitLockerVolume
```

- Il primo comando mostra lo stato dei profili firewall Windows.
- Il secondo legge lo stato dei volumi BitLocker. Se il cmdlet non è disponibile o il dispositivo non supporta BitLocker, consulta le impostazioni di Windows; non interpretare l'assenza del cmdlet come assenza di cifratura.

Per Secure Boot, usa Informazioni di sistema (`msinfo32`) e verifica la voce **Stato avvio protetto**. Non modificare le impostazioni UEFI durante il laboratorio.

## 9. Limiti e sicurezza operativa

- Avvia Sentinella senza `sudo` quando possibile: alcuni controlli potrebbero risultare non verificabili, ma l'app non deve richiedere privilegi elevati per impostazione predefinita.
- I controlli locali sono progettati per essere in sola lettura.
- Non eseguire scansioni su reti o sistemi di terzi senza autorizzazione.
- Non disattivare firewall, antivirus o servizi per ottenere un risultato `OK`.
- I report possono contenere indirizzi IP, nomi di rete e dettagli del sistema: controllali prima di condividerli pubblicamente.
