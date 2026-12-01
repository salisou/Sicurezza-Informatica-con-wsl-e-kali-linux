# Sentinella

Sentinella esegue controlli di sicurezza **in sola lettura**. Le verifiche del
computer sono locali e non modificano impostazioni né terminano processi.
Le funzioni di intelligence IP sono opzionali e contattano IPinfo via HTTPS
solo dopo il consenso esplicito dell'utente. L'analisi di un dominio consulta i
record DNS usando il resolver configurato nel sistema, sempre dopo conferma.

## Requisiti

- Python 3.10 o successivo.
- Nessun pacchetto Python aggiuntivo.

## Avvio

Apri un terminale nella cartella del progetto, quella che contiene `README.md`,
`src/` e `tests/`, quindi esegui il comando adatto al tuo sistema.

### Windows

In PowerShell o nel Prompt dei comandi:

```powershell
py -m src.sentinella
```

Se il comando `py` non è disponibile, prova:

```powershell
python -m src.sentinella
```

Per ottenere il rapporto in JSON:

```powershell
py -m src.sentinella --json
```

### Comandi di diagnostica Linux e Windows

Per confrontare firewall, antivirus, porte, Wi-Fi, DNS, SSH, cifratura e Secure Boot
tra Kali e Windows, consulta la [guida ai comandi di diagnostica](docs/DIAGNOSTICA-LINUX-WINDOWS.md).
### Kali Linux su WSL2

Sentinella riconosce automaticamente l'ambiente WSL e applica avvisi specifici:
alcuni controlli descrivono soltanto la distribuzione Linux virtualizzata e non
possono certificare lo stato di sicurezza dell'host Windows. Consulta la guida
[Installazione e verifiche su Kali Linux WSL2](docs/KALI-WSL2.md) prima di
interpretare i risultati relativi a firewall, Wi-Fi, cifratura del disco e
Secure Boot.
### Linux e macOS

Dalla cartella principale del progetto, rendi eseguibile lo script (solo la
prima volta):

```bash
chmod +x sentinella.sh
```

Avvia quindi i controlli dal terminale:

```bash
./sentinella.sh
```

In un terminale interattivo appare un menu:

- `1`: analisi completa del computer.
- `2`: stato del firewall.
- `3`: protezione antivirus.
- `4`: porte TCP in ascolto.
- `5`: informazioni passive su un IP pubblico inserito dall'utente.
- `6`: scegli se analizzare il tuo IP pubblico o inserirne un altro.
- `7`: analizza un dominio inserito dall'utente.
- `8`: controlla la connessione Wi-Fi attiva e il metodo di protezione.
- `9`: verifica il rilevamento della cifratura del disco.
- `10`: controlla alcuni servizi comuni di aggiornamento automatico.
- `11`: mostra i resolver DNS configurati localmente.
- `12`: verifica lo stato di Secure Boot.
- `13`: controlla lo stato dei servizi SSH locali.
- `0`: uscita.

Per gli IP, Sentinella chiede conferma prima di inviare l'indirizzo a IPinfo.
Per i domini, chiede conferma prima della risoluzione DNS. Dopo un lookup puoi
scegliere se salvare un report JSON locale nella cartella `reports/`. Dopo ogni
controllo, premi Invio per tornare al menu.
I risultati sono mostrati in tabelle con un grafico testuale degli esiti e uno
spinner animato durante i controlli o le richieste online.

Per ottenere il rapporto in JSON, passa l'opzione allo script:

```bash
./sentinella.sh --json
```

Quando viene eseguito in un terminale interattivo, lo script mostra anche il
ritratto in stile Matrix. La grafica viene inviata sul flusso di errore,
lasciando pulito l'output JSON. Se l'output è reindirizzato o non è un terminale
interattivo, Sentinella esegue direttamente l'analisi completa.
Per disattivare i colori, avvia `NO_COLOR=1 ./sentinella.sh`.

Lo script funziona anche se lo esegui da un'altra cartella, purché specifichi
il percorso del file. Puoi controllare i permessi con `ls -l sentinella.sh`:
il file deve mostrare `x` nei permessi.

Non è necessario avviarlo come amministratore. Alcuni controlli potrebbero
però risultare non verificabili in base al sistema e ai permessi disponibili.

## Cosa controlla

- **Firewall:** cerca di determinare se il firewall integrato risulta attivo.
  Su Linux controlla alcuni strumenti comuni, come UFW, firewalld e nftables.
  La presenza di regole nftables, da sola, non dimostra che il traffico non
  autorizzato venga bloccato.
- **Antivirus:** su Windows controlla lo stato di Microsoft Defender; su Linux
  segnala se trova ClamAV, senza dedurre che la protezione in tempo reale sia
  attiva. Sugli altri sistemi indica che non può verificarlo automaticamente.
- **Porte TCP in ascolto:** mostra gli indirizzi e le porte rilevati su Linux e
  Windows; questo controllo non è attualmente disponibile su macOS. Una porta
  in ascolto è un servizio da verificare, non la prova di un'intrusione.
- **Intelligence IP facoltativa:** usa IPinfo via HTTPS per mostrare dati
  disponibili, come hostname, città e paese, ASN, organizzazione/dominio del
  provider, operatore mobile e indicatori VPN/proxy/Tor/hosting, quando il
  provider li restituisce. La disponibilità dipende dai dati e dal piano
  IPinfo. Sentinella non deduce il tipo di rete né calcola punteggi di rischio.
  Richiede una connessione Internet. La geolocalizzazione è approssimativa,
  indica una rete e non identifica una persona. È possibile fornire
  facoltativamente un token tramite la variabile d'ambiente `IPINFO_TOKEN`.
- **Analisi dominio:** valida il nome e mostra i record IPv4/IPv6 (A/AAAA)
  risolti dal resolver DNS configurato nel sistema. Non effettua connessioni al
  dominio né scansioni.
- **Wi-Fi:** su Linux usa NetworkManager per mostrare SSID, metodo di
  protezione, gateway e resolver della connessione attiva. Non legge password,
  non enumera i dispositivi collegati e non identifica persone.
- **Cifratura disco:** su Linux cerca LUKS/device-mapper tramite `lsblk`.
  Un risultato non rilevato non esclude altri sistemi di cifratura.
- **Aggiornamenti automatici:** su Linux controlla solo lo stato di alcuni
  servizi comuni (`unattended-upgrades` e `dnf-automatic`); non scarica né
  installa aggiornamenti e non garantisce che il sistema sia aggiornato.
- **DNS locale:** su Linux legge i resolver in `/etc/resolv.conf`. Non esegue
  query e non determina se il traffico DNS è cifrato.
- **Secure Boot:** su Linux usa `mokutil`, se disponibile.
- **Accesso SSH:** su Linux controlla lo stato dei servizi systemd `ssh` e
  `sshd`. Non elenca connessioni, utenti o dispositivi remoti.

I sei nuovi controlli di configurazione sono implementati per Linux; sugli
altri sistemi risultano `UNKNOWN` se il controllo non è supportato. Nessuno
recupera password o esegue scansioni della rete locale.

I report opzionali vengono salvati in `reports/` senza includere le coordinate
esatte fornite da IPinfo. Non vengono eseguite scansioni di porte,
fingerprinting del sistema operativo o richieste a Shodan.

Ogni controllo ha uno stato:

- `OK`: il controllo ha trovato lo stato indicato nel rapporto.
- `WARNING`: c'è un elemento da verificare, come una protezione disattivata o
  una porta in ascolto su tutte le interfacce.
- `INFO`: è stata trovata un'informazione utile che non indica da sola un
  problema.
- `UNKNOWN`: il controllo non è disponibile o non ha potuto determinare lo
  stato. Non significa necessariamente che il computer sia privo di protezione.

Leggi i dettagli e i consigli stampati sotto ciascun risultato. Se una porta
non ti è familiare, identifica prima l'applicazione che la usa e verifica se
quel servizio è necessario; non chiudere porte o disattivare servizi alla
cieca. Per problemi relativi all'antivirus o al firewall, consulta le
impostazioni di sicurezza del sistema operativo.

## Struttura del codice

I controlli sono organizzati per responsabilità:

- Ogni classe ha un file dedicato nella cartella `src/sentinella/`.
- `command_runner.py` contiene `CommandRunner`, che esegue i comandi di sistema
  in modo controllato.
- `platform_inspector.py` contiene i controlli predefiniti; `linux_inspector.py`,
  `windows_inspector.py` e `macos_inspector.py` contengono quelli specifici di
  ciascuna piattaforma.
- `sentinella.py` contiene `Sentinella`, che seleziona l'ispettore e prepara il
  rapporto; `finding.py` e `listener.py` definiscono i dati dei controlli.
- `ip_intelligence.py` contiene `IPIntelligence` per i lookup IP passivi.
- `domain_intelligence.py` contiene `DomainIntelligence` per la risoluzione DNS.
- `report_writer.py` contiene `ReportWriter` per il salvataggio locale facoltativo.
- `renderer.py` contiene `TerminalRenderer` per tabelle, grafici e rapporti.
- `cli.py` gestisce il menu e `__main__.py` l'avvio da terminale.

Il comando d'avvio descritto sopra resta il modo consigliato per usare lo
strumento.

## Eseguire i test

Dalla cartella principale del progetto:

```bash
python3 -m unittest discover -s tests -v
```

Su Windows, se usi il launcher Python, puoi eseguire:

```powershell
py -m unittest discover -s tests -v
```

Su Linux e macOS, lo script applicativo si avvia con `./sentinella.sh`; i test
si eseguono dal terminale con il comando Python qui sopra, oppure con
`python3 -m unittest discover -s tests -v`.

## Limiti

Sentinella è uno strumento preliminare: non rileva tutti i malware, non
conferma né esclude una compromissione e non sostituisce un antivirus
aggiornato, gli aggiornamenti di sistema o una verifica professionale. Le
funzionalità disponibili dipendono dal sistema operativo e dagli strumenti
installati. Il rapporto descrive soltanto i controlli che riesce a effettuare.
