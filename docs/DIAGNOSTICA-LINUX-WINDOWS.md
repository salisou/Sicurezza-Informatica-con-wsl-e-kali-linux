# Diagnostica di sicurezza: Kali Linux e Windows

Questa guida raccoglie i comandi usati per confrontare i controlli di Sentinella tra Kali Linux e l'host Windows. I comandi elencati sono principalmente di consultazione: non modificano firewall, servizi o regole di rete.

## 1. Prima di iniziare: capire dove stai eseguendo il comando

Da PowerShell:

```powershell
wsl --list --verbose
```

Da Kali:

```bash
uname -a
cat /etc/os-release
```

Il terminale Kali osserva la distribuzione Linux. PowerShell osserva Windows. Un risultato diverso non indica necessariamente un errore: i due ambienti hanno servizi, interfacce e livelli di rete distinti.

## 2. Firewall

### Kali Linux

```bash
sudo ufw status verbose
sudo nft list ruleset
systemctl is-active ufw
systemctl is-active nftables
```

- `ufw status verbose`: mostra se UFW è attivo e le regole gestite da UFW.
- `nft list ruleset`: visualizza il ruleset nftables; la presenza di regole non prova da sola che il traffico indesiderato sia bloccato.
- `systemctl is-active`: interroga lo stato del servizio senza avviarlo o arrestarlo.
- `sudo` può essere necessario per leggere tutte le regole. Non usare `ufw enable`, `ufw disable`, `nft add` o `nft flush` come parte di una semplice verifica.

### Windows PowerShell

```powershell
Get-NetFirewallProfile | Format-Table Name, Enabled, DefaultInboundAction, DefaultOutboundAction
```

Mostra i profili Domain, Private e Public, il loro stato e le azioni predefinite. Non cambia la configurazione.

## 3. Antivirus

### Windows PowerShell

```powershell
Get-MpComputerStatus |
    Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntispywareEnabled, AMServiceEnabled
```

Mostra alcuni indicatori di Microsoft Defender. Se il comando non è disponibile o restituisce access denied, controlla Windows Sicurezza; non dedurre che l'antivirus sia disattivato.

### Kali Linux

```bash
command -v clamscan
command -v clamd
systemctl is-active clamav-daemon
```

Questi comandi verificano la presenza dei programmi e lo stato del servizio. La presenza di ClamAV non dimostra che la protezione in tempo reale sia attiva.

## 4. Porte TCP in ascolto

### Kali Linux

```bash
ss -lnt
```

- `ss`: visualizza i socket.
- `-l`: mostra quelli in ascolto.
- `-n`: mantiene indirizzi e porte in formato numerico.
- `-t`: limita il risultato a TCP.

### Windows PowerShell

```powershell
Get-NetTCPConnection -State Listen |
    Sort-Object LocalPort |
    Select-Object LocalAddress, LocalPort, OwningProcess
```

Per associare un PID a un processo:

```powershell
Get-Process -Id 1234
```

Sostituisci `1234` con il valore `OwningProcess` osservato. Non terminare un processo soltanto perché possiede una porta in ascolto.

## 5. Wi-Fi e rete

### Windows

```powershell
netsh wlan show interfaces
Get-NetAdapter | Format-Table Name, InterfaceDescription, Status, LinkSpeed
Get-NetConnectionProfile | Format-Table Name, InterfaceAlias, NetworkCategory
```

`netsh wlan show interfaces` mostra le interfacce Wi-Fi e, quando disponibile, SSID, autenticazione e cifratura. Non mostra la password della rete.

### Kali

```bash
nmcli device status
nmcli -f GENERAL.DEVICE,GENERAL.TYPE,GENERAL.STATE,GENERAL.CONNECTION device show
```

In WSL2 l'interfaccia Wi-Fi fisica normalmente è gestita da Windows e non viene esposta a Kali come una scheda Wi-Fi nativa. Per questo Sentinella indica che il controllo Wi-Fi fisico non è verificabile dalla distribuzione.

## 6. DNS

### Kali Linux

```bash
cat /etc/resolv.conf
resolvectl status
```

`/etc/resolv.conf` mostra i resolver configurati nel file. `resolvectl status` mostra le informazioni di systemd-resolved, se presente. In WSL2 il file può essere generato o mediato dall'integrazione con Windows.

### Windows PowerShell

```powershell
Get-DnsClientServerAddress |
    Select-Object InterfaceAlias, AddressFamily, ServerAddresses
```

Mostra i server DNS configurati per le interfacce Windows.

## 7. SSH e accesso remoto

### Kali Linux

```bash
systemctl is-active ssh
systemctl is-enabled ssh
ss -lnt | grep ':22 '
```

Questi comandi distinguono il servizio attivo, l'avvio automatico e l'eventuale porta TCP 22 in ascolto. Il servizio può non essere installato o systemd può non essere attivo nella distribuzione WSL.

### Windows PowerShell

```powershell
Get-Service -Name sshd -ErrorAction SilentlyContinue
Get-NetTCPConnection -LocalPort 22 -State Listen -ErrorAction SilentlyContinue
```

Il primo comando interroga il servizio OpenSSH Server di Windows; il secondo cerca socket TCP locali sulla porta 22.

## 8. Cifratura disco e Secure Boot

### Windows PowerShell

```powershell
Get-BitLockerVolume
Confirm-SecureBootUEFI
```

`Get-BitLockerVolume` legge lo stato BitLocker dei volumi. `Confirm-SecureBootUEFI` verifica Secure Boot su sistemi UEFI compatibili; può richiedere privilegi elevati e non è supportato su tutti i dispositivi.

### Kali Linux

```bash
lsblk --output NAME,TYPE,FSTYPE,MOUNTPOINTS
mokutil --sb-state
```

Questi comandi mostrano i filesystem e, se supportato, lo stato Secure Boot visto da Linux. In WSL2 non usare questi risultati per dedurre BitLocker o lo stato UEFI del PC host.

## 9. Mappa delle opzioni del menu Sentinella

| Opzione | Controllo | Funzione principale |
|---|---|---|
| 1 | Analisi completa | Esegue i controlli locali disponibili |
| 2 | Firewall | Stato firewall supportato dalla piattaforma |
| 3 | Antivirus | Indicatori antivirus disponibili |
| 4 | Porte TCP | Socket TCP in ascolto |
| 5 | IP pubblico | Lookup IPinfo dopo consenso |
| 6 | Mio IP / altro IP | Selezione del target e consenso prima del lookup |
| 7 | Dominio | Risoluzione DNS dopo consenso |
| 8 | Wi-Fi | Stato della connessione e protezione, se esposti |
| 9 | Cifratura disco | Indicatori locali di cifratura disponibili |
| 10 | Aggiornamenti | Servizi comuni di aggiornamento automatico |
| 11 | DNS | Resolver configurati localmente |
| 12 | Secure Boot | Indicatore firmware, se supportato |
| 13 | SSH | Servizi SSH della piattaforma corrente |
| 0 | Esci | Chiude il programma |

Le opzioni 5, 6 e 7 richiedono conferma esplicita prima di inviare dati a un servizio esterno o di effettuare la risoluzione DNS. Gli altri controlli sono locali.

## 10. Interpretazione degli esiti

- `OK`: il controllo ha rilevato la condizione descritta come attesa.
- `WARNING`: c'è un elemento da verificare; non è una prova automatica di compromissione.
- `INFO`: informazione contestuale, non necessariamente un problema.
- `UNKNOWN`: il dato non è disponibile o non è verificabile da questo sistema.

Non cambiare la configurazione per ottenere un esito `OK`. Prima identifica il sistema, il servizio e il significato del risultato.