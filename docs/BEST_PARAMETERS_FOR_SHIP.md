# Parametri ottimali per tunnel sish dalle navi (Starlink / 5G)

Configurazione per tenere stabili i tunnel sish (HTTPS, TCP, TCP alias) aperti da
server su navi con connettività instabile: link lenti, glitch, buchi di minuti,
cambi di IP pubblico (CGNAT).

- Server: `sish.adiprint.it`, sish `v4.1.2` (commit `a4fd30f`, identico a `main` del fork),
  dietro `sslh` (porta 443 → sish `:2222`) e `nginx` (HTTPS → sish `:80`).
- Client: OpenSSH ≥ 8.x, autossh 1.4g. Client Docker: Alpine 3.25, OpenSSH 10.6, autossh 1.4g.
- **Nessuna modifica al codice di sish**: solo configurazione.

Tutti i valori sono stati verificati su un'istanza sish locale con link simulato
(proxy congelato = "buco nero"), vedi [§1.4](#14-misure-di-laboratorio).

## Indice

1. [Principio di funzionamento](#1-principio-di-funzionamento)
2. [Server sish](#2-server-sish)
3. [Tipi di forward](#3-tipi-di-forward)
4. [Parametri client: riferimento](#4-parametri-client-riferimento)
5. [Avvio manuale](#5-avvio-manuale)
6. [Avvio con systemd](#6-avvio-con-systemd)
7. [Client Docker (`Dockerfile.client`)](#7-client-docker-dockerfileclient)
8. [Troubleshooting](#8-troubleshooting)
9. [Limiti noti](#9-limiti-noti)
10. [Custom Examples](#10-custom-examples)
11. [Note della connessione (pulsante Notes)](#11-note-della-connessione-pulsante-notes)

---

## 1. Principio di funzionamento

### 1.1 Cosa succede quando il link cade

1. La connessione TCP diventa un **buco nero**: nessuno dei due lati riceve un errore.
2. Il **client** (la nave) se ne accorge solo se usa `ServerAliveInterval`. Senza, `ssh`
   resta appeso all'infinito e autossh non riparte mai.
3. Il **server** se ne accorge solo tramite `ping-client` (`interval + timeout`). Fino ad allora
   **tiene occupati** alias, subdomain e porte della sessione morta.
4. Se la nave si riconnette mentre i nomi sono ancora occupati e `force-requested-*=false`,
   sish assegna un **nome casuale** e risponde OK. `ssh` non segnala errori: il tunnel
   "funziona" con il nome sbagliato **per sempre**.
   - alias `barca1-ssh:22` → `g0z:22`: chi usa l'alias non raggiunge più la nave;
   - subdomain `barca1` → `gvd`: `https://barca1.sish.adiprint.it` va in 404;
   - porta `45001` → `29750`: fuori dal range pubblicato da Docker, irraggiungibile.

### 1.2 Le tre regole

| Regola | Come | Effetto |
|---|---|---|
| **Nomi fissi** | server `force-requested-*=true` + client `ExitOnForwardFailure yes` | un nome occupato viene rifiutato, `ssh` esce, autossh riprova finché il nome si libera |
| **Rilevamento allineato** | `T_server ≤ T_client`: server ~50-60 s, client ~60-75 s | quando il client si riconnette il server ha già liberato i nomi, quindi il primo tentativo riesce |
| **Riconnessione illimitata e rapida** | `AUTOSSH_GATETIME=0`, `AUTOSSH_POLL=30`, `ConnectTimeout 30` | nessuna resa al boot o ai primi errori; massimo 30 s tra un tentativo e l'altro |

### 1.3 Comportamento atteso

| Evento | Comportamento |
|---|---|
| Buco < ~50 s, stesso IP pubblico | la connessione sopravvive, nessuna riconnessione; le sessioni dentro il tunnel restano vive |
| Buco breve con cambio IP o perdita dello stato NAT | tunnel giù ~60-75 s, poi torna con **gli stessi nomi** |
| Buco di minuti | tunnel di nuovo su entro ~30 s dal ritorno del link |
| Riavvio del server sish | le navi riprovano al massimo ogni 30 s |
| Boot della nave senza rete | autossh continua a provare finché la rete arriva |

### 1.4 Misure di laboratorio

| Test | Risultato |
|---|---|
| Configurazione attuale, glitch con riconnessione prima della pulizia server | nomi casuali permanenti: `g0z:22`, porta `29750`, subdomain `gvd` |
| Configurazione proposta, stesso glitch | stessi nomi; alias, TCP e HTTP tutti a 200 |
| Server irraggiungibile per 90 s (client Docker) | client rileva in ~65 s (`Timeout, server not responding`); tunnel ok 5 s dopo il ritorno |
| Client senza `ServerAlive*`, link congelato | `ssh` ancora vivo dopo 25 s (resterebbe appeso per sempre) |
| Attese di autossh con rete giù, default (`POLL=600`) | `2 8 18 32 50 72 …` s, fino a 600 s |
| Attese di autossh con `AUTOSSH_POLL=30` | `1 2 3 4 6 8 10 12 14 16 19 22 25 28` s, massimo 30 |
| Ctrl+C con pty (`-t`) | sish chiude, `ssh` esce con 255, autossh riavvia; tunnel di nuovo su in ~6 s |
| `autossh -f` | nessun terminale (`tty=?`), sessione propria: Ctrl+C non lo raggiunge |
| `SIGUSR1` / `SIGTERM` ad autossh | riconnessione immediata / uscita pulita con rimozione del pidfile |
| `docker kill -s USR1`, `docker stop` | riconnessione via tini / stop in 0,1 s |
| Sessione `-n -T` (senza pty, stdin chiuso) | resta su; nei log compaiono URL assegnato, avvisi e richieste dei visitatori |

---

## 2. Server sish

### 2.1 Comando completo

```bash
docker run -itd \
  --name=sish \
  --hostname "sish.noc" \
  --pull=always \
  -v $(pwd)/ssl:/ssl \
  -v $(pwd)/keys:/keys \
  -v $(pwd)/pubkeys:/pubkeys \
  --network=def --ip 172.29.2.3 \
  --restart=always \
  -p 45000-45004:45000-45004/tcp \
  ghcr.io/antoniomika/sish:v4.1.2 \
  --ssh-address=:2222 \
  --http-address=:80 \
  --https-address=:443 \
  --https=true \
  --https-certificate-directory=/ssl \
  --authentication-keys-directory=/pubkeys \
  --private-keys-directory=/keys \
  --authentication-password="ciaociccofintapassword" \
  --bind-random-aliases=false \
  --bind-random-ports=false \
  --bind-random-subdomains=false \
  --force-requested-aliases=true \
  --force-requested-ports=true \
  --force-requested-subdomains=true \
  --port-bind-range=45000-45004 \
  --tcp-aliases=true \
  --cleanup-unbound=false \
  --idle-connection=false \
  --ping-client=true \
  --ping-client-interval=10s \
  --ping-client-timeout=50s \
  --admin-console \
  --admin-console-token=fintotoken \
  --service-console-max-content-length=0 \
  --log-to-client \
  --verify-ssl=false \
  --domain=sish.adiprint.it \
  --http-trusted-proxies="172.29.0.0/16"
```

L'immagine upstream `v4.1.2` contiene lo stesso codice del `main` del fork, quindi si
può usare così com'è. Per passare all'immagine del fork basta cambiare il nome
dell'immagine.

### 2.2 Parametri modificati

| Parametro | Prima | Dopo | Perché |
|---|---|---|---|
| `--force-requested-aliases` | `false` | `true` | Un alias occupato (tipicamente dalla sessione morta della stessa nave) viene **rifiutato** invece di essere sostituito da uno casuale. Con `ExitOnForwardFailure yes` il client esce e autossh riprova finché il nome si libera. |
| `--force-requested-ports` | `false` | `true` | Come sopra per le porte TCP. Una porta casuale cadrebbe fuori da `45000-45004`, che sono le uniche pubblicate da Docker. |
| `--force-requested-subdomains` | `false` | `true` | Come sopra per i subdomain HTTP/HTTPS: l'URL resta sempre quello. |
| `--port-bind-range` | (default `0,1024-65535`) | `45000-45004` | sish accetta solo le porte che Docker pubblica davvero. Una richiesta fuori range fallisce subito, invece di aprire una porta irraggiungibile. |
| `--tcp-aliases` | (default `false`) | `true` | Abilita il parametro client `tcp-alias=true` (alias forzato, [§3](#3-tipi-di-forward)). Non cambia nulla per chi non lo usa. Facoltativo. |
| `--ping-client-interval` | `5s` | `10s` | Ogni 10 s sish invia `keepalive@sish` al client. Dimezza il traffico rispetto a 5 s e resta molto sotto il timeout. |
| `--ping-client-timeout` | `5m` | `50s` | Prima di ogni attesa sish imposta sulla connessione una deadline di `interval + timeout` = **60 s** (`sshmuxer/sshmuxer.go:417`). Se il link è un buco nero, la sessione viene chiusa e i nomi liberati in **50-60 s**. Con `5m` ogni cambio di IP teneva i nomi bloccati per 5 minuti. |

**Perché 60 s e non 5 minuti.** Un timeout lungo aiuta solo se la connessione TCP
sopravvive al buco, cioè con lo stesso IP e lo stato NAT intatto. Con Starlink e 5G
(CGNAT) dopo un buco di minuti la connessione è quasi sempre persa comunque, e in quel
caso il timeout lungo significa solo **nomi bloccati più a lungo**. 60 s fa sopravvivere
i glitch brevi (handover, ostruzioni di pochi secondi) e limita l'attesa dopo un cambio di IP.

**Se i buchi da 1-2 minuti con IP stabile sono frequenti**, alza entrambi i lati
mantenendo `T_server ≤ T_client`, per esempio server `10s/110s` (120 s) e client
`ServerAliveInterval 15` + `ServerAliveCountMax 8` (120-135 s). Il prezzo è un'attesa
più lunga dopo un cambio di IP.

**Traffico dei keepalive**: un ping ogni 10 s, circa 2-3 MB al giorno per connessione (stima).

### 2.3 Parametri invariati e perché vanno bene

| Parametro | Valore | Perché |
|---|---|---|
| `--bind-random-aliases/ports/subdomains` | `false` | Usa il nome richiesto invece di sceglierne uno casuale. Necessario insieme a `force-requested-*`. |
| `--idle-connection` | `false` | Il default è `true` con `idle-connection-timeout=5s`: chiuderebbe le connessioni nel tunnel ferme da 5 s, per esempio una sessione SSH via alias lasciata aperta. |
| `--cleanup-unbound` | `false` | Con `true` sish chiude dopo 5 s le connessioni che non hanno ancora chiesto forward. Su link lenti le richieste possono arrivare tardi e la connessione verrebbe chiusa senza motivo. |
| `--ping-client` | `true` | È l'unico modo con cui il server libera i nomi di una sessione morta. |
| `--log-to-client` | attivo | Con una sessione (`-n -T` o `-t`) URL assegnato, avvisi e connessioni arrivano al client, quindi nel journal o in `docker logs` ([§4.4](#44-log-cosa-si-vede)). Con `-N`, a regime, non bloccano nulla: dopo 2 s sish svuota da solo la coda dei messaggi (`sshmuxer/handle.go`). Su v4.1.2 nei primi 2 s un messaggio può fermare il traffico (B-03, B-28); nel fork i log verso il client non bloccano mai il traffico. |
| `--verify-ssl` | `false` | Serve per i forward `-R nome:443:…` verso backend TLS con certificato self-signed. |
| `--https`, `--https-address`, `/ssl` | invariati | Il TLS pubblico lo termina nginx (→ sish `:80`). `--https=true` fa mostrare ai client URL `https://`. |
| `--http-trusted-proxies` | `172.29.0.0/16` | Fa usare a sish `X-Forwarded-For` di nginx per l'IP reale dei visitatori. |

### 2.4 Note di sicurezza e manutenzione

- **`keys/`** contiene la chiave host di sish (`keys/ssh_key`). Le navi la fissano in
  `known_hosts`: **fanne un backup**. Se viene rigenerata, tutte le navi falliscono con
  `Host key verification failed.` È voluto, perché protegge da un man-in-the-middle.
- **`pubkeys/`**: metti una chiave pubblica per ogni nave. sish ricontrolla la cartella ogni
  200 ms (`authentication-keys-directory-watch-interval`), quindi per aggiungere una nave
  non serve riavviare.
- **`--authentication-password`**: chi conosce la password può occupare qualsiasi nome. Con
  `force-requested-*=true`, una nave il cui nome è stato preso **non rientra** finché l'altro
  non lo rilascia. Se le navi usano solo chiavi, valuta `--authentication-password=""`
  (disattiva la password).
- **sslh**: nessuna modifica. È un proxy TCP trasparente e i keepalive SSH lo attraversano.
- **nginx**: nel `map`, usa `'' "";` al posto di `'' close;` e nell'`upstream sish` usa
  `keepalive_timeout 60s;`, che deve restare sotto il `--http-idle-timeout` di sish (default 2 m).

### 2.5 Applicare la modifica (con rollback)

```bash
docker inspect sish > sish-inspect-$(date +%F).json   # backup della configurazione attuale
docker stop sish && docker rename sish sish-old
# ... docker run del §2.1 ...
docker logs -f sish                                    # verifica

# rollback:
#   docker rm -f sish && docker rename sish-old sish && docker start sish
# a regime:
#   docker rm sish-old
```

Il riavvio fa cadere tutti i tunnel. Le navi già configurate come in questo documento
rientrano entro circa 30 s.

### 2.6 Parametri nuovi o cambiati nel fork

Valgono solo per un'immagine costruita da questo fork, dopo i fix di
`BUG_ASSESSMENT_07122026.md`. Il server di produzione (v4.1.2) non li conosce: un
flag sconosciuto blocca l'avvio, quindi vanno aggiunti al §2.1 solo insieme al cambio di immagine.

| Parametro | Default | Note per le navi |
|---|---|---|
| `--cleanup-unauthed-timeout` | `30s` (prima `5s`) | Copre handshake **e** autenticazione. 5 s erano pochi con RTT alti e perdite. |
| `--ping-client-timeout` | `5s` | Ora conta qualsiasi dato ricevuto dal client, non solo la risposta al keepalive: un link lento ma attivo non viene più chiuso. La regola `T_server ≤ T_client` resta. |
| `--session-options-timeout` | `1s` | Quanto un forward aspetta le opzioni `exec` (`tcp-alias`, `sni-proxy`…). Su link con RTT > 500 ms conviene `3s`. |
| `--shutdown-timeout` | `5s` | Su SIGTERM (`docker stop`) sish avvisa i client e chiude i forward in ordine. Tenerlo sotto il `--time` di `docker stop` (10 s). |
| `--revoke-removed-keys` | `true` | Togliere una chiave da `pubkeys/` chiude entro ~2 s le connessioni che l'hanno usata. |
| `--require-host-key` | `false` | Con `true` sish non parte se manca `keys/ssh_key` invece di generarne una nuova, che farebbe rifiutare il server a tutte le navi (`accept-new`). Consigliato in produzione. |
| `--verify-dns-timeout` | `2s` | Limite al lookup TXT di `--verify-dns`. |
| `--http-backend-idle-timeout` | `4s` | Connessioni inattive verso il backend HTTP di un tunnel; sotto il keep-alive del backend. |
| `--http-backend-response-header-timeout` | `0` | `0` = attende finché il visitatore rinuncia. |
| `--http-backend-max-conns` | `0` | Limite di canali SSH contemporanei verso un backend HTTP. `0` = nessun limite. |
| `--service-console-redact-headers` | `Authorization,…,Set-Cookie` | La console non mostra le credenziali dei visitatori. |
| `--service-console-max-content-length` | `1048576` | `-1` registra corpi interi fino a 64 MiB; oltre, il corpo passa senza essere registrato. |
| `--config-watch` | `false` | Il file di config non viene più riletto da solo. Un file passato con `--config` e illeggibile ora blocca l'avvio. |
| `--client-note-max-length` | `1024` | Lunghezza massima (caratteri) della nota che ogni nave manda con `SISH_NOTE` o `note=` e che la dashboard mostra col pulsante **Notes** ([§11](#11-note-della-connessione-pulsante-notes)). Note più lunghe vengono tagliate. `0` disattiva le note. |

---

## 3. Tipi di forward

| Tipo | Sintassi `-R` | Raggiungibile da | Note |
|---|---|---|---|
| **HTTPS** (backend http) | `-R barca1:80:localhost:8080` | `https://barca1.sish.adiprint.it` | nginx termina TLS → sish `:80` → tunnel → `localhost:8080` della nave. |
| **HTTPS** (backend TLS) | `-R barca1-ui:443:localhost:8443` | `https://barca1-ui.sish.adiprint.it` | sish parla TLS con il backend; `verify-ssl=false` accetta i self-signed. |
| **TCP** | `-R 45001:localhost:5432` | `sish.adiprint.it:45001`, **pubblico** | Solo `45000-45004`; ogni porta è unica in tutta la flotta. Docker la pubblica direttamente, senza passare da nginx e sslh. |
| **TCP alias** | `-R barca1-ssh:22:localhost:22` | solo tramite sish (`ProxyJump`, `-W`, `-L`) con autenticazione valida | **Automatico**: nome non IP né `localhost` e porta ≠ 80/443 (`sshmuxer/requests.go:203-210`). Non serve `tcp-alias=true`. |
| **TCP alias forzato** | `-R barca1-web:80:localhost:80` + comando `tcp-alias=true` | come l'alias | Serve solo per alias su porta 80/443, `localhost` o IP. Richiede `--tcp-aliases=true`, una connessione **dedicata** e una sessione (niente `-N`). **Sconsigliato** su link lenti, vedi [§9](#9-limiti-noti). |

Convenzioni consigliate:
- nomi `<nave>-<servizio>`, minuscoli (`barca1-ssh`, `barca1-db`);
- per gli alias la porta fa parte del nome (`barca1-ssh:22` ≠ `barca1-ssh:2222`);
- per avere un alias su un servizio web senza `tcp-alias=true`, usa una porta ≠ 80/443:
  `-R barca1-web:8080:localhost:80`.

Esempio di assegnazione delle porte TCP (sono solo 5 per tutta la flotta):

| Porta | Nave / servizio |
|---|---|
| 45000 | riservata |
| 45001 | barca1 / db |
| 45002 | barca2 / db |
| 45003–45004 | libere |

---

## 4. Parametri client: riferimento

### 4.1 Opzioni ssh

| Opzione (CLI / `ssh_config`) | Valore | Perché, rispetto al server |
|---|---|---|
| `-n -T` | flag | **Consigliato per systemd e Docker.** Apre una sessione senza pty, con stdin da `/dev/null`. sish ignora l'EOF e non chiude, e i suoi messaggi (URL assegnato, avvisi, connessioni) finiscono nel journal o in `docker logs` ([§4.4](#44-log-cosa-si-vede)). Serve anche per `tcp-alias=true`. |
| `-N` | flag | Nessuna sessione: solo i forward, **nessun messaggio** di sish. Se va tutto bene ssh non stampa nulla. Si usa nella modalità B ([§5.4](#54-modalità-b-background-immune-a-ctrlc)), dove l'output andrebbe comunque perso. Non va usato con `-t` né con `tcp-alias=true`. |
| `-p` / `Port` | `443` | Si passa da sslh, che smista SSH su sish `:2222`. |
| `-l` / `User` | `barca1` | Identifica la nave nei log di sish e nell'admin console. L'autenticazione avviene con la chiave. |
| `-i` / `IdentityFile` | chiave della nave | Una chiave **per nave**, senza passphrase (funzionamento non presidiato). |
| `IdentitiesOnly` | `yes` | Offre solo quella chiave. Con un agent pieno di chiavi il server rifiuta dopo troppi tentativi. |
| `BatchMode` | `yes` | Non chiede mai nulla (password, passphrase, host key). In caso di problemi `ssh` esce e lo vedi nei log, invece di restare appeso per sempre. |
| `StrictHostKeyChecking` | `accept-new` | Nessuna domanda; **rifiuta** se la chiave host cambia (MITM o `keys/` persa). |
| `UserKnownHostsFile` | file dedicato | Isolato dal `known_hosts` dell'utente. Si crea una volta con `ssh-keyscan` ([§6.1](#61-preparazione-una-volta-per-nave)). Non usare `/dev/null`: accetterebbe qualsiasi chiave a ogni avvio, senza protezione da MITM, e ripeterebbe ogni volta il warning `Permanently added`. |
| `ConnectTimeout` | `30` | Limita connessione TCP e handshake iniziale. Senza, un SYN verso un buco nero aspetta i ritentativi del kernel (~2 min su Linux). 30 s bastano per un handshake lento su 5G o Starlink e coincidono con `AUTOSSH_POLL=30`: durante un buco c'è circa un tentativo ogni 30 s. |
| `ServerAliveInterval` | `15` | Dopo 15 s senza dati dal server, il client invia un probe. |
| `ServerAliveCountMax` | `4` | Il client dichiara morto il link dopo **60-75 s** senza dati (misurato ~65 s). È ≥ della finestra del server (50-60 s), così alla riconnessione i nomi sono già liberi. Finché il link è su, il server pinga ogni 10 s: il client riceve sempre dati e non invia probe propri, quindi **zero traffico extra**. |
| `ExitOnForwardFailure` | `yes` | Se sish rifiuta un forward (nome occupato), `ssh` esce con 255 e autossh riprova. Senza, `ssh` resterebbe connesso **senza tunnel** e senza segnalare nulla. |
| `ControlMaster` / `ControlPath` | `no` / `none` | Ignora l'eventuale multiplexing della config utente: il tunnel deve avere una connessione TCP tutta sua. |
| `-t` / `RequestTTY` | solo modalità A | Ctrl+C arriva a sish come byte `0x03`: sish chiude e autossh riconnette. |
| `TCPKeepAlive` | default (`yes`) | Keepalive del kernel (~2 h), irrilevante. Il rilevamento vero lo fa `ServerAlive*`. |
| `AddressFamily` | default | `sish.adiprint.it` ha solo IPv4 (A `87.106.245.229`, nessun AAAA). Se in futuro si aggiunge un AAAA e l'IPv6 di Starlink è instabile, usa `AddressFamily inet`. |
| `Compression` | default (`no`) | Non ha effetto: il server SSH di sish (x/crypto) offre solo `none`, quindi `yes` viene negoziato a `none`. |

### 4.2 Variabili autossh

| Variabile | Valore | Perché |
|---|---|---|
| `AUTOSSH_PORT` / `-M` | `0` | Disattiva la porta di monitoraggio, che richiederebbe porte extra inoltrate: impossibile via sish e sslh. Il rilevamento lo fa `ServerAlive*`, ed è più affidabile. Su Debian e Ubuntu passa **sempre** `-M 0` esplicito: il wrapper Debian altrimenti sceglie una porta. |
| `AUTOSSH_GATETIME` | `0` | Il default è 30: se `ssh` muore entro 30 s dal **primo** avvio, autossh si arrende (`ssh exited prematurely … autossh exiting`). Al boot senza rete o con link instabile succede subito. Con `0` riavvia sempre e ignora il fallimento del primo avvio. |
| `AUTOSSH_POLL` | `30` | Con `-M 0` determina solo l'**attesa massima** tra i tentativi. L'attesa cresce come `POLL/100 × t²/3`, dove t conta i fallimenti rapidi oltre il quinto, fino a `POLL`. Con il default 600 dopo un buco lungo autossh può restare fermo **10 minuti**; con 30 riprova al massimo 30 s dopo il ritorno del link. Non va abbassato oltre: durante buchi di ore ogni tentativo costa DNS, TCP e handshake sul link a consumo. |
| `AUTOSSH_FIRST_POLL` | non impostare | Irrilevante con `-M 0`. |
| `AUTOSSH_MAXSTART` | `-1` | Riavvii illimitati (è il default, esplicitato per chiarezza). |
| `AUTOSSH_MAXLIFETIME` | **non impostare** | Farebbe uscire autossh dopo N secondi. |
| `AUTOSSH_LOGFILE` | manuale: un file · systemd: non impostare · Docker: `/dev/stderr` | Senza questa variabile autossh scrive solo su syslog. Con systemd syslog finisce nel journal. Con systemd **non** usare `/dev/stderr`: è un socket e non si può aprire. |
| `AUTOSSH_LOGLEVEL` | `6` | Livello info; `7` = debug. |
| `AUTOSSH_DEBUG` | non impostare | Solo per diagnosi: molto verboso. |
| `AUTOSSH_PIDFILE` | manuale: un file | Per fermare o segnalare il processo giusto senza `pkill` generici. |
| `AUTOSSH_PATH` | default | Solo se `ssh` non è nel percorso standard. |

### 4.3 Segnali di autossh

| Segnale | Effetto (verificato) |
|---|---|
| `SIGTERM`, `SIGINT` | autossh termina `ssh`, esce e rimuove il pidfile. |
| `SIGUSR1` | Termina `ssh` e riconnette **subito**. Utile dopo un cambio di rete. |
| `SIGHUP` | Secondo il man, anticipa il prossimo tentativo durante l'attesa. Con il tunnel su non ha effetto. |

**Perché Ctrl+C a volte riavvia e a volte no.** Senza pty, Ctrl+C è un `SIGINT` a tutto il
gruppo di processi: autossh lo considera intenzionale ed esce. È il caso di `ssh … host tcp-alias=true`,
perché un comando remoto disattiva il pty. Con un pty (`ssh … host` senza comando, oppure `-t`)
il terminale è in modalità raw: Ctrl+C arriva a sish come byte `0x03`, sish chiude la
connessione (`sshmuxer/channels.go`), `ssh` esce con 255 e autossh riconnette.

### 4.4 Log: cosa si vede

Con `-n -T` (systemd, Docker) o `-t` (modalità A), sish scrive nei log l'esito di ogni
forward. Esempio da un test locale (in produzione compare `sish.adiprint.it`):

```
Press Ctrl-C to close the session.
Starting SSH Forwarding service for http:80. Forwarded connections can be accessed via the following methods:
HTTP: http://nginx.localhost:8081
2026/12/07 - 00:34:05 | nginx.localhost:8081 | 200 |    1.570693ms |       127.0.0.1 | GET      /
```

| Riga | Significato |
|---|---|
| `Press Ctrl-C to close the session.` | Benvenuto di sish. Con `-n -T` non c'è un terminale, quindi si può ignorare. |
| `Starting SSH Forwarding service for http:80` + `HTTP: …` | Forward attivo con l'URL assegnato: verifica che il nome sia quello voluto. |
| `TCP Alias: barca1-ssh:22`, `TCP: …:45001` | Lo stesso per alias e porte TCP. |
| `The … is unavailable. Assigning a random …` | Server con `force-requested-*=false`: hai ricevuto un **nome casuale**. |
| `Error: remote port forwarding failed for listen port …` | Server con `force-requested-*=true`: nome occupato, `ssh` esce e autossh riprova. |
| `data \| host \| stato \| …`, `Accepted … connection …` | Richieste e connessioni dei visitatori (`--log-to-client`). |

Ogni richiesta dei visitatori produce una riga. Il volume è limitato da `max-size`/`max-file`
in Docker e dai limiti di journald con systemd. Se preferisci il silenzio usa `-N`, ma
non vedrai più né l'URL né gli avvisi.

---

## 5. Avvio manuale

Prerequisiti: chiave `~/.ssh/sish_barca1` (pubblica in `pubkeys/` del server) e
`~/.ssh/known_hosts_sish` creato con
`ssh-keyscan -p 443 sish.adiprint.it > ~/.ssh/known_hosts_sish`.

### 5.1 Variabili autossh

```bash
export AUTOSSH_PORT=0        # sicurezza in più se dimentichi -M 0 (vedi sotto)
export AUTOSSH_GATETIME=0
export AUTOSSH_POLL=30
export AUTOSSH_MAXSTART=-1
export AUTOSSH_LOGLEVEL=6
```

`AUTOSSH_LOGFILE` e `AUTOSSH_PIDFILE` si impostano per singolo tunnel (vedi sotto).

> **`-M 0` è obbligatorio.** Su Debian e Ubuntu, se mancano sia `-M` sia `AUTOSSH_PORT`, il
> wrapper `/usr/bin/autossh` sceglie a caso una porta di monitoraggio (≥ 32768) e aggiunge a
> ssh `-L <porta>:127.0.0.1:<porta> -R <porta>:127.0.0.1:<porta+1>`. sish rifiuta quel `-R`,
> perché è fuori da `45000-45004`; con `ExitOnForwardFailure` ssh esce, e il giro ricomincia
> all'infinito con `Error: remote port forwarding failed for listen port <porta>`.

### 5.2 Due modalità

| Modalità | Opzioni | Ctrl+C | Chiusura terminale | Log | Uso |
|---|---|---|---|---|---|
| **A, primo piano** | `-t` (senza `-N`) | **riconnette** | non affidabile, fermare con `kill` | a terminale (messaggi di sish) + file autossh | prove, diagnosi, dentro `tmux` |
| **B, background** | `-f -N` | **nessun effetto** | nessun effetto | file autossh | uso reale senza systemd |
| systemd / Docker | `-n -T` | **ferma autossh** | ferma autossh | journal / `docker logs` | **solo** servizi, non da terminale |

> **Da terminale non usare `-n -T`.** Senza pty, Ctrl+C è un `SIGINT` che autossh considera
> uno stop voluto, e quindi esce. `-n` impedisce anche di aprire il pty, quindi non va combinato con `-t`.
> Per resistere a Ctrl+C: modalità A (`-t`, riconnette) o modalità B (`-f`, ignora).

In entrambe si ferma con `kill $(cat <pidfile>)` e si forza la riconnessione con `kill -USR1 $(cat <pidfile>)`.

### 5.3 Modalità A: in primo piano, Ctrl+C riconnette

Con `-t` la sessione ha un pty: Ctrl+C arriva a sish come byte e fa riconnettere.
Il terminale mostra i messaggi di sish (forward attivi, connessioni accettate).
Se stdin non è un terminale (script), usa `-tt`.

**HTTPS** (`https://barca1.sish.adiprint.it` → `localhost:8080` della nave):

```bash
AUTOSSH_LOGFILE=$HOME/.cache/sish-https.log AUTOSSH_PIDFILE=$HOME/.cache/sish-https.pid \
autossh -M 0 -t \
  -p 443 -l barca1 -i ~/.ssh/sish_barca1 \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/.ssh/known_hosts_sish \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1:80:localhost:8080 \
  sish.adiprint.it
```

**TCP** (`sish.adiprint.it:45001` → `localhost:5432` della nave):

```bash
AUTOSSH_LOGFILE=$HOME/.cache/sish-tcp.log AUTOSSH_PIDFILE=$HOME/.cache/sish-tcp.pid \
autossh -M 0 -t \
  -p 443 -l barca1 -i ~/.ssh/sish_barca1 \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/.ssh/known_hosts_sish \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R 45001:localhost:5432 \
  sish.adiprint.it
```

**TCP alias** (alias privato `barca1-ssh:22` → `localhost:22` della nave):

```bash
AUTOSSH_LOGFILE=$HOME/.cache/sish-alias.log AUTOSSH_PIDFILE=$HOME/.cache/sish-alias.pid \
autossh -M 0 -t \
  -p 443 -l barca1 -i ~/.ssh/sish_barca1 \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/.ssh/known_hosts_sish \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1-ssh:22:localhost:22 \
  sish.adiprint.it
```

**Tutti e tre in una connessione** (consigliato per nave: cadono e tornano insieme):

```bash
AUTOSSH_LOGFILE=$HOME/.cache/sish-barca1.log AUTOSSH_PIDFILE=$HOME/.cache/sish-barca1.pid \
autossh -M 0 -t \
  -p 443 -l barca1 -i ~/.ssh/sish_barca1 \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/.ssh/known_hosts_sish \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1:80:localhost:8080 \
  -R 45001:localhost:5432 \
  -R barca1-ssh:22:localhost:22 \
  sish.adiprint.it
```

**TCP alias forzato** (`tcp-alias=true`, connessione **dedicata**; richiede `--tcp-aliases=true` sul server):

```bash
AUTOSSH_LOGFILE=$HOME/.cache/sish-tcpalias.log AUTOSSH_PIDFILE=$HOME/.cache/sish-tcpalias.pid \
autossh -M 0 -t \
  -p 443 -l barca1 -i ~/.ssh/sish_barca1 \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/.ssh/known_hosts_sish \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1-web:80:localhost:80 \
  sish.adiprint.it tcp-alias=true
```

Il parametro vale per **tutta la connessione**: se nella stessa connessione ci fosse
`-R barca1:80:…`, diventerebbe anch'esso un alias invece di HTTPS. Più parametri sish si
separano con spazi: `… sish.adiprint.it tcp-alias=true deadline=…`.

Stop e riconnessione forzata (da un altro terminale):

```bash
kill $(cat ~/.cache/sish-barca1.pid)          # stop definitivo
kill -USR1 $(cat ~/.cache/sish-barca1.pid)    # riconnessione immediata
```

Chiudere la finestra del terminale **non** è un modo affidabile per fermarlo: usa `kill`.
Per una sessione persistente con i log visibili, lancia la modalità A dentro `tmux`.

### 5.4 Modalità B: background, immune a Ctrl+C

`-f` manda autossh in background **prima** di avviare `ssh`: niente terminale di controllo e
una sessione propria, quindi Ctrl+C e la chiusura del terminale non lo raggiungono. `-f`
imposta anche `AUTOSSH_GATETIME=0`. I comandi sono quelli del §5.3 con `-f -N` al posto di `-t`.
Con `-f` l'output di `ssh` va perso, quindi qui `-N` (silenzioso) va bene; i messaggi di autossh
restano in `AUTOSSH_LOGFILE`.

**Tutti e tre i tipi** (HTTPS + TCP + alias):

```bash
AUTOSSH_LOGFILE=$HOME/.cache/sish-barca1.log AUTOSSH_PIDFILE=$HOME/.cache/sish-barca1.pid \
autossh -M 0 -f -N \
  -p 443 -l barca1 -i ~/.ssh/sish_barca1 \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/.ssh/known_hosts_sish \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1:80:localhost:8080 \
  -R 45001:localhost:5432 \
  -R barca1-ssh:22:localhost:22 \
  sish.adiprint.it
```

**TCP alias forzato** in background (serve la sessione per il comando, quindi `-n -T` al posto di `-N`):

```bash
AUTOSSH_LOGFILE=$HOME/.cache/sish-tcpalias.log AUTOSSH_PIDFILE=$HOME/.cache/sish-tcpalias.pid \
autossh -M 0 -f -n -T \
  -p 443 -l barca1 -i ~/.ssh/sish_barca1 \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/.ssh/known_hosts_sish \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1-web:80:localhost:80 \
  sish.adiprint.it tcp-alias=true
```

Controllo, stop e riconnessione:

```bash
tail -f ~/.cache/sish-barca1.log
kill -USR1 $(cat ~/.cache/sish-barca1.pid)
kill $(cat ~/.cache/sish-barca1.pid)
```

### 5.5 Lato di chi usa l'alias

**Consigliato: `ProxyJump`.** Non c'è nessun tunnel da tenere in piedi e nessun autossh:
ogni `ssh` apre una connessione nuova verso l'alias (`ssh -W barca1-ssh:22`, verificato).

```sshconfig
# ~/.ssh/config
Host sish-jump
    HostName sish.adiprint.it
    Port 443
    User fabio
    IdentityFile ~/.ssh/id_ed25519
    ServerAliveInterval 15
    ServerAliveCountMax 4
    ControlMaster no

Host barca1
    HostName barca1-ssh          # nome dell'alias
    Port 22                      # porta dell'alias (barca1-ssh:22)
    User root
    ProxyJump sish-jump
    ServerAliveInterval 15
    ServerAliveCountMax 4
```

Uso: `ssh barca1`, `scp file barca1:/tmp/`, `rsync -e ssh … barca1:…`.

**Porta locale fissa** (protocolli non SSH, per esempio un database): `-L` con autossh,
nella modalità A o B.

```bash
AUTOSSH_LOGFILE=$HOME/.cache/sish-l-db.log AUTOSSH_PIDFILE=$HOME/.cache/sish-l-db.pid \
autossh -M 0 -f -N \
  -p 443 -l fabio -i ~/.ssh/id_ed25519 \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/.ssh/known_hosts_sish \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -L localhost:5433:barca1-db:5432 \
  sish.adiprint.it
```

Se l'alias non esiste (nave offline), sish chiude **l'intera** connessione `-L`
(`handleAlias` → `CleanUp`) e autossh la riapre. Per questo conviene un autossh per alias.

### 5.6 Alternativa compatta con `ssh_config`

Le stesse opzioni possono stare in `~/.ssh/config`, così i comandi si accorciano:

```sshconfig
Host sish-barca1
    RemoteForward barca1:80 localhost:8080
    RemoteForward 45001 localhost:5432
    RemoteForward barca1-ssh:22 localhost:22

Host sish-tcpalias-barca1
    RemoteForward barca1-web:80 localhost:80
    RemoteCommand tcp-alias=true

Host sish-*
    HostName sish.adiprint.it
    Port 443
    User barca1
    IdentityFile ~/.ssh/sish_barca1
    IdentitiesOnly yes
    BatchMode yes
    StrictHostKeyChecking accept-new
    UserKnownHostsFile ~/.ssh/known_hosts_sish
    ConnectTimeout 30
    ServerAliveInterval 15
    ServerAliveCountMax 4
    ExitOnForwardFailure yes
    ControlMaster no
    ControlPath none
```

```bash
autossh -M 0 -t sish-barca1                 # modalità A
autossh -M 0 -f -N sish-barca1              # modalità B
autossh -M 0 -t sish-tcpalias-barca1        # alias forzato, modalità A
autossh -M 0 -f -n -T sish-tcpalias-barca1  # alias forzato, modalità B
```

---

## 6. Avvio con systemd

Template unico `sish-tunnel@.service`: un'istanza per connessione, con gli argomenti `ssh`
in `/etc/sish-tunnel/<istanza>.env`. Sono gli stessi argomenti usati nel client Docker.

### 6.1 Preparazione (una volta per nave)

```bash
sudo useradd --system --home-dir /var/lib/sish-tunnel --create-home \
  --shell /usr/sbin/nologin sish-tunnel
sudo install -d -m 750 -o root -g sish-tunnel /etc/sish-tunnel

# chiave della nave (senza passphrase)
sudo ssh-keygen -t ed25519 -N '' -C barca1 -f /etc/sish-tunnel/barca1.key
sudo chown sish-tunnel:sish-tunnel /etc/sish-tunnel/barca1.key*
sudo chmod 600 /etc/sish-tunnel/barca1.key
sudo cat /etc/sish-tunnel/barca1.key.pub     # -> copiala in pubkeys/ sul server

# chiave host del server, fissata
ssh-keyscan -p 443 sish.adiprint.it | sudo tee /etc/sish-tunnel/known_hosts
sudo chmod 644 /etc/sish-tunnel/known_hosts
ssh-keygen -lf /etc/sish-tunnel/known_hosts
# confronta con il server: ssh-keygen -y -f keys/ssh_key | ssh-keygen -lf -

command -v autossh                           # verifica il percorso (/usr/bin/autossh)
```

Con `known_hosts` fissato, `accept-new` non deve mai scriverci, quindi il file può restare
in sola lettura.

### 6.2 Unit template

`/etc/systemd/system/sish-tunnel@.service`:

```ini
[Unit]
Description=sish tunnel %i (autossh)
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=sish-tunnel
Group=sish-tunnel
Environment=AUTOSSH_PORT=0
Environment=AUTOSSH_GATETIME=0
Environment=AUTOSSH_POLL=30
Environment=AUTOSSH_MAXSTART=-1
Environment=AUTOSSH_LOGLEVEL=6
EnvironmentFile=/etc/sish-tunnel/%i.env
ExecStart=/usr/bin/autossh -M 0 $SSH_ARGS
Restart=always
RestartSec=10
TimeoutStopSec=15
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

| Direttiva | Valore | Perché |
|---|---|---|
| `Environment=AUTOSSH_*` | come [§4.2](#42-variabili-autossh) | Default per tutte le istanze; un `.env` può sovrascriverli. |
| `AUTOSSH_LOGFILE` | **assente** | autossh scrive su syslog e quindi nel journal. `/dev/stderr` sotto systemd è un socket e non si può aprire. |
| `EnvironmentFile` | `/etc/sish-tunnel/%i.env` | Contiene `SSH_ARGS`, gli argomenti ssh dell'istanza. |
| `ExecStart … $SSH_ARGS` | senza virgolette | systemd divide `$SSH_ARGS` sugli spazi in argomenti separati (verificato). Gli argomenti non possono contenere spazi. |
| `-M 0` esplicito | | Su Debian e Ubuntu `/usr/bin/autossh` è un wrapper che altrimenti sceglie una porta di monitoraggio. |
| `Restart=always`, `RestartSec=10` | | Rete di sicurezza se autossh stesso termina (OOM, segnale, bug). Normalmente è autossh a gestire le riconnessioni. |
| `StartLimitIntervalSec=0` | | Senza, systemd smette di riavviare dopo 5 avvii in 10 s (`start-limit-hit`). |
| `network-online.target` | | Al boot prova ad aspettare la rete. Se non arriva non è un problema: con `GATETIME=0` autossh continua a provare. |
| `NoNewPrivileges`, `PrivateTmp` | | Isolamento minimo e senza effetti collaterali. |

### 6.3 File delle istanze

Il backslash finale continua la riga, quindi un argomento per riga resta leggibile
(verificato con systemd). Tutte le istanze usano `-n -T`, così l'URL assegnato e gli avvisi
di sish finiscono nel journal ([§4.4](#44-log-cosa-si-vede)).

**`/etc/sish-tunnel/barca1.env`**, HTTPS + TCP + alias in una connessione:

```bash
SSH_ARGS=-n -T \
  -p 443 -l barca1 -i /etc/sish-tunnel/barca1.key \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/etc/sish-tunnel/known_hosts \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1:80:localhost:8080 \
  -R 45001:localhost:5432 \
  -R barca1-ssh:22:localhost:22 \
  sish.adiprint.it
```

**`/etc/sish-tunnel/barca1-tcpalias.env`**, alias forzato su connessione dedicata
(stesse opzioni, più `tcp-alias=true` dopo l'host):

```bash
SSH_ARGS=-n -T \
  -p 443 -l barca1 -i /etc/sish-tunnel/barca1.key \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/etc/sish-tunnel/known_hosts \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1-web:80:localhost:80 \
  sish.adiprint.it tcp-alias=true
```

**`/etc/sish-tunnel/l-barca1-db.env`**, lato di chi usa l'alias, con una porta locale fissa:

```bash
SSH_ARGS=-n -T \
  -p 443 -l fabio -i /etc/sish-tunnel/fabio.key \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/etc/sish-tunnel/known_hosts \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -L localhost:5433:barca1-db:5432 \
  sish.adiprint.it
```

Per una singola istanza puoi sovrascrivere i default nel suo `.env`, per esempio
`AUTOSSH_POLL=60` su una nave con dati molto costosi.

### 6.4 Comandi

```bash
sudo chmod 640 /etc/sish-tunnel/*.env && sudo chgrp sish-tunnel /etc/sish-tunnel/*.env
sudo systemctl daemon-reload
sudo systemctl enable --now sish-tunnel@barca1
sudo systemctl enable --now sish-tunnel@barca1-tcpalias      # se serve

systemctl status sish-tunnel@barca1
journalctl -u sish-tunnel@barca1 -f        # URL e avvisi di sish, ssh, autossh
journalctl -t autossh -f                   # solo autossh, tutte le istanze

# riconnessione immediata (es. dopo un cambio di rete)
sudo kill -USR1 "$(systemctl show -p MainPID --value sish-tunnel@barca1)"
sudo systemctl restart sish-tunnel@barca1
```

---

## 7. Client Docker (`Dockerfile.client`)

### 7.1 Cosa contiene

| Elemento | Dettaglio | Perché |
|---|---|---|
| Base | `alpine:3.25` (ultima disponibile al momento della stesura), parametrizzabile con `--build-arg ALPINE_VERSION=…` | Versione fissata = build riproducibili sulle navi. `ALPINE_VERSION=latest` per seguire sempre l'ultima. |
| Pacchetti | `openssh-client-default` (OpenSSH 10.6), `autossh` (1.4g), `tini` | Il minimo indispensabile; immagine ~20 MB. |
| PID 1 | `tini` | Inoltra i segnali ad autossh (`docker stop` = stop pulito in <1 s, `docker kill -s USR1` = riconnessione, entrambi verificati) e raccoglie gli zombie. |
| Entrypoint `sish-client` | controlla gli argomenti; con `SISH_PASSWORD` attiva l'autenticazione a password ([§7.7](#77-autenticazione-con-password-sish_password)), altrimenti copia la chiave in `/root/.ssh/id_sish` con permessi `600`; installa `known_hosts` se montato; con `SISH_NOTE`/`SISH_NOTE_FILE` aggiunge `-o SendEnv=SISH_NOTE` ([§11.6](#116-docker-dockerfileclient)); poi `exec autossh -M 0 "$@"` | `ssh` rifiuta chiavi con permessi aperti: la copia rende indifferenti i permessi del file montato. Il `command` contiene **solo argomenti ssh**. |
| `ENV` di default | `AUTOSSH_*` stabili, percorsi di chiave e `known_hosts` | Funziona anche senza `-e`. Nei comandi qui sotto le variabili sono comunque esplicite. |

### 7.2 Immagine pubblicata, build e distribuzione

L'immagine è pubblicata su GHCR, multi-arch (`linux/amd64`, `linux/arm64`, `linux/arm/v7`):

| Immagine | Tag | Note |
|---|---|---|
| `ghcr.io/manprint/sish-fabio-client` | `v1.0.2` | **Consigliato sulle navi**: versione fissata, con supporto note ([§11](#11-note-della-connessione-pulsante-notes)). |
| | `latest` | Ultima pubblicata. Comoda per le prove, ma cambia a ogni rilascio. |
| | `<sha commit>` | Commit esatto del fork da cui è costruita. |

Docker scarica da solo l'architettura giusta: lo stesso nome vale su PC x86, Raspberry e
router ARM.

```bash
docker pull ghcr.io/manprint/sish-fabio-client:v1.0.2
```

> **Visibilità**: su GHCR un pacchetto nuovo nasce **privato**, e un pull anonimo risponde
> `401 Unauthorized` / `denied`. Rendilo pubblico una volta da
> `https://github.com/users/manprint/packages/container/sish-fabio-client/settings`
> (*Danger Zone* → *Change visibility* → *Public*), oppure fai su ogni nave
> `docker login ghcr.io -u manprint` con un token che abbia solo `read:packages`.
> L'immagine del server (`ghcr.io/manprint/sish-fabio`) è già pubblica.

**Navi con banda a consumo**: scarica l'immagine a terra per l'architettura della nave e
trasferisci il file:

```bash
P=linux/arm64   # architettura della nave: linux/amd64, linux/arm64, linux/arm/v7
docker pull --platform $P ghcr.io/manprint/sish-fabio-client:v1.0.2
docker save --platform $P ghcr.io/manprint/sish-fabio-client:v1.0.2 | gzip > sish-fabio-client-v1.0.2.tar.gz
# sulla nave (~6 MB)
docker load < sish-fabio-client-v1.0.2.tar.gz
```

`--platform` serve anche in `docker save`. Con lo store containerd (`docker info` mostra
`io.containerd.snapshotter.v1`) senza di esso il save fallisce con `content digest … not found` e produce un file vuoto
(verificato con Docker 29.10).

**Build locale** (alternativa, senza registry). Il Dockerfile è autosufficiente e non serve un contesto:

```bash
docker build -t ghcr.io/manprint/sish-fabio-client:v1.0.2 - < Dockerfile.client
```

**Pubblicare una nuova versione** (dalla radice del repo, su un tag pulito, dopo `docker login ghcr.io`):

```bash
TAG=$(git describe --tags --exact-match); SHA=$(git rev-parse HEAD)
IMG=ghcr.io/manprint/sish-fabio-client; SRC=https://github.com/manprint/sish-fabio
A=(); for k in "source=$SRC" "version=$TAG" "revision=$SHA" \
  "description=autossh client for sish tunnels from unstable links (Starlink/5G), with SISH_NOTE support"; do
  A+=(--annotation "index:org.opencontainers.image.$k" --label "org.opencontainers.image.$k"); done
docker buildx build --builder sish-ci --platform linux/arm/v7,linux/arm64,linux/amd64 \
  -t $IMG:$TAG -t $IMG:latest -t $IMG:$SHA "${A[@]}" --push - < Dockerfile.client
docker buildx stop sish-ci
```

- Il builder `sish-ci` è quello di `just ci-image`: se non esiste, lancia prima `just ci-image`
  oppure togli `--builder sish-ci`.
- Con lo stdin (`- < Dockerfile.client`) **non** va passato `-f`: buildx rifiuterebbe con
  `ambiguous Dockerfile source`.
- Il pacchetto si collega al repo GitHub con `org.opencontainers.image.source`. Per un'immagine
  multi-arch deve essere un'**annotazione dell'indice** (`--annotation index:…`): GHCR non legge
  le label delle singole architetture, e con le sole `--label` il pacchetto resta scollegato
  (verificato).

### 7.3 Variabili d'ambiente

| Variabile | Default immagine | Significato |
|---|---|---|
| `AUTOSSH_PORT` | `0` | Monitoraggio disattivato ([§4.2](#42-variabili-autossh)). |
| `AUTOSSH_GATETIME` | `0` | Riavvia sempre, anche se il primo avvio fallisce. |
| `AUTOSSH_POLL` | `30` | Attesa massima tra i tentativi: 30 s. |
| `AUTOSSH_MAXSTART` | `-1` | Riavvii illimitati. |
| `AUTOSSH_LOGLEVEL` | `6` | Livello info. |
| `AUTOSSH_LOGFILE` | `/dev/stderr` | Log di autossh in `docker logs`; nel container non c'è syslog. |
| `SSH_KEY_FILE` | `/keys/id` | Dove l'entrypoint cerca la chiave montata. Ignorata se `SISH_PASSWORD` è impostata. |
| `SISH_PASSWORD` | (vuota) | Se impostata, autenticazione a password al posto della chiave ([§7.7](#77-autenticazione-con-password-sish_password)). |
| `SISH_PASSWORD_FILE` | (vuota) | Path di un file montato che contiene la password (prima riga). Ha la precedenza su `SISH_PASSWORD` e non espone la password in `docker inspect`. Se è impostata ma il file non è leggibile, il container esce con 66. |
| `SSH_KNOWN_HOSTS_FILE` | `/keys/known_hosts` | `known_hosts` fissato, facoltativo ma consigliato. Se manca la chiave host viene accettata al primo avvio e il log lo segnala. |
| `SISH_NOTE` | (vuota) | Nota della connessione, mostrata dal pulsante **Notes** della dashboard. L'entrypoint aggiunge `-o SendEnv=SISH_NOTE`. Accetta `\n` per andare a capo ([§11](#11-note-della-connessione-pulsante-notes)). |
| `SISH_NOTE_FILE` | (vuota) | Path di un file montato con la nota, anche su più righe. Ha la precedenza su `SISH_NOTE`. Se è impostata ma il file non è leggibile, il container esce con 66. |

### 7.4 Volumi e rete

| Opzione | Perché |
|---|---|
| `-v …/barca1.key:/keys/id:ro` | La chiave della nave, in sola lettura. Non serve con `SISH_PASSWORD`. |
| `-v …/known_hosts:/keys/known_hosts:ro` | La chiave host di sish, fissata ([§6.1](#61-preparazione-una-volta-per-nave)). |
| `--network host` | `localhost` nei `-R` è la nave stessa (i suoi servizi) e i `-L` aprono porte sul `localhost` della nave, senza NAT Docker in mezzo. |
| `--restart always` | Se autossh termina, se il demone Docker riparte o se la nave si riavvia, il container torna su. |
| `--log-opt max-size=10m --log-opt max-file=3` | Il driver `json-file` per default non ha limiti: sulle navi il disco è prezioso. |

Nei comandi qui sotto la chiave e il `known_hosts` sono quelli **dentro** il container
(`/root/.ssh/id_sish` e `/root/.ssh/known_hosts`, preparati dall'entrypoint).

### 7.5 `docker run`: HTTPS + TCP + alias

```bash
docker run -d \
  --name sish-barca1 \
  --network host \
  --restart always \
  --log-opt max-size=10m --log-opt max-file=3 \
  -e AUTOSSH_GATETIME=0 \
  -e AUTOSSH_POLL=30 \
  -e AUTOSSH_MAXSTART=-1 \
  -e AUTOSSH_LOGLEVEL=6 \
  -e AUTOSSH_LOGFILE=/dev/stderr \
  -v /etc/sish-tunnel/barca1.key:/keys/id:ro \
  -v /etc/sish-tunnel/known_hosts:/keys/known_hosts:ro \
  ghcr.io/manprint/sish-fabio-client:v1.0.2 \
  -n -T -p 443 -l barca1 -i /root/.ssh/id_sish \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/.ssh/known_hosts \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1:80:localhost:8080 \
  -R 45001:localhost:5432 \
  -R barca1-ssh:22:localhost:22 \
  sish.adiprint.it
```

### 7.6 Docker Compose: `command` come testo

`command: >-` unisce le righe in una sola stringa, che Compose divide negli argomenti
(verificato con `docker compose config`).

```yaml
services:
  sish-barca1:
    image: ghcr.io/manprint/sish-fabio-client:v1.0.2
    container_name: sish-barca1
    network_mode: host
    restart: always
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    environment:
      AUTOSSH_GATETIME: "0"
      AUTOSSH_POLL: "30"
      AUTOSSH_MAXSTART: "-1"
      AUTOSSH_LOGLEVEL: "6"
      AUTOSSH_LOGFILE: /dev/stderr
    volumes:
      - /etc/sish-tunnel/barca1.key:/keys/id:ro
      - /etc/sish-tunnel/known_hosts:/keys/known_hosts:ro
    command: >-
      -n -T -p 443 -l barca1 -i /root/.ssh/id_sish
      -o IdentitiesOnly=yes -o BatchMode=yes
      -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/.ssh/known_hosts
      -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4
      -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none
      -R barca1:80:localhost:8080
      -R 45001:localhost:5432
      -R barca1-ssh:22:localhost:22
      sish.adiprint.it

  # alias forzato: servizio separato (connessione dedicata) con tcp-alias=true
  sish-barca1-tcpalias:
    image: ghcr.io/manprint/sish-fabio-client:v1.0.2
    container_name: sish-barca1-tcpalias
    network_mode: host
    restart: always
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    environment:
      AUTOSSH_GATETIME: "0"
      AUTOSSH_POLL: "30"
      AUTOSSH_MAXSTART: "-1"
      AUTOSSH_LOGLEVEL: "6"
      AUTOSSH_LOGFILE: /dev/stderr
    volumes:
      - /etc/sish-tunnel/barca1.key:/keys/id:ro
      - /etc/sish-tunnel/known_hosts:/keys/known_hosts:ro
    command: >-
      -n -T -p 443 -l barca1 -i /root/.ssh/id_sish
      -o IdentitiesOnly=yes -o BatchMode=yes
      -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/.ssh/known_hosts
      -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4
      -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none
      -R barca1-web:80:localhost:80
      sish.adiprint.it tcp-alias=true
```

Lato di chi usa l'alias, con porta locale fissa: stesso schema con
`-L localhost:5433:barca1-db:5432` al posto dei `-R`. In host mode la porta si apre
sul `localhost` dell'host.

### 7.7 Autenticazione con password (`SISH_PASSWORD`)

Se `SISH_PASSWORD` è impostata, l'entrypoint:

1. imposta `SSH_ASKPASS=/usr/local/bin/sish-askpass` e `SSH_ASKPASS_REQUIRE=force`. Lo script
   stampa `$SISH_PASSWORD`, e ssh lo richiama a **ogni** riconnessione. Non serve `sshpass`, che
   davanti ad autossh fornirebbe la password solo alla prima connessione;
2. antepone agli argomenti
   `-o BatchMode=no -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1`.
   Con ssh vince il **primo** valore di ogni `-o`, quindi queste opzioni prevalgono anche se il
   `command` contiene ancora `BatchMode=yes`;
3. non richiede la chiave: niente volume `/keys/id`. Togli anche `-i` dal `command`, altrimenti
   compare l'avviso innocuo `Identity file … not accessible`.

```yaml
services:
  sish-barca1:
    image: ghcr.io/manprint/sish-fabio-client:v1.0.2
    container_name: sish-barca1
    network_mode: host
    restart: always
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    environment:
      SISH_PASSWORD: "miasuperpassword"
      AUTOSSH_GATETIME: "0"
      AUTOSSH_POLL: "30"
      AUTOSSH_MAXSTART: "-1"
      AUTOSSH_LOGLEVEL: "6"
      AUTOSSH_LOGFILE: /dev/stderr
    volumes:
      - /etc/sish-tunnel/known_hosts:/keys/known_hosts:ro
    command: >-
      -n -T -p 443 -l barca1
      -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/.ssh/known_hosts
      -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4
      -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none
      -R barca1:80:localhost:8080
      -R 45001:localhost:5432
      -R barca1-ssh:22:localhost:22
      sish.adiprint.it
```

Con `docker run` basta `-e SISH_PASSWORD='miasuperpassword'` al posto del volume della chiave.

| Nota | Dettaglio |
|---|---|
| Caratteri speciali | In Compose `$` va scritto `$$` (interpolazione). Con `docker run` usa le virgolette singole. |
| Dove è visibile | **Non** in `ps` (è una variabile d'ambiente, non un argomento). È visibile in `docker inspect`, in `/proc/1/environ` e nel file compose. Meglio `SISH_PASSWORD_FILE` con un file montato in sola lettura (`-v …/password:/keys/password:ro -e SISH_PASSWORD_FILE=/keys/password`, oppure un secret di Compose). In alternativa proteggi il compose con `chmod 600`, oppure usa `SISH_PASSWORD: ${SISH_PASSWORD}` con il valore in un file `.env` accanto al compose. |
| Password sbagliata | `Permission denied (password)` nei log e autossh riprova in ciclo, sempre più distanziato fino a 30 s. Il container resta su. |
| Sicurezza | La password è unica per tutte le navi: chi la conosce può occupare qualsiasi nome ([§2.4](#24-note-di-sicurezza-e-manutenzione)). Meglio una chiave per nave. |

Verificato su un sish locale con password: tunnel attivo con il `command` contenente ancora
`BatchMode=yes` e `-i`, riconnessione dopo un restart del server, password sbagliata in ciclo
senza crash, modalità chiave invariata, uscita 66 senza chiave né password.

### 7.8 Operatività

```bash
docker logs -f sish-barca1                 # URL e avvisi di sish, ssh, autossh
docker kill -s USR1 sish-barca1            # riconnessione immediata
docker restart sish-barca1
docker stop sish-barca1                    # stop pulito
```

---

## 8. Troubleshooting

| Sintomo (log client o sish) | Causa | Azione |
|---|---|---|
| `Error: remote port forwarding failed for listen port …` ripetuto per ≤ ~60 s dopo un buco | Nome ancora occupato dalla sessione morta della stessa nave | Normale: si risolve quando il server chiude la vecchia sessione. |
| Lo stesso errore che non si risolve | Nome usato da un'altra connessione: altra nave, password condivisa, istanza duplicata (systemd + Docker insieme) | Controlla admin console o log di sish; usa nomi univoci; una sola istanza per tunnel. |
| `Timeout, server sish.adiprint.it not responding.` | Link morto rilevato da `ServerAlive*` | Normale, autossh riparte. |
| `Permission denied (publickey…)` | Chiave pubblica non presente in `pubkeys/`, oppure chiave sbagliata | Copia la `.pub` sul server; sish la ricarica da solo. |
| `Host key verification failed.` | La chiave host del server è cambiata | Se è legittimo (`keys/` rigenerata) aggiorna `known_hosts`, altrimenti **non** accettare. |
| `ssh exited prematurely with status 255; autossh exiting` | `AUTOSSH_GATETIME` non è 0 | Imposta `AUTOSSH_GATETIME=0`. |
| `UNPROTECTED PRIVATE KEY FILE` | Permessi della chiave troppo aperti | `chmod 600`; nel client Docker lo gestisce l'entrypoint. |
| Log sish con `… is unavailable. Assigning a random …` | Server senza `force-requested-*` | Applica il [§2](#2-server-sish). |
| L'alias forzato è diventato un HTTPS pubblico | Finestra di 1 s su `tcp-alias=true` superata ([§9](#9-limiti-noti)) | Usa un alias automatico (porta ≠ 80/443). |
| Il `-L` cade ogni volta che lo usi | Alias non registrato (nave offline): sish chiude la connessione `-L` | Normale; autossh la riapre. Verifica che la nave sia online. |
| Ctrl+C chiude autossh invece di riconnettere | Nessun pty (`-n -T`, `-N`, oppure comando remoto senza `-t`) | Modalità A con `-t`, oppure modalità B con `-f` ([§5.2](#52-due-modalità)). |
| `Error: remote port forwarding failed for listen port <porta>`, con una porta ≥ 32768 che non hai chiesto, in ciclo | Manca `-M 0`: il wrapper Debian di autossh aggiunge forward di monitoraggio che sish rifiuta | Aggiungi `-M 0` (oppure `AUTOSSH_PORT=0`), vedi [§5.1](#51-variabili-autossh). |
| Log muti: solo `starting ssh` e `Permanently added`, nessun URL | Usato `-N`: senza sessione sish non manda messaggi. Se non ci sono errori, il tunnel è su. | Usa `-n -T` ([§4.4](#44-log-cosa-si-vede)), oppure verifica direttamente l'URL. |
| Tunnel su ma l'URL atteso risponde 404 | Il nome nel `-R` è diverso da quello atteso (es. `ngix` invece di `nginx`), oppure è stato assegnato un nome casuale | Controlla la riga `HTTP: …` nei log ([§4.4](#44-log-cosa-si-vede)). |
| `Warning: Permanently added …` a ogni avvio | `UserKnownHostsFile=/dev/null`, oppure known_hosts non persistente | Monta un known_hosts fissato ([§6.1](#61-preparazione-una-volta-per-nave), [§7.4](#74-volumi-e-rete)). |

---

## 9. Limiti noti

Questi limiti restano anche con la configurazione di questo documento, perché il codice di sish non viene modificato.

1. **Attesa dopo un cambio di IP: ~60-75 s.** Il server deve prima chiudere la vecchia
   sessione. Per azzerarla servirebbe una modifica nel fork: chi si presenta con la stessa
   chiave si riprende subito i propri nomi.
2. **Finestra di 1 s per `tcp-alias=true`.** Dopo ogni richiesta di forward sish aspetta il
   comando al massimo 1 s (`sshmuxer/requests.go:120-125`). OpenSSH invia il comando dopo le
   richieste di forward, con un round-trip in mezzo. Con latenza > ~1 s (5G congestionato) il
   forward viene creato del tipo normale (HTTPS per la porta 80) **senza errori**, e
   `ExitOnForwardFailure` non può accorgersene. Per questo l'alias automatico
   (`nome:porta≠80/443`) è preferibile.
3. **Forward della stessa connessione: tutto o niente.** Con `ExitOnForwardFailure`, un forward
   rifiutato fa ripartire la connessione intera. Con nomi univoci per nave non è un problema;
   servizi davvero indipendenti vanno in connessioni separate.
4. **Alias assente = connessione `-L` chiusa** (vedi [§5.5](#55-lato-di-chi-usa-lalias)).
5. **Solo 5 porte TCP pubbliche** (`45000-45004`) per tutta la flotta. Per servizi non HTTP
   meglio gli alias, che non consumano porte e non sono pubblici.
6. **Autenticazione con password**: chiunque la conosca può occupare nomi (vedi [§2.4](#24-note-di-sicurezza-e-manutenzione)).

---

## 10. Custom Examples

Catena completa con un alias SSH: la nave pubblica il proprio `sshd` come alias
`myalias:2211` (10.1); dal PC si apre una porta locale verso l'alias (10.2) e ci si entra
(10.3); in alternativa si entra direttamente con `ProxyJump` (10.4).

Gli esempi usano `-t`, quindi Ctrl+C riconnette ([§5.3](#53-modalità-a-in-primo-piano-ctrlc-riconnette)),
e `AUTOSSH_PORT=0`, che equivale a `-M 0`. Usano anche `StrictHostKeyChecking=no` e
`UserKnownHostsFile=/dev/null`: comodi per le prove, ma accettano qualsiasi chiave host.
In produzione conviene un `known_hosts` fissato ([§4.1](#41-opzioni-ssh)).

**Note (pulsante Notes della dashboard, [§11](#11-note-della-connessione-pulsante-notes))**: gli
esempi che aprono una connessione verso sish (10.1, 10.2, 10.5–10.8) passano anche una nota con
`SISH_NOTE` + `-o SendEnv=SISH_NOTE`. La nota è facoltativa: togliendo le due parti l'esempio
funziona uguale, e un server senza la funzione note la ignora. 10.3 e 10.4 non possono avere
nota (vedi le loro note).

### 10.1 Nave: pubblica l'alias `myalias:2211` → `sshd` locale

```bash
SISH_NOTE='Nave myalias\nsshd locale via alias myalias:2211' \
AUTOSSH_GATETIME=0 \
AUTOSSH_POLL=30 \
AUTOSSH_MAXSTART=-1 \
AUTOSSH_LOGLEVEL=6 \
AUTOSSH_PORT=0 \
autossh -t -p 443 -o IdentitiesOnly=yes -o BatchMode=yes \
-o SendEnv=SISH_NOTE \
-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
-o ConnectTimeout=30 -o ServerAliveInterval=15 \
-o ServerAliveCountMax=4 -o ExitOnForwardFailure=yes \
-o ControlMaster=no -o ControlPath=none \
-R myalias:2211:localhost:22 sish.adiprint.it tcp-alias=true
```

- `tcp-alias=true` non è necessario: `myalias:2211` è già un alias automatico, perché la porta
  non è 80/443 ([§3](#3-tipi-di-forward)). Senza, si evita anche la finestra di 1 s ([§9](#9-limiti-noti)).
  Se il server non ha `--tcp-aliases=true`, il parametro viene semplicemente ignorato.
- `BatchMode=yes` richiede che la chiave della nave sia in `pubkeys/` sul server.
- `SISH_NOTE` + `-o SendEnv=SISH_NOTE`: la nota compare col pulsante **Notes**; `\n` va a capo.
  autossh la rimanda a ogni riconnessione.
- Senza variabile, la stessa nota con `note=`, **dopo** `tcp-alias=true`, perché `note=` prende
  tutto il resto della riga:
  `… sish.adiprint.it tcp-alias=true 'note=Nave myalias\nsshd locale via alias myalias:2211'`.

### 10.2 PC: porta locale `2244` → alias `myalias:2211`

```bash
SISH_NOTE='PC Fabio\nporta locale 2244 -> myalias:2211' \
AUTOSSH_GATETIME=0 \
AUTOSSH_POLL=30 \
AUTOSSH_MAXSTART=-1 \
AUTOSSH_LOGLEVEL=6 \
AUTOSSH_PORT=0 \
autossh -t -p 443 -o IdentitiesOnly=yes -o BatchMode=yes \
-o SendEnv=SISH_NOTE \
-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
-o ConnectTimeout=30 -o ServerAliveInterval=15 \
-o ServerAliveCountMax=4 -o ExitOnForwardFailure=yes \
-o ControlMaster=no -o ControlPath=none \
-L localhost:2244:myalias:2211 sish.adiprint.it
```

- Se l'alias non esiste (nave offline), sish chiude l'intera connessione e autossh la riapre
  ([§5.5](#55-lato-di-chi-usa-lalias)).
- La nota vale anche per chi **usa** un alias: nella dashboard si vede chi tiene aperta la
  porta verso la nave. La riga del client non ha route, ma il pulsante **Notes** c'è.

### 10.3 PC: sessione interattiva sulla nave tramite la porta `2244`

```bash
AUTOSSH_GATETIME=0 \
AUTOSSH_POLL=30 \
AUTOSSH_MAXSTART=-1 \
AUTOSSH_LOGLEVEL=6 \
AUTOSSH_PORT=0 \
autossh -t -p 2244 -o IdentitiesOnly=yes -o BatchMode=no \
-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
-o ConnectTimeout=30 -o ServerAliveInterval=15 \
-o ServerAliveCountMax=4 -o ExitOnForwardFailure=yes \
-o ControlMaster=no -o ControlPath=none \
fabio@localhost
```

- `BatchMode=no` è indispensabile: con `yes` ssh non chiede la password ed esce subito con
  `Permission denied`, in ciclo.
- Con autossh, se la connessione cade si apre una **nuova** shell e la vecchia è persa.
  Ogni riconnessione chiede di nuovo la password. Verificato: con `exit` (stato 0) autossh
  termina; se la shell esce con uno stato diverso da 0, per esempio `exit 1` o dopo un comando
  fallito, autossh riapre la sessione. Un `ssh` semplice è spesso più pratico.
- `ExitOnForwardFailure`, `ControlMaster` e `ControlPath` qui non hanno effetto (nessun forward).
- Con `UserKnownHostsFile=/dev/null` la chiave della nave non viene verificata. Alternativa:
  `-o HostKeyAlias=myalias -o UserKnownHostsFile=~/.ssh/known_hosts_navi`, che registra la
  chiave sotto il nome della nave invece che sotto `localhost:2244`.
- **Niente nota**: questa connessione arriva allo `sshd` della nave, non a sish (passa nel
  tunnel della 10.2). `SendEnv=SISH_NOTE` qui manderebbe la variabile allo `sshd` della nave,
  che di norma la scarta (`AcceptEnv`). La nota di chi accede è quella della 10.2.

### 10.4 PC: accesso diretto con `ProxyJump` (senza 10.2 e 10.3)

```bash
ssh -J fabio@sish.adiprint.it:443 -p 2211 fabio@myalias
```

- Nessun tunnel da tenere in piedi: ogni `ssh` apre una connessione nuova verso l'alias
  (`ssh -W myalias:2211` su sish). `myalias` lo risolve sish, non il DNS locale.
- Richiede solo la 10.1 attiva sulla nave. Versione da `~/.ssh/config` in [§5.5](#55-lato-di-chi-usa-lalias).
- **Niente nota**: verso sish ProxyJump apre solo un canale `-W`, senza sessione, quindi sish
  non riceve né variabili né comandi. La connessione compare nella dashboard col pulsante
  **Notes** disattivato. Se serve una nota, usa 10.2 + 10.3.

### 10.5 Nave: accesso con password (file `pass` + script `askpass`)

Per quando la nave non ha una chiave e sul server è attivo `--authentication-password`. Tre passi,
tutti nella stessa cartella (nell'esempio `~/Scrivania/sish`).

**1. File con la password**: solo la password, su una riga.

```bash
cd ~/Scrivania/sish
read -rs -p 'password sish: ' P && printf '%s\n' "$P" > pass && unset P
chmod 600 pass
```

`read -rs` non mostra la password e non la lascia nella history; `printf` va bene lo stesso.
`chmod 600` la rende leggibile solo da te.

**2. Script `askpass`**: stampa il contenuto di `pass`.

```bash
cat > askpass <<'EOS'
#!/bin/sh
exec cat "$(dirname "$0")/pass"
EOS
chmod 700 askpass
./askpass        # verifica: deve stampare la password
```

- `SSH_ASKPASS` vuole un **programma** che stampa la password, non il file che la contiene.
  Se punta a `pass`, l'errore è `ssh_askpass: exec(…/pass): Permission denied`, seguito da
  `Permission denied (password,publickey)` in ciclo.
- `"$(dirname "$0")/pass"` trova `pass` accanto allo script da qualunque cartella lanci il
  comando. Con un semplice `exec cat pass` funzionerebbe solo lanciando da `~/Scrivania/sish`.
- Lo script viene eseguito a **ogni** (ri)connessione, quindi la password non va mai digitata.

**3. Comando**

```bash
SISH_NOTE='Nave myname\nsshd locale via alias myalias:2211' \
SSH_ASKPASS=$PWD/askpass SSH_ASKPASS_REQUIRE=force \
AUTOSSH_GATETIME=0 AUTOSSH_POLL=30 AUTOSSH_MAXSTART=-1 AUTOSSH_LOGLEVEL=6 \
autossh -M 0 -t -p 443 -l myname -o SendEnv=SISH_NOTE \
-o PreferredAuthentications=password -o PubkeyAuthentication=no \
-o NumberOfPasswordPrompts=1  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
-o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4  \
-o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
-R myalias:2211:localhost:22 sish.adiprint.it
```

| Elemento | Perché |
|---|---|
| `SSH_ASKPASS=$PWD/askpass` | Percorso **assoluto** dello script (`$PWD` = cartella corrente al lancio). |
| `SSH_ASKPASS_REQUIRE=force` | ssh usa lo script anche con un terminale disponibile, invece di chiedere la password a video. Richiede OpenSSH ≥ 8.4. |
| `-M 0` | Obbligatorio: senza, il wrapper Debian aggiunge forward di monitoraggio che sish rifiuta ([§5.1](#51-variabili-autossh)). |
| `-t` | Ctrl+C riconnette invece di chiudere ([§5.3](#53-modalità-a-in-primo-piano-ctrlc-riconnette)). In background: `-f -n -T` al posto di `-t`. Con `-f -N` il tunnel funziona ma la nota non arriva, perché `-N` non apre la sessione. |
| `SISH_NOTE`, `-o SendEnv=SISH_NOTE` | Nota della nave nella dashboard (pulsante **Notes**), rimandata da autossh a ogni riconnessione. |
| `-l myname` | Nome utente libero: con la password sish non lo verifica, serve solo nei log. |
| `PreferredAuthentications=password`, `PubkeyAuthentication=no` | Va dritto alla password, senza provare chiavi (dell'agent o di `~/.ssh`) che il server rifiuterebbe. |
| `NumberOfPasswordPrompts=1` | Password sbagliata → ssh esce subito e autossh riprova, sempre più distanziato fino a 30 s. |
| **niente** `BatchMode=yes` | Con `BatchMode=yes` ssh non usa mai la password, nemmeno tramite askpass. |
| `UserKnownHostsFile=/dev/null` | Comodo per le prove; in produzione un `known_hosts` fissato ([§4.1](#41-opzioni-ssh)). |

Varianti:

- **Password nel comando invece che in un file**: lo script stampa una variabile d'ambiente.
  ```bash
  printf '#!/bin/sh\nprintf "%%s\\n" "$SISH_PASSWORD"\n' > askpass && chmod 700 askpass
  ```
  Poi aggiungi `SISH_PASSWORD='miasuperpassword'` in testa al comando (virgolette singole per i
  caratteri speciali). La variabile non compare in `ps`.
- **Con `sshpass`**: solo come wrapper in `AUTOSSH_PATH` (`exec sshpass -f …/pass ssh "$@"`),
  mai `sshpass autossh …`, che fornisce la password solo alla prima connessione e poi va in loop.
- **Docker**: `SISH_PASSWORD` (e `SISH_NOTE`) nel container, senza script da creare
  ([§7.7](#77-autenticazione-con-password-sish_password), [§11.6](#116-docker-dockerfileclient)).

### 10.6 Docker Compose: tunnel HTTPS con password

`https://nginx.sish.adiprint.it` → `localhost:8080` della macchina, autenticazione con `SISH_PASSWORD`.

```yaml
services:
  sish-nginx:
    image: ghcr.io/manprint/sish-fabio-client:v1.0.2
    container_name: sish-nginx
    network_mode: host
    restart: always
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    environment:
      SISH_PASSWORD: "mysuperpassword"
      SISH_NOTE: "Server A1 - nginx\\nhttps://nginx.sish.adiprint.it -> localhost:8080"
      AUTOSSH_GATETIME: "0"
      AUTOSSH_POLL: "30"
      AUTOSSH_MAXSTART: "-1"
      AUTOSSH_LOGLEVEL: "6"
      AUTOSSH_LOGFILE: /dev/stderr
    command: >-
      -n -T -p 443 -l fabio-a1
      -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null
      -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4
      -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none
      -R nginx:80:localhost:8080
      sish.adiprint.it
```

- Nessun volume e nessun `-i`. Con `SISH_PASSWORD` impostata l'entrypoint usa l'askpass interno
  e antepone `-o BatchMode=no -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1`
  ([§7.7](#77-autenticazione-con-password-sish_password)).
- `-l fabio-a1`: nome libero, con la password sish lo usa solo nei log.
- In Compose un `$` nella password va scritto `$$`. La password è visibile in `docker inspect`
  e nel file: `chmod 600 docker-compose.yml`, oppure `SISH_PASSWORD: ${SISH_PASSWORD}` con il valore in `.env`.
- Nei log all'avvio compare `autenticazione: password (SISH_PASSWORD)`.
- `SISH_NOTE`: l'entrypoint aggiunge da solo `-o SendEnv=SISH_NOTE`, quindi nel `command` non
  serve altro. In YAML tra virgolette doppie `\\n` arriva a sish come `\n` e diventa un a capo.

### 10.7 Docker Compose: tunnel HTTPS con chiave

Stesso tunnel, autenticazione con chiave privata montata.

```yaml
services:
  sish-nginx:
    image: ghcr.io/manprint/sish-fabio-client:v1.0.2
    container_name: sish-nginx
    network_mode: host
    restart: always
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    environment:
      SISH_NOTE_FILE: /keys/note
      AUTOSSH_GATETIME: "0"
      AUTOSSH_POLL: "30"
      AUTOSSH_MAXSTART: "-1"
      AUTOSSH_LOGLEVEL: "6"
      AUTOSSH_LOGFILE: /dev/stderr
    volumes:
      - /home/myuser/.ssh/id_ed25519:/keys/id:ro
      - ./note.txt:/keys/note:ro
    command: >-
      -n -T -p 443 -l fabio -i /root/.ssh/id_sish
      -o IdentitiesOnly=yes -o BatchMode=yes
      -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null
      -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4
      -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none
      -R nginx:80:localhost:8080
      sish.adiprint.it
```

- La chiave si monta in `/keys/id`. L'entrypoint la copia in `/root/.ssh/id_sish` con permessi
  `600`, ed è quel percorso che va in `-i`, non quello dell'host.
- La chiave pubblica corrispondente deve stare in `pubkeys/` sul server. Per le navi meglio una
  chiave dedicata per nave ([§6.1](#61-preparazione-una-volta-per-nave)) invece della chiave
  personale `~/.ssh/id_ed25519`.
- `BatchMode=yes` va bene qui: con la chiave nessuna domanda interattiva.
- Nei log all'avvio compare `autenticazione: chiave (/keys/id)`.
- `SISH_NOTE_FILE`: nota letta da un file montato, comoda su più righe senza escape. Per esempio
  `note.txt` accanto al compose:
  ```text
  Server A1 - nginx
  https://nginx.sish.adiprint.it -> localhost:8080
  Referente: Fabio
  ```
  Se il file non è leggibile il container esce con 66. Per cambiare la nota: modifica il
  file e `docker compose restart`.

Note comuni a 10.6 e 10.7:

- Sono **alternative**: stesso `container_name` e stesso subdomain `nginx`. Insieme, il secondo
  container non partirebbe (nome già usato) oppure, con nomi diversi, sish rifiuterebbe il
  subdomain già occupato (`remote port forwarding failed`).
- `-n -T` fa arrivare a `docker logs` l'URL assegnato e gli avvisi di sish ([§4.4](#44-log-cosa-si-vede)).
- `UserKnownHostsFile=/dev/null` accetta qualsiasi chiave host e stampa
  `Warning: Permanently added …` a ogni connessione. In produzione monta un `known_hosts`
  fissato (`- …/known_hosts:/keys/known_hosts:ro`) e usa `-o UserKnownHostsFile=/root/.ssh/known_hosts`.
- Avvio e controllo: `docker compose up -d`, poi `docker compose logs -f`, poi
  `curl -I https://nginx.sish.adiprint.it`.
- Nota: nei log all'avvio compare `nota: inviata con SendEnv=SISH_NOTE (SISH_NOTE)` (10.6)
  oppure `(/keys/note)` (10.7), e poi il messaggio di sish `Note for connection set to: …`.
  `SISH_NOTE` e `SISH_NOTE_FILE` vanno bene con entrambe le autenticazioni.

### 10.8 Nave con systemd + `sshpass` (password in chiaro, senza autossh)

Configurazione in produzione sulle navi Seastream (`sish.seastream.it`): alias SSH
`streambox-archimede-ssh:2222` → `sshd` locale. Nessun autossh: le riconnessioni le gestisce
**systemd**, che riesegue lo script a ogni uscita di `ssh`. Autenticazione con la password
del server (`--authentication-password`), scritta in chiaro nello script.

Percorso lato server: `nave → :443 nginx stream (ssl_preread) → sish :2222`.

**Script** `/usr/local/bin/sish-tunnel.sh` (`chmod 700`, owner root):

```bash
#!/bin/bash

# Check if sshpass is installed
if ! command -v sshpass &> /dev/null
then
    echo "sshpass could not be found, please install it to proceed."
    exit 1
fi

SISH_PASSWORD="${SISH_PASSWORD:-aaaaaaaaaaaaaaaaaa}"
SISH_REMOTE_SERVER="${SISH_REMOTE_SERVER:-sish.seastream.it}"
SISH_REMOTE_PORT="${SISH_REMOTE_PORT:-443}"
SISH_USER="${SISH_USER:-streambox-archimede}"
# Nota mostrata dal pulsante Notes della dashboard (§11); \n va a capo.
export SISH_NOTE="${SISH_NOTE:-Streambox Archimede\nSSH della nave via alias}"

SISH_TCP_ALIAS="streambox-archimede-ssh:2222"
SISH_LOCAL_FORWARD="localhost:22"

exec sshpass -p "${SISH_PASSWORD}" ssh -n -T -p "${SISH_REMOTE_PORT}" \
    -l "${SISH_USER}" \
    -o SendEnv=SISH_NOTE \
    -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR \
    -o ServerAliveInterval=15 \
    -o ServerAliveCountMax=4 \
    -o ConnectTimeout=30 \
    -o ExitOnForwardFailure=yes \
    -o ControlMaster=no \
    -o ControlPath=none \
    -R "${SISH_TCP_ALIAS}:${SISH_LOCAL_FORWARD}" "${SISH_REMOTE_SERVER}"
```

**Unit** `/etc/systemd/system/sish-tunnel.service`:

```ini
[Unit]
Description=sish tunnel (streambox-archimede)
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/local/bin/sish-tunnel.sh
Restart=always
RestartSec=10
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sish-tunnel.service
journalctl -u sish-tunnel.service -f      # messaggi di sish e di ssh
```

| Elemento | Perché |
|---|---|
| `exec` | `sshpass`/`ssh` sostituiscono bash: systemd segnala e misura direttamente ssh. |
| `sshpass -p` senza autossh | Ogni riconnessione è un nuovo avvio dello script, quindi la password arriva sempre. Il problema di [§10.5](#105-nave-accesso-con-password-file-pass--script-askpass) (`sshpass autossh …` la fornisce solo la prima volta) qui non esiste. |
| `-n -T` | Sessione senza pty, stdin da `/dev/null`: niente `Pseudo-terminal will not be allocated…`, e URL/avvisi di sish finiscono nel journal ([§4.4](#44-log-cosa-si-vede)). |
| `-l streambox-archimede` | Con la password sish non verifica l'utente, ma lo mostra in console e nei log. Senza, sarebbe l'utente locale (es. `root`) per tutte le navi. |
| `export SISH_NOTE`, `-o SendEnv=SISH_NOTE` | Nota della nave nella dashboard (pulsante **Notes**), rinviata a ogni riavvio dello script ([§11](#11-note-della-connessione-pulsante-notes)). Serve un server con il fork aggiornato; quello vecchio la ignora senza errori. |
| `PreferredAuthentications=password`, `PubkeyAuthentication=no` | Va dritto alla password, senza provare le chiavi di `~/.ssh`. |
| `NumberOfPasswordPrompts` | Non serve: con password sbagliata `sshpass` vede il secondo prompt ed esce con codice 5; systemd riprova. |
| `StrictHostKeyChecking=no`, `UserKnownHostsFile=/dev/null` | Scelta consapevole: nessuna gestione di `known_hosts` sulle navi. Rischio sotto. |
| `LogLevel=ERROR` | Con `/dev/null` ssh stamperebbe `Warning: Permanently added …` a ogni riconnessione. |
| `ServerAliveInterval=15`, `ServerAliveCountMax=4` | Link morto rilevato in 60-75 s, dopo la finestra del server (`ping-client 10s/50s`, ~60 s): alla riconnessione l'alias è già libero ([§1.2](#12-le-tre-regole)). |
| `ConnectTimeout=30` | Un SYN verso un buco nero non resta appeso ~2 min. |
| `ExitOnForwardFailure=yes` | Alias ancora occupato dalla sessione morta → ssh esce → systemd riprova. |
| `-R streambox-archimede-ssh:2222:localhost:22` | Alias automatico (nome + porta ≠ 80/443), non serve `tcp-alias=true` ([§3](#3-tipi-di-forward)). |
| `Restart=always`, `RestartSec=10` | Sostituisce autossh: ripartenza 10 s dopo ogni uscita (link caduto, alias occupato, password errata). Su link a consumo si può alzare a 20-30. |
| `StartLimitIntervalSec=0` | In `[Unit]`: systemd non si arrende mai (`start-limit-hit`). |
| `network-online.target` | Al boot prova ad aspettare la rete; se non arriva, `Restart=always` continua a provare. |

Comportamento atteso:

- **Buco di rete / cambio IP**: ssh esce dopo 60-75 s (`Timeout, server … not responding`),
  systemd riparte dopo 10 s. Se il server non ha ancora liberato l'alias, ssh esce con
  `remote port forwarding failed` e il giro si ripete finché il nome è libero.
- **Restart di sish**: ssh esce subito, ripartenza dopo 10 s.

Accesso alla nave dal PC, come in [§10.4](#104-pc-accesso-diretto-con-proxyjump-senza-102-e-103):

```bash
ssh -J utente@sish.seastream.it:443 -p 2222 utente-nave@streambox-archimede-ssh
```

> ⚠️ **Sicurezza.** La password è unica per tutta la flotta e sta in chiaro nello script e,
> per un istante, negli argomenti di `sshpass` (visibile in `ps`). Con
> `StrictHostKeyChecking=no` il client non verifica il server: chi riuscisse a impersonare
> `sish.seastream.it` (DNS falsato, rete della nave compromessa) riceverebbe la password e
> potrebbe occupare qualsiasi nome. Mitigazioni, in ordine di efficacia: chiave per nave
> ([§6.1](#61-preparazione-una-volta-per-nave)); `known_hosts` fissato
> (`-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/sish-tunnel/known_hosts`);
> `sshpass -e` con `SSHPASS` in un `EnvironmentFile` `chmod 600` invece di `-p`.

#### IP reale dei client nella console (lato server)

Con nginx (stream su `:443` + http su `:4443`) e sish entrambi in Docker, sish vede tutte le
connessioni arrivare dal gateway del bridge Docker (`172.17.0.1`), non dagli IP reali. Due
percorsi, due fix:

| Percorso | IP perso perché | Fix sish |
|---|---|---|
| SSH: `nave → nginx stream :443 (proxy_protocol on) → host:2222 → sish` | nginx manda l'header PROXY, ma sish non lo legge | `--proxy-protocol-listener=true` + `--proxy-protocol-trusted-upstreams="172.17.0.1/32"` |
| HTTP: `browser → stream → nginx http :4443 → host:8080 → sish` | `X-Forwarded-For` arriva da `172.17.0.1`, fuori dai proxy fidati | `--http-trusted-proxies="172.17.0.1/32"` |

- `172.17.0.1` è il gateway di `docker0` (l'host), non un container: non cambia finché non
  si tocca `bip` in `/etc/docker/daemon.json`. Per renderlo esplicito: rete dedicata
  `docker network create --subnet 172.30.0.0/24 --gateway 172.30.0.1 sish-net`, sish con
  `--network sish-net` e `172.30.0.1/32` nei due flag.
- Mai fidare l'intera `172.17.0.0/16`: ogni altro container sul bridge potrebbe falsificare l'IP.
- `--proxy-protocol-policy=use` (default): le connessioni senza header (SSH diretto sulla
  2222, HTTP da nginx) continuano a funzionare.
- Verifica dell'IP visto da sish:
  `sudo nsenter -t $(docker inspect -f '{{.State.Pid}}' sish) -n ss -tn state established`.

---

## 11. Note della connessione (pulsante Notes)

Ogni connessione SSH può portare una **nota** di testo libero (nave, apparati, contatti…).
L'admin console la mostra col pulsante **Notes** su ogni riga, sia nella vista *Clients*
sia nella vista *Routes*. Il pulsante è disattivato se la connessione non ha una nota.

La nota appartiene alla **connessione**, non al singolo forward: vale per tutti i forward
aperti da quella connessione (HTTPS, TCP, TCP alias, SNI) e anche per le connessioni `-L`.
Viene letta all'apertura della connessione: per cambiarla serve riconnettersi. ssh,
sshpass, autossh, systemd e Docker la rimandano da soli a ogni riconnessione.

Richiede un server costruito da questo fork con la funzione note. Un server più vecchio
(compresa la produzione v4.1.2) ignora sia `SendEnv` sia `note=` senza errori, quindi i
client si possono aggiornare prima del server.

### 11.1 Due modi di passarla

| Modo | Come | Quando usarlo |
|---|---|---|
| **Variabile `SISH_NOTE`** (consigliato) | `SISH_NOTE="…"` nell'ambiente + `-o SendEnv=SISH_NOTE` | Sempre, se il comando ha `-n -T` o `-t`. Spazi senza quoting, note su più righe, nessun limite di versione OpenSSH. |
| **Opzione `note=`** | `… host note=testo della nota` | Quando non si può impostare una variabile d'ambiente, o con `ssh -f` senza autossh, che vuole comunque un comando. |

Regole comuni:

- **Non funziona con `-N`**: senza sessione ssh non manda né variabili né comandi. Usa
  `-n -T` (già consigliato in [§4.1](#41-opzioni-ssh)).
- `\n` va a capo, `\t` è una tabulazione, `\\` è un backslash. Valgono in entrambi i modi.
- Lunghezza massima: `--client-note-max-length` (default `1024` caratteri). Oltre viene
  tagliata e il client riceve un avviso. `0` sul server disattiva le note.
- Caratteri di controllo e sequenze di terminale vengono rimossi. La dashboard mostra la
  nota solo come testo: HTML o script non vengono mai interpretati.
- Se arrivano entrambe, vince `note=`. Un `note=` vuoto cancella la nota.
- Il client vede la conferma nei suoi log (`Note for connection set to: …`, con gli a capo
  scritti come `\n`), oppure il record JSON `option set` / `option: note` con `log-format=json`.

**`note=` prende tutto il resto della riga**, quindi va messo **per ultimo**: tutto quello
che segue fa parte della nota, anche cose come `tcp-alias=true`. Le opzioni prima di `note=`
valgono normalmente:

```bash
ssh … host tcp-alias=true note=Nave Archimede ponte
#          └─ opzione ─┘  └──────── nota ────────┘
```

Gli spazi multipli si comprimono, perché la shell locale separa le parole. Per tenerli
metti le virgolette: `'note=a   b'`.

### 11.2 ssh

```bash
SISH_NOTE='Nave Archimede\nNVR 192.168.1.10' \
ssh -n -T -p 443 -l barca1 -o SendEnv=SISH_NOTE \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1-ssh:22:localhost:22 sish.adiprint.it
```

Con `note=`:

```bash
ssh -n -T -p 443 -l barca1 … -R barca1-ssh:22:localhost:22 sish.adiprint.it \
  note=Nave Archimede\\nNVR 192.168.1.10
```

Qui `\\n` serve perché la shell, senza virgolette, toglie un backslash. Con le virgolette
basta `'note=Nave Archimede\nNVR 192.168.1.10'`.

### 11.3 sshpass

sshpass passa l'ambiente a ssh, quindi non cambia niente:

```bash
export SISH_NOTE='Nave Archimede\nponte di comando'
exec sshpass -p "${SISH_PASSWORD}" ssh -n -T -p 443 -l streambox-archimede \
  -o SendEnv=SISH_NOTE -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  … -R streambox-archimede-ssh:2222:localhost:22 sish.seastream.it
```

Esempio completo con systemd in [§10.8](#108-nave-con-systemd--sshpass-password-in-chiaro-senza-autossh).

### 11.4 autossh

autossh passa l'ambiente a ogni ssh che avvia, quindi la nota arriva a ogni riconnessione:

```bash
SISH_NOTE='Nave Archimede' AUTOSSH_GATETIME=0 AUTOSSH_POLL=30 \
autossh -M 0 -n -T -p 443 -l barca1 -o SendEnv=SISH_NOTE \
  -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
  -R barca1:80:localhost:8080 sish.adiprint.it
```

Nella modalità B usa `-f -n -T` al posto di `-f -N`. autossh gestisce `-f` da solo e non lo
passa a ssh, quindi non serve un comando e `SendEnv` funziona (verificato).

Con `ssh -f` senza autossh serve invece un comando (`Cannot fork into background without a
command to execute`). Metti `note=…` in fondo, oppure una parola qualsiasi senza `=`, come
`true`, che sish ignora.

### 11.5 systemd (template `sish-tunnel@.service`)

La nota va in una riga a parte del file `.env` dell'istanza. Così può contenere spazi,
che `$SSH_ARGS` non ammette ([§6.2](#62-unit-template)):

```bash
# /etc/sish-tunnel/barca1.env
SISH_NOTE='Nave Archimede\nNVR 192.168.1.10, router 192.168.1.1'
SSH_ARGS=-n -T \
  -p 443 -l barca1 -i /etc/sish-tunnel/barca1.key \
  -o SendEnv=SISH_NOTE \
  -o IdentitiesOnly=yes -o BatchMode=yes \
  …
  sish.adiprint.it
```

systemd esporta ogni variabile di `EnvironmentFile`, quindi ssh trova `SISH_NOTE` senza
altre modifiche alla unit.

- **Virgolette obbligatorie se usi `\n`** (singole o doppie). Senza virgolette systemd toglie
  il backslash: `SISH_NOTE=a\nb` arriva come `anb` (verificato con `systemd-run`).
- Con le virgolette il `\n` arriva com'è e sish lo trasforma in un a capo.

### 11.6 Docker (`Dockerfile.client`)

Basta impostare `SISH_NOTE`: l'entrypoint aggiunge da solo `-o SendEnv=SISH_NOTE`. Per note
lunghe o su più righe conviene un file montato con `SISH_NOTE_FILE`.

```yaml
services:
  sish-barca1:
    image: ghcr.io/manprint/sish-fabio-client:v1.0.2
    network_mode: host
    restart: always
    environment:
      SISH_PASSWORD: "miasuperpassword"
      SISH_NOTE: "Nave Archimede\\nNVR 192.168.1.10"
      # oppure: SISH_NOTE_FILE: /keys/note
    # volumes:
    #   - /etc/sish-tunnel/barca1.note:/keys/note:ro
    command: >-
      -n -T -p 443 -l barca1
      -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4
      -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none
      -R barca1:80:localhost:8080
      sish.adiprint.it
```

- In YAML tra virgolette doppie `\\n` diventa `\n`, che sish trasforma in un a capo. Tra
  virgolette singole basta `'…\n…'`. `"…\n…"` mette già un vero a capo, e va bene lo stesso.
- In Compose un `$` va scritto `$$`.
- Nei log all'avvio compare `nota: inviata con SendEnv=SISH_NOTE (SISH_NOTE)`, oppure il
  path del file.
- Con `docker run`: `-e SISH_NOTE='Nave Archimede\nNVR'` oppure
  `-v ./barca1.note:/keys/note:ro -e SISH_NOTE_FILE=/keys/note`.

### 11.7 Verifica

- Log del client: `Note for connection set to: …`.
- Log del server: `msg="note set" source=env|exec note=…`.
- Dashboard: pulsante **Notes** sulla riga della nave, attivo, e pannello con il testo e il
  pulsante Copy. Il filtro di ricerca cerca anche nel testo delle note.
- API: `curl -s -H 'x-authorization: <token>' https://<dominio>/_sish/api/clients | jq '.clients[] | {user, note}'`.

| Sintomo | Causa |
|---|---|
| Pulsante Notes disattivato | Il client usa `-N`, manca `-o SendEnv=SISH_NOTE`, la variabile non è esportata, oppure il server è vecchio o ha `--client-note-max-length=0`. |
| `Notes are turned off on this server. The note was ignored.` | Server con `--client-note-max-length=0`. |
| `Note is longer than N characters…` | Nota oltre il limite: è stata tagliata. |
| Parte delle opzioni finisce nella nota | Opzioni scritte dopo `note=`: spostale prima. |
