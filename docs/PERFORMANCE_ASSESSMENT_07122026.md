# PERFORMANCE ASSESSMENT — sish-fabio (fork privato di sish) — 07/12/2026

> Revisione di banda e latenza dei forwarder su `main` @ `9cf229f`. Il lavoro è solo di analisi: nessun file del repo è stato modificato, a parte l'aggiunta di questo documento e di `BUG_ASSESSMENT_07122026.md`.
> Tutti i riferimenti `file:riga` si riferiscono a `9cf229f`. Quelli alle dipendenze si riferiscono alle versioni di `go.mod` (x/crypto v0.59.0, oxy v2.3.2) e alla stdlib go1.27.3. I riferimenti `B-xx` puntano a `BUG_ASSESSMENT_07122026.md`.

**Domanda:** cosa cambiare perché i tunnel delle navi (Starlink, 5G) usino tutta la banda disponibile con la latenza più bassa possibile.

**Contesto:** il codice Go del fork coincide con l'upstream `a4fd30f`, e la produzione esegue `ghcr.io/antoniomika/sish:v4.1.2`, con lo stesso codice. Per portare in produzione le modifiche al codice serve quindi un'immagine del fork (`just ci-image`).

## Indice

0. [Sintesi esecutiva](#0-sintesi-esecutiva)
1. [Perimetro, metodo, legenda](#1-perimetro-metodo-legenda)
2. [Percorsi dei dati](#2-percorsi-dei-dati)
3. [Banda](#3-banda)
4. [Latenza](#4-latenza)
5. [Raccomandazioni in ordine di priorità](#5-raccomandazioni-in-ordine-di-priorità)
6. [Osservabilità da aggiungere](#6-osservabilità-da-aggiungere)
7. [Piano di misura Starlink / 5G](#7-piano-di-misura-starlink--5g)
- [Appendice A — Calcoli](#appendice-a--calcoli)
- [Appendice B — Configurazioni d'esempio](#appendice-b--configurazioni-desempio)

---

## 0. Sintesi esecutiva

**Il collo di bottiglia non è sish.** Ai ritmi tipici di una nave (uplink da 5 a 40 Mbit/s, RTT da 30 ms a qualche centinaio) i limiti interni di sish stanno sopra il link:

| Limite interno | Valore |
|---|---|
| Finestra fissa per canale SSH | 2 MiB, cioè ~2 MiB per RTT per stream (≈ 112 Mbit/s a 150 ms) |
| Cifratura e copie | ordine dei GB/s su un VPS moderno [stima] |

**I veri nemici di banda e latenza sono cinque:**

1. **Coda sull'uplink della nave (bufferbloat).**
   - Tutti i tunnel della nave viaggiano in **una sola connessione TCP**.
   - Sotto carico (backup, video, download di un visitatore) i pacchetti piccoli aspettano dietro i dati bulk: SSH interattivo, piccole risposte HTTP, keepalive.
   - La latenza di tutti i tunnel cresce di centinaia di ms, fino a secondi.
   - Lo stesso meccanismo causa le disconnessioni di B-05.
2. **Controllo di congestione basato sulle perdite** (CUBIC, il default di Linux) su link con perdite e handover.
   - Ogni perdita riduce del 30 % la finestra di congestione di tutti i tunnel insieme.
   - Blocca tutti i canali fino alla ritrasmissione (head-of-line blocking).
3. **Slow start dopo inattività.**
   - La connessione SSH resta aperta, ma tra una richiesta e l'altra è spesso ferma.
   - Con il default di Linux la finestra di congestione si dimezza per ogni RTO di inattività, fino alla finestra iniziale (10 segmenti). Dopo qualche secondo di pausa ogni risposta riparte da lì.
   - Una risposta da 1 MiB paga ~0,3 s in più a 100 ms di RTT e ~3 s in più a 600 ms [stima, App. A.3].
4. **Round trip e attese fisse al setup:**
   - un `OpenChannel` (1 RTT) per ogni nuova connessione verso la nave;
   - **1 s** fisso per ogni forward dei client `-N` (≈ N+1 s per N forward);
   - **1 s** fisso per **ogni** connessione `-J`, `-W` o `-L … -N` verso gli alias;
   - un lookup DNS sincrono per ogni bind HTTP.
5. **Lavoro sul percorso critico in sish:**
   - log verso il client, bloccanti (B-03);
   - dati della console e ispezione WebSocket, attiva in produzione (B-12);
   - flush ogni 100 ms per le risposte di lunghezza nota.

**Le leve con il miglior rapporto guadagno/sforzo non toccano il codice.** Riguardano lo stack di rete di nave e VPS e qualche flag (dettaglio in §5):

| # | Azione | Dove | Guadagno atteso [stima, da misurare §7] |
|---|---|---|---|
| 1 | AQM sull'uscita della nave: CAKE o fq_codel, con shaping appena sotto l'uplink (o autorate) | gateway della nave | latenza sotto carico da +100-500 ms a +10-40 ms; meno timeout del ping (B-05) |
| 2 | `tcp_notsent_lowat=131072` sui socket WAN del client ssh e di sslh | nave, VPS | i pacchetti interattivi non aspettano MB di dati non ancora inviati |
| 3 | BBR + `fq` sui sender WAN | nave, VPS | throughput più stabile con perdite e handover (Starlink riconfigura ogni ~15 s [V]) |
| 4 | `tcp_slow_start_after_idle=0` sugli stessi socket | nave, VPS | fino a −0,3 s (RTT 100 ms) e −3 s (RTT 600 ms) per una risposta da 1 MiB dopo una pausa |
| 5 | Client `-n -T` invece di `-N` anche nella modalità B (`autossh -f`), con l'output su un sink che non blocca (log Docker `mode: non-blocking`) | nave | setup dei forward da ≈ N+1 s a ≈ 1,5 RTT; niente stalli da log (B-03) |
| 6 | Operatori: `-L` con sessione, non `-N`; ProxyJump da usare sapendo che costa +1 s | operatori | −1 s per connessione verso gli alias |
| 7 | `--verify-dns=false`, `--service-console-websocket-messages=0`; valutare `--log-to-client=false` | server sish | lavoro e lookup tolti dal percorso critico |
| 8 | Keep-alive HTTP dei servizi della nave oltre 90 s | nave | meno `OpenChannel` (1 RTT ciascuno) e meno 502 (B-13) |
| 9 | Compressione HTTP (gzip/brotli) **nei servizi della nave**: sish non supporta la compressione SSH | nave | −60-80 % di byte sul satellite per i contenuti testuali |
| 10 | nginx: `proxy_request_buffering off`; `proxy_buffering` attivo per i download e spento per SSE e streaming [V deployment] | VPS | upload grandi in pipeline verso la nave, invece di attendere l'upload completo |

**Interventi sul codice**, in ordine (dettaglio in §5.6):
1. log al client asincroni e fuori dal percorso critico (B-03);
2. liveness basata sull'attività in ricezione (B-05);
3. niente attese fisse di 1 s quando non arriverà nessuna sessione;
4. `FlushInterval: -1`;
5. tuning del `Transport` verso i tunnel (B-13, B-27);
6. metriche, a partire dall'**RTT del keepalive per nave**: sish lo misura già a ogni ping, ma non lo espone.

**Il documento non contiene misure.** BEST_PARAMETERS §1.4 riporta solo tempi di failover. Il piano in §7 serve a confermare i guadagni stimati e a fissare i valori dei parametri.

---

## 1. Perimetro, metodo, legenda

**Perimetro:**
- percorso dei dati di tutti i tipi di forward (HTTP/HTTPS, TCP, alias);
- controllo di flusso SSH (x/crypto);
- reverse proxy (stdlib `httputil`, oxy `forward`);
- copie, buffer e splice;
- attese e timeout sul percorso;
- costo di log e console;
- byte sui link a consumo;
- topologia sslh → nginx → sish descritta in BEST_PARAMETERS (:8, :167-:184, :211).

**Metodo:**
- lettura del codice di sish, x/crypto, stdlib e oxy;
- calcoli di BDP, coda e slow start (Appendice A);
- profilo di produzione da BEST_PARAMETERS §2.1.

**Non eseguito:**
- test di carico;
- misure su link reali o emulati;
- profiling.

Le configurazioni di nginx, sslh, Docker e degli host non sono nel repo.

**Legenda:**

| Tag | Significato |
|---|---|
| [C] | Confermato nel codice di sish |
| [C dep] | Confermato nel codice delle dipendenze |
| [C stdlib] | Confermato nella stdlib di Go |
| [C-likely] | Codice letto, ma un anello della catena è dedotto (es. il comportamento di OpenSSH o del kernel) |
| [V] | Da verificare |
| [V deployment] | Dipende da configurazioni fuori dal repo (nginx, sslh, host, Docker) |
| [stima] | Valore calcolato o atteso, non misurato |

---

## 2. Percorsi dei dati

### 2.1 HTTP/HTTPS (download: nave → visitatore)

```
servizio nave ─lo─▶ ssh client (nave) ═══ 1 TCP, N canali ═══▶ [WAN Starlink/5G]
   ─▶ sslh :443 (VPS, relay userspace) ─▶ sish :2222, mux x/crypto ─▶ canale forwarded-tcpip
   ─▶ CopyBoth canale→unix [requests.go:571] ─▶ socket unix
   ─▶ http.Transport (bufio 4 KiB) ─▶ ReverseProxy (copia 32 KiB, flush 100 ms) ─▶ sish :80
   ─▶ nginx (TLS) ─▶ sslh :443 [V deployment] ─▶ visitatore
```

| Hop | Componente | Copie e buffer | Note |
|---|---|---|---|
| 1 | ssh client sulla nave | userspace + cifratura; buffer di invio del socket WAN (autotuning fino a `tcp_wmem` max) | **sender WAN della direzione più critica** (uplink della nave); la finestra del canale la impone sish: 2 MiB |
| 2 | Link WAN | coda del modem o della dish (bufferbloat) | Starlink: riconfigurazione ogni ~15 s [V]; 5G: RTT variabile [V] |
| 3 | sslh | 1 copia userspace | termina il TCP della nave, e dei visitatori HTTPS se multiplexa anche il TLS [V deployment]: conta la configurazione TCP del suo netns |
| 4 | sish, x/crypto | decifratura; buffer per canale ≤ 2 MiB (`channel.go:24`) [C dep] | un solo mux e un solo lock di scrittura per connessione SSH |
| 5 | `CopyBoth` canale↔unix | 1 copia (32 KiB) | `requests.go:571` [C] |
| 6 | `http.Transport` | bufio da 4 KiB [C stdlib, `transport.go:322-334`] | `MaxIdleConnsPerHost: 64`; `IdleConnTimeout` 90 s con `idle-connection=false` (`proxy.go:59-69`) [C] |
| 7 | `ReverseProxy` | 1 copia; buffer da 32 KiB allocato a ogni risposta, perché nessuno imposta `BufferPool` (`reverseproxy.go:717-729`; oxy non lo imposta) [C stdlib, C dep] | `FlushInterval=100ms` (`proxy.go:184`) [C] |
| 8 | server net/http → nginx | bufio da 4 KiB | il logger di gin gira prima della fine della risposta (§4.3) |
| 9 | nginx → visitatore | TLS; `proxy_buffering` | [V deployment] |

Ogni **nuova** connessione verso il backend costa:
- un `OpenChannel` verso la nave (1 RTT);
- la connect locale sulla nave.

Il codice lo dice esplicitamente (`proxy.go:56-58`) [C]. L'apertura avviene in una goroutine per connessione (`requests.go:530`, `:551`), quindi le aperture parallele non si serializzano [C].

### 2.2 TCP (porte 45000-45004)

```
visitatore ─▶ publish Docker (DNAT) ─▶ TCPHolder.Handle [state.go:162]
   ─▶ (log-to-client: SendConnection bloccante, state.go:321) ─▶ net.Dial("unix") [state.go:325]
   ─▶ CopyBoth visitatore↔unix [state.go:404]   (splice con idle-connection=false)
   ─▶ accept unix [requests.go:525] ─▶ OpenChannel forwarded-tcpip, 1 RTT [requests.go:551]
   ─▶ CopyBoth unix↔canale [requests.go:571] ═══ SSH ═══▶ nave
```

**Splice.** Entrambe le direzioni del tratto visitatore↔unix possono usare `splice(2)`, senza copie in userspace [C stdlib]. Le condizioni sono:
- `--idle-connection=false`, come in produzione;
- visitatore su `*net.TCPConn`, cioè senza SNI proxy e senza PROXY protocol in ascolto.

| Direzione | Percorso | Riferimenti |
|---|---|---|
| unix → visitatore | `TCPConn.ReadFrom` → `spliceFrom`, che accetta `*UnixConn` di tipo `"unix"` | `net/tcpsock_posix.go:47-48`, `net/splice_linux.go:35-36` |
| visitatore → unix | `TCPConn.WriteTo` → `spliceTo` | `net/tcpsock_posix.go:57-58`, `net/splice_linux.go:56-58` |

- Con `idle-connection=true` (default del codice) il wrapper `IdleTimeoutConn` (`conn.go:288-311`) disattiva lo splice e chiama `SetDeadline` a ogni I/O.
- Il tratto unix↔canale (`requests.go:571`) resta sempre una copia userspace da 32 KiB.

**Risorse per connessione:**

| Risorsa | Quantità | Dettaglio |
|---|---|---|
| File descriptor | 3 | TCP del visitatore, unix lato client, unix lato server |
| Goroutine | 5 | 2 per ciascuno dei due `CopyBoth`, più `DiscardRequests` [C] |
| Canale SSH | 1 | buffer ≤ 2 MiB [C-likely] |

**Primo byte.**
- Nessun byte arriva alla nave prima dell'`OpenChannel` (1 RTT).
- Nei protocolli in cui parla prima il server (SSH, SMTP, MySQL) il banner arriva al visitatore dopo ≈ 1,5 RTT più la connect locale.
- È intrinseco al reverse tunnel.

### 2.3 Alias (operatore → nave)

```
operatore ssh ─▶ sslh ─▶ sish :2222 ─direct-tcpip─▶ handleAlias [channels.go:456]
   ─▶ attesa di Exec, fino a 1 s [channels.go:466-467] ─▶ net.Dial unix ─▶ CopyBoth canale op.↔unix
   ─▶ accept unix ─▶ OpenChannel verso la nave (1 RTT) ─▶ CopyBoth unix↔canale nave ═══▶ nave
```

Il percorso attraversa due canali SSH e due copie unix.

**L'attesa di 1 s** colpisce ogni connessione dell'operatore che non ha una sessione `shell`/`exec`, quindi `-J`, `-W` e `-L … -N` (§4.1) [C].

### 2.4 Cosa funziona già bene

| Aspetto | Evidenza |
|---|---|
| Ogni canale ha il proprio controllo di flusso: un visitatore lento non blocca gli altri canali | finestra per canale, x/crypto `channel.go:369`, `:390` [C dep] |
| Il server HTTP non ha `WriteTimeout`: i download lunghi non vengono troncati | `httpmuxer.go:690-695` [C] |
| SSE e risposte chunked passano con flush immediato | `reverseproxy.go:681-696` [C stdlib] |
| `TCP_NODELAY` attivo su tutti i socket TCP di sish | `net/tcpsock.go:290` [C stdlib] |
| Splice sul tratto visitatore↔unix con `--idle-connection=false` | §2.2 [C stdlib] |
| Pool HTTP verso la nave (64 connessioni inattive per host, 90 s) | `proxy.go:59-69` [C] |
| Aperture dei canali in parallelo | `requests.go:530` [C] |
| Le code degli spettatori della console non bloccano mai l'inoltro | `console.go:824-838` [C] |
| `--service-console-max-content-length=0` in produzione: nessuno store-and-forward | `proxy.go:282`, `:329-351` [C] |

---

## 3. Banda

### 3.1 Finestra dei canali SSH: 2 MiB fissi

| Parametro | Valore | Dove |
|---|---|---|
| Finestra di ricezione annunciata da sish, per canale | **2 MiB, fissa** | x/crypto `channel.go:24` [C dep] |
| Pacchetto massimo per canale | 32 KiB | `channel.go:22` [C dep] |
| Window adjust | inviato man mano che l'applicazione legge | `channel.go:369`, `:390` [C dep] |
| Finestra annunciata dalla nave (OpenSSH) | 2 MiB (`CHAN_TCP_WINDOW_DEFAULT` = 64 × 32 KiB) | [V] |

**Direzione.**
- La finestra di sish limita i dati **dalla nave verso sish**, cioè l'uplink della nave: i download dei visitatori.
- La finestra di OpenSSH sulla nave limita i dati **da sish verso la nave**, cioè il downlink: gli upload dei visitatori.

Throughput massimo **per canale** = finestra / RTT effettivo, coda compresa (calcolo in App. A.1):

| RTT effettivo | Tetto per canale |
|---|---|
| 50 ms | ≈ 335 Mbit/s |
| 150 ms | ≈ 112 Mbit/s |
| 300 ms | ≈ 56 Mbit/s |
| 600 ms | ≈ 28 Mbit/s |
| 1 s | ≈ 17 Mbit/s |

**Lettura:**
- Con un uplink tra 5 e 40 Mbit/s il tetto si raggiunge solo con RTT effettivi oltre ~0,4 s (a 40 Mbit/s) o ~3,4 s (a 5 Mbit/s). In pratica succede solo con bufferbloat o con 5G congestionato. La finestra è quindi un limite **secondario**.
- Ridurre la coda (§4.2) alza anche il tetto per stream, perché l'RTT effettivo scende.
- Allargare la finestra di sish richiede una patch a x/crypto (C9, P2). Serve solo all'uplink, e solo con uplink veloce e RTT alto (es. ≥ 30 Mbit/s con 600 ms).
- Per il downlink conta la finestra di OpenSSH sulla nave, che sish non può cambiare. Un client con finestre dinamiche (HPN-SSH) è un'opzione da valutare [V].

La finestra fa anche da **limite di memoria**:
- sish bufferizza al più 2 MiB per canale quando il consumatore non legge, ad esempio un visitatore lento [C-likely];
- con molti download lenti in parallelo il prodotto canali × 2 MiB entra nel dimensionamento della RAM.

### 3.2 Una sola connessione TCP per nave

- **Un flusso TCP, una finestra di congestione.** Tutti i forward della nave sono multiplexati in una connessione TCP (x/crypto `mux`): HTTP, TCP, alias e keepalive.
  - Ogni perdita, ad esempio durante un handover, rallenta **tutti** i tunnel insieme: CUBIC riduce la finestra del 30 % a ogni evento di perdita.
  - Ogni segmento perso blocca **tutti** i canali fino alla ritrasmissione (head-of-line blocking): almeno 1 RTT, e almeno 200 ms se scatta l'RTO.
- **Nessuna priorità tra canali.**
  - x/crypto non prioritizza: i pacchetti dei canali si alternano in blocchi da 32 KiB.
  - I dati interattivi aspettano dietro tutto ciò che è già nel buffer di invio del kernel (§4.2).
- **Mitigazioni senza codice:**
  - BBR sui sender (la nave per l'uplink, sslh sul VPS per il downlink): non tratta ogni perdita come congestione;
  - AQM e `tcp_notsent_lowat` (§4.2);
  - **connessioni SSH separate** per i servizi pesanti, cioè più unit autossh per nave. Finestre e HOL restano separati, al costo di 2-3 MB/giorno di keepalive in più per connessione (BEST_PARAMETERS :155).
- **Mitigazioni con codice:** nessuna leva semplice in sish. Il multiplex è intrinseco a SSH, e un trasporto senza HOL (es. QUIC) è fuori perimetro.

### 3.3 Buffer TCP del kernel e BDP aggregato

I default di Linux sono `tcp_rmem` max 6 MiB e `tcp_wmem` max 4 MiB.

- **Un solo canale:** il limite che conta è la finestra SSH di 2 MiB.
- **Più canali in parallelo:** il BDP aggregato può superare i buffer del kernel. Esempi [stima]:

| Direzione | Banda × RTT | BDP | Effetto con i default |
|---|---|---|---|
| downlink (sish → nave) | 200 Mbit/s × 600 ms | 15 MB | `tcp_rmem` della nave limita a ≤ ~80 Mbit/s |
| uplink (nave → sish) | 40 Mbit/s × 600 ms | 3 MB | entro i default |

Con RTT bassi, cioè senza bufferbloat, i default bastano. Il limite morde solo quando la coda gonfia l'RTT.

**Raccomandazione:** `tcp_rmem`/`tcp_wmem` max **16 MiB** sui socket WAN di nave e VPS, ma **solo insieme a `tcp_notsent_lowat`**. Senza, un `wmem` più grande allunga la coda e quindi la latenza.

### 3.4 CPU e copie in sish: non sono il collo di bottiglia

| Voce | Valutazione |
|---|---|
| Cifratura | x/crypto offre AES-GCM e ChaCha20-Poly1305 (`common.go:116-123`) [C dep]. Il cipher lo sceglie il client, secondo il proprio ordine di preferenza. Sul VPS entrambi viaggiano a GB/s [C-likely]. **Sulla nave**, con ARM senza estensioni crittografiche (es. Raspberry Pi 4), ChaCha20 è molto più veloce di AES. |
| Copie | Ogni byte attraversa 1-3 copie userspace in sish, a seconda del percorso. A 1 Gbit/s costano molto meno di un core su un VPS moderno [stima]. |
| Buffer del `Transport` | `ReadBufferSize` e `WriteBufferSize` restano al default di 4 KiB [C stdlib, `transport.go:322-334`]. Le letture grandi aggirano il bufio, quindi l'impatto è basso. Portarli a 32-64 KiB riduce le syscall su scritture piccole e body chunked (C5, guadagno modesto). |
| Buffer della `ReverseProxy` | Senza `BufferPool` ogni risposta alloca 32 KiB (`reverseproxy.go:729`). Pesa sul GC solo con molte richieste al secondo (C5). |
| Rekey | Ogni 1 GiB [C dep, `common.go:458`]. Ogni rekey ferma il flusso per ~1-2 RTT: ≤ ~0,3 % anche a 600 ms di RTT e 20 Mbit/s [stima]. Non abbassare `RekeyLimit`. |
| Lavoro per richiesta e per connessione | Costa microsecondi, ad eccezione dei log verso il client (§4.3). Diventa rilevante solo con migliaia di richieste al secondo, per la contesa su `routesLock`. Comprende: 2 controlli del filtro IP; `MatchHTTPHolder`, che scorre tutti gli holder HTTP; `ListenerOwner`, che a ogni connessione TCP scorre le connessioni SSH dell'holder (`state.go:308`, `:480`); slog con `AddSource`; dati della console (clone degli header, base64, JSON, history sotto il `routesLock` globale). |

### 3.5 Console e log: costi che toccano la banda

**Store-and-forward dei body** (B-12) [C]:

| `service-console-max-content-length` | Comportamento |
|---|---|
| `-1` | Ogni risposta e ogni body di richiesta viene letto **per intero** prima dell'inoltro (`proxy.go:281-288`, `:329-351`): niente streaming, e il TTFB coincide con la durata del trasferimento. |
| Default `1 MiB` | Stesso comportamento sotto 1 MiB. |
| **Produzione `0`** | Nessun buffering con lunghezza nota; con chunked costa solo un mutex per `Read`. **Va mantenuto.** |

**Ispezione WebSocket**, attiva in produzione: `admin-console` è accesa e `service-console-websocket-messages` vale **200 di default** (`cmd/sish.go:148`).
- Costo per ogni messaggio WS:
  - parsing dei frame;
  - per i messaggi compressi, buffering fino a 8 MiB e inflate fino a 64 MiB;
  - JSON e base64;
  - `BroadcastEvent` sotto il `routesLock` globale.
- Con WebSocket ad alto rate (telemetria, dashboard) è CPU sul percorso dei dati, in contesa con tutti gli altri tunnel.
- **Rimedio:** `--service-console-websocket-messages=0`.

**History della console** (25 richieste per route, anche senza spettatori):
- costa memoria (fino a 64 MiB per route, 512 MiB in totale), marshal e lock;
- `--service-console-history=0` elimina la memoria; marshal e lock restano.

### 3.6 Byte sui link a consumo

| Sorgente | Direzione | Volume | Note |
|---|---|---|---|
| `log-to-client` | sish → nave | ~150-400 B per evento, più ~90-100 B di overhead SSH e TCP/IP e l'ACK di ritorno [stima] | Un evento per **ogni** richiesta HTTP, connessione TCP o connessione alias. Esempio: 100k richieste/giorno → ~25-50 MB/giorno [stima]. Sui link a consumo (BEST_PARAMETERS :737) conviene disattivarlo (S4). |
| Errore di `OpenChannel` | sish → nave | 1 riga per connessione | Inviata **anche senza** `--log-to-client` (`requests.go:553`) [C]. Se il servizio della nave è giù, un visitatore che martella la porta genera traffico verso la nave. |
| Keepalive: `keepalive@sish` ogni 10 s, più `ServerAlive` del client | entrambe | ~2-3 MB/giorno per connessione | BEST_PARAMETERS :155 |
| Compressione SSH | — | **non disponibile** | x/crypto negozia solo `none` (`common.go:322`, `handshake.go:506-507`) [C dep]. `Compression yes` (BEST_PARAMETERS :255) non ha effetto. |
| Compressione applicativa | nave → visitatore | −60-80 % sul testo [stima] | gzip/brotli **nel server web della nave**. nginx sul VPS comprime solo verso i visitatori, quindi non riduce il traffico sul satellite. |

---

## 4. Latenza

### 4.1 Setup: connessione SSH, forward, canali

| Fase | Costo | Dove | Leva |
|---|---|---|---|
| Handshake SSH (kex e autenticazione) | ~5 RTT con chiave, ~4 con password; tetto di 5 s (`cleanup-unauthed-timeout`) | `sshmuxer.go:298-322` [C] | `--cleanup-unauthed-timeout=30s` (B-04) |
| Forward con `-N` | Ogni forward attende 1 s, perché nessuno chiude `Exec` (`requests.go:121-125`). Il primo forward blocca poi il ciclo delle richieste su `SendMessage` (`requests.go:520`) finché, a 2 s, non parte il drain di `checkSession` (`handle.go:65-73`; B-03, B-28). Totale ≈ **N+1 s** per N ≥ 2 forward | [C] | client `-n -T` (N7); codice C1, C3 |
| Forward con `-n -T` | `Exec` si chiude all'arrivo della richiesta `shell` (`channels.go:128-138`), ≈ 1,5 RTT dopo l'autenticazione. Da lì i forward sono immediati | [C]; tempi di OpenSSH [C-likely] | — |
| `verifyDNS` per bind HTTP (utenti a chiave) | 1 lookup TXT sincrono: decine di ms, fino a 5 s per tentativo se il DNS non risponde | `utils.go:933-953` [C] | `--verify-dns=false` (B-15) |
| Nuova connessione TCP del visitatore, o nuova connessione del pool HTTP | **+1 RTT** (`OpenChannel`, senza timeout) | `requests.go:551` [C] | pool HTTP caldo (N12); nessuna leva per il TCP (intrinseco) |
| Connessione alias da `-J`, `-W` o `-L … -N` | **+1 s** fisso, più 1 RTT di `OpenChannel` | `channels.go:466-467` [C] | operatori con sessione (§5.4); codice C3 |
| Riconnessione dopo un cambio di IP | ~60-75 s (BEST_PARAMETERS §1.3), più il setup sopra | — | bilanciamento server/client già documentato |

**Esempio** con 3 forward, RTT 60 ms e autenticazione a chiave [stima, App. A.4]:

| Client | Calcolo | Totale |
|---|---|---|
| `-N` | 5 × 0,06 + 4 s | ≈ **4,3 s** |
| `-n -T` | 6,5 × 0,06 | ≈ **0,4 s** |

La differenza si paga a ogni riconnessione, ma solo dove si usa `-N`: in BEST_PARAMETERS è la modalità B (`autossh -f -N`, §5.4), mentre gli esempi systemd (§6.3) e Docker (§7.5-7.6) usano già `-n -T`. **Con `-n -T` l'output della sessione deve finire su un sink che non blocca** (B-03, N7).

**Pool HTTP verso la nave.**
- Configurazione: `MaxIdleConnsPerHost: 64`, `IdleConnTimeout` di 90 s con `--idle-connection=false`.
- A regime le richieste riusano connessioni (e canali) già aperti.
- Una raffica di richieste parallele apre più canali, ciascuno con 1 RTT, in parallelo.
- Se il backend della nave chiude le connessioni inattive prima di 90 s, ad esempio con un keep-alive di 5 s:
  - ogni richiesta dopo una pausa paga un nuovo `OpenChannel`;
  - compaiono 502 sporadici sui POST (B-13).
- Il rimedio senza codice è un keep-alive del backend oltre 90 s (N12); quello con codice, un `IdleConnTimeout` configurabile (C5).

### 4.2 A regime: coda sull'uplink della nave

**Meccanismo.** Con l'uplink saturo (backup, video, download di un visitatore) i dati si accumulano in tre punti:
1. nel buffer di invio del socket WAN del client ssh (autotuning fino a 4 MiB);
2. nella qdisc;
3. nel buffer del modem o della dish.

Il ritardo di coda vale circa byte in coda / banda: 4 MiB a 20 Mbit/s ≈ **1,7 s** [calcolo, App. A.2].
- Tutti i canali multiplexati aspettano dietro questa coda: SSH interattivo, piccole richieste HTTP e la risposta a `keepalive@sish`.
- È anche il meccanismo di B-05: oltre ~50 s di coda, la connessione viene chiusa.

**Leve, sulla nave salvo diversa indicazione:**

| Leva | Effetto | Dove si applica |
|---|---|---|
| `net.ipv4.tcp_notsent_lowat=131072` | Limita a 128 KiB i dati *non ancora inviati* nel socket. OpenSSH alterna meglio i canali e la coda nel kernel si accorcia | netns del client ssh (host, o container con rete bridge) [V deployment] |
| AQM: CAKE (o fq_codel) sull'uscita WAN, con shaping al 90-95 % dell'uplink. Con la banda variabile di Starlink e 5G serve uno shaping adattivo (es. `cake-autorate`) [V] | Sposta la coda dal modem, che non si controlla, alla nave, che la gestisce: latenza sotto carico di decine di ms invece di centinaia [stima] | gateway o host della nave |
| BBR + `fq` | Meno coda di CUBIC e più throughput con perdite casuali [stima] | netns del client ssh e host della nave |
| `tcp_slow_start_after_idle=0` | Mantiene la finestra di congestione tra una raffica e l'altra (App. A.3) | netns del client ssh; sul VPS, netns di sslh |
| `tcp_mtu_probing=1` | Evita gli stalli da black hole PMTU su reti cellulari o tunnel con MTU < 1500 [V] | nave e VPS |
| Classe DSCP | OpenSSH marca le connessioni non interattive come «bulk»: fino alla 9.x il default è `cs1`, che un CAKE `diffserv*` o un router con QoS tratta come Lower Effort [V, dipende da versione e modalità] | client: `IPQoS af21` (un solo valore vale per entrambe le classi), oppure CAKE in `besteffort` |
| Nagle | Se in qualche modalità il client non imposta `TCP_NODELAY`, un pacchetto piccolo può attendere fino a 1 RTT quando ci sono dati in volo [V]. Lato sish Go imposta `TCP_NODELAY` su tutti i socket TCP (`net/tcpsock.go:290`) [C stdlib] | da verificare con la misura M4 (§7) |

**Direzione sish → nave (upload dei visitatori, keepalive, log).**
- Il sender WAN è **sslh** sul VPS, non sish: le stesse leve vanno applicate al netns di sslh [V deployment].
- Il tratto LAN sish → sslh aggiunge al più qualche centinaio di KiB di buffer [C-likely].
- `tcp_notsent_lowat` anche nel netns di sish limita questo tratto (V1).

### 4.3 Percorso critico in sish (HTTP)

1. **Il logger di gin gira prima della fine della risposta** [C].
   - `gin.LoggerWithFormatter` (`httpmuxer.go:158-250`) gira dopo `c.Next()`, ma **prima** che il handler ritorni.
   - Esegue:
     - `slog.Info` sincrono su stdout;
     - con `--log-to-client`, `SendLog` bloccante verso il writer della sessione;
     - `recordRequestBody`;
     - `BroadcastRoute` della console: JSON e history sotto `routesLock`.
   - Con `FlushInterval=100ms` la `ReverseProxy` non forza il flush della coda della risposta: a fine copia il timer viene fermato [C-likely, `reverseproxy.go`]. Quindi **le risposte piccole (< ~4 KiB) partono solo dopo tutto questo lavoro**.
   - Normalmente costa meno di 1 ms. Ci sono però tre casi peggiori:
     - `SendLog` aspetta che il writer della sessione sia libero, cioè che abbia scritto il messaggio precedente sulla connessione SSH della nave: `Messages` non è bufferizzato (`sshmuxer.go:349`) [C]. Con il buffer TCP verso la nave pieno, ad esempio durante l'upload di un visitatore, ogni scrittura attende spazio [C-likely]: con molte richieste al secondo la latenza delle risposte piccole segue la coda in quella direzione.
     - Se il writer è bloccato (B-03), l'attesa è indefinita.
     - I log del server vanno su stdout in modo sincrono: con il driver di log Docker in modalità blocking (il default), un dockerd lento rallenta ogni richiesta [V deployment] (V7).
   - **Fix:** flush esplicito della risposta prima del logging (oppure `FlushInterval: -1`), più log e console asincroni (C1, C4, C6).
2. **`FlushInterval` = 100 ms** (`proxy.go:184`) [C].
   - Le risposte `text/event-stream` e quelle con `ContentLength == -1` (chunked) hanno già il flush immediato [C stdlib, `reverseproxy.go:681-696`].
   - Le risposte di lunghezza nota trasmesse lentamente (file grandi dal link della nave) possono restare fino a 100 ms nel buffer di sish.
   - `-1` elimina il ritardo, al costo di più syscall: trascurabile a queste velocità.
3. **Dati della console a ogni richiesta, anche senza spettatori.** `AddRoute` fa `LoadOrStore`, quindi `BroadcastRoute` non esce mai in anticipo [C].
   - Lavoro: clone degli header, base64, JSON, history.
   - Costo: microsecondi, ma sotto un lock globale.
   - **Fix:** costruire i dati solo con spettatori connessi o con la history attiva (C6).
4. **TCP e alias:** con `--log-to-client`, `SendConnection` viene **prima** del dial (`state.go:321-325`, `channels.go:543-551`) [C]. Vale quanto detto al punto 1: va spostato dopo il dial o reso asincrono (C1).

### 4.4 Liveness e latenza (B-05)

**Meccanismo** (`sshmuxer.go:411-437`) [C]:
- la deadline è assoluta, `interval + timeout` (60 s in produzione);
- viene rinnovata solo all'arrivo della risposta al keepalive;
- una coda sull'uplink più lunga di ~50 s chiude la connessione anche se i dati scorrono.

**Leve:**
- ridurre la coda (§4.2) elimina il problema alla radice;
- lato codice, una liveness basata sull'attività in ricezione (C2).

**Da non fare:**
- abbassare `ping-client-timeout` sotto il ritardo di coda peggiore misurato;
- partire dai default del codice (5 s + 5 s), troppo aggressivi su questi link.

---

## 5. Raccomandazioni in ordine di priorità

Le sezioni 5.1-5.3 e l'Appendice B sono la **sezione di tuning di rete** che manca in BEST_PARAMETERS (B-33).

**Legenda:**
- **P0:** subito, senza codice;
- **P1:** codice piccolo e mirato;
- **P2:** più invasivo.

I guadagni sono sempre [stima], da confermare con §7.

### 5.1 Nave (host o gateway, client) — P0

| ID | Azione | Guadagno atteso | Rischio | Finding |
|---|---|---|---|---|
| N1 | CAKE (o fq_codel) sull'uscita WAN, con shaping al 90-95 % dell'uplink o autorate. Eventualmente anche in ingresso (IFB) per il downlink | latenza sotto carico −100-500 ms; meno disconnessioni | throughput −5-10 % con lo shaping fisso | B-05 |
| N2 | `tcp_notsent_lowat=131072` nel netns del client ssh | i dati interattivi non aspettano MB di coda nel kernel | nessuno rilevante | B-05 |
| N3 | `tcp_slow_start_after_idle=0` | −0,3 s (RTT 100 ms) e −3 s (RTT 600 ms) per una risposta da 1 MiB dopo una pausa. Rilevante con CUBIC: con BBR il kernel potrebbe già saltare questo controllo [V] | burst alla ripartenza, mitigati dal pacing di `fq` | — |
| N4 | BBR (+ `fq`) | throughput più stabile con perdite e handover | BBRv1 può essere aggressivo con gli altri flussi del link condiviso | — |
| N5 | `tcp_rmem`/`tcp_wmem` max 16 MiB, solo insieme a N2 | più canali in parallelo ad alto RTT | RAM per socket | — |
| N6 | `tcp_mtu_probing=1` | evita gli stalli PMTU | nessuno | — |
| N7 | Client `-n -T` invece di `-N` anche nella modalità B (`autossh -f -N`, BEST_PARAMETERS :456, :522, :568; systemd e Docker usano già `-n -T`), con l'output su un sink che non blocca: con `autossh -f` l'output va perso (BEST_PARAMETERS :449) [C-likely]; in Docker serve `mode: non-blocking` (B.2); journald [V] | setup da ≈ N+1 s a ≈ 1,5 RTT | con `--log-to-client` e un sink che blocca, stallo dei tunnel (B-03) | B-03, B-28 |
| N8 | `IPQoS af21`, oppure CAKE in `besteffort` | evita la deprioritizzazione `cs1` [V] | nessuno | — |
| N9 | Cipher: su ARM tenere ChaCha20 per primo, il default di OpenSSH almeno fino alla 9.x [V]; su x86 anteporre `aes128-gcm@openssh.com`. Il cipher negoziato si vede con `ssh -v` (riga `kex: … cipher:`) | CPU della nave più bassa | nessuno | — |
| N10 | Compressione HTTP (gzip/brotli) nei servizi web della nave | −60-80 % di byte sul satellite per il testo | CPU della nave (bassa) | — |
| N11 | Servizi pesanti (backup, video) su una connessione SSH separata, cioè una seconda unit autossh | isola HOL e congestione dagli altri tunnel | +2-3 MB/giorno di keepalive; più nomi da gestire | — |
| N12 | Keep-alive HTTP dei servizi della nave oltre 90 s (es. nginx `keepalive_timeout 120s`; Node.js `server.keepAliveTimeout`) | pool caldo: niente `OpenChannel` dopo le pause, meno 502 | connessioni inattive in più sulla nave | B-13 |

### 5.2 VPS (host, sslh, nginx, container sish) — P0 [V deployment]

| ID | Azione | Guadagno atteso | Finding |
|---|---|---|---|
| V1 | BBR + `fq`, `tcp_slow_start_after_idle=0`, `tcp_notsent_lowat=131072`, `tcp_mtu_probing=1` nei netns di **sslh** (sender verso le navi, e verso i visitatori HTTPS se multiplexa il TLS), di **nginx** e di **sish** (sender delle porte 45000-45004 e del tratto verso sslh) | stessa logica della nave, nella direzione sish → nave e verso i visitatori | B-05 |
| V2 | Buffer max 16 MiB, solo insieme a V1 | downlink verso la nave ad alto RTT | — |
| V3 | nginx: `proxy_request_buffering off` nelle location con upload | gli upload grandi passano in pipeline verso la nave, senza attendere l'upload completo | — |
| V4 | nginx: `proxy_buffering on` (default) per i download; `off`, o `X-Accel-Buffering: no` dal backend, per SSE e streaming | il canale verso la nave si libera alla velocità della nave, e lo streaming non viene trattenuto | — |
| V5 | nginx: `proxy_read_timeout` / `proxy_send_timeout` ≥ latenza peggiore della nave (es. 300 s); `client_max_body_size` esplicito (il default di 1 MiB rifiuta gli upload più grandi) | meno 504 e 413 spuri | — |
| V6 | nginx: HTTP/2 verso i visitatori, TLS 1.3 con session resumption | meno RTT per i visitatori | — |
| V7 | Container sish: `--ulimit nofile=1048576:1048576`; log con `--log-opt mode=non-blocking`, `max-buffer-size` e rotazione (`max-size`, `max-file`) | margine sui fd (App. A.5); i log non bloccano le richieste (§4.3), al prezzo di perdere righe quando il buffer è pieno | B-01, B-02 |
| V8 | Opzionale: `proxy_cache` di nginx solo per percorsi statici e pubblici delle navi, escludendo le richieste con `Authorization` o cookie | i contenuti ripetuti non attraversano il satellite | — |

### 5.3 Flag del server sish — P0

| ID | Flag | Motivo | Finding |
|---|---|---|---|
| S1 | `--verify-dns=false` | toglie un lookup sincrono da ogni bind HTTP | B-15 |
| S2 | `--cleanup-unauthed-timeout=30s` | handshake ad alto RTT | B-04 |
| S3 | `--service-console-websocket-messages=0` | niente parsing, inflate e JSON per ogni messaggio WS | B-12 |
| S4 | `--log-to-client=false`, oppure tenerlo solo con N7 | byte a consumo e percorso critico | B-03 |
| S5 | Mantenere `--idle-connection=false` e `--service-console-max-content-length=0` | splice; nessuno store-and-forward | — |
| S6 | Valutare `--service-console-history=0`, e la console spenta quando non serve | memoria e lock | B-12 |
| S7 | Valutare `--https=false --proxy-ssl-termination=true` dietro nginx, se il :443 di sish non riceve traffico [V deployment] | spegne listener :443, certmagic e watcher dei certificati (`httpmuxer.go:437-459`) [C]; gli URL `https://` restano (`httphandler.go:174`) [C]; `force-https` diventa un no-op (`httpmuxer.go:273`), quindi i redirect vanno fatti in nginx. Con `--service-console` il link della console diventerebbe `http://` (`httphandler.go:128`) | B-14 |

### 5.4 Operatori — P0

- Gli `-L` verso gli alias vanno usati **con una sessione** e non con `-N`. Va bene `ssh -L …` con la shell, oppure `-n -T` con un comando di attesa. Con `-N` ogni connessione locale paga +1 s.
- Con ProxyJump (`-J`) e `-W` l'attesa di +1 s per connessione resta finché non si interviene sul codice (C3).

### 5.5 Cose da NON fare

- **Non abbassare `ping-client-timeout`** per avere un failover più rapido: sui link carichi aumenta le disconnessioni (B-05).
- **Non abbassare `ServerAliveInterval × ServerAliveCountMax`** sul client per accelerare il failover: va rispettata la regola `T_server ≤ T_client` (BEST_PARAMETERS :51).
- **Non contare su `Compression yes`**: non ha effetto (§3.6).
- **Non usare `--service-console-max-content-length=-1`**: store-and-forward e memoria illimitata.
- **Non attivare `--idle-connection=true`**:
  - disattiva lo splice;
  - chiude i tunnel inattivi dopo 5 s;
  - riduce l'idle del pool a 2,5 s.
- **Non aumentare `tcp_wmem` senza `tcp_notsent_lowat`**: più buffer vuol dire più coda, quindi più latenza.

### 5.6 Codice sish

**P1 — interventi piccoli e mirati:**

| ID | Intervento | Dove | Guadagno |
|---|---|---|---|
| C1 | Log al client asincroni: `Messages` bufferizzato con drop e contatore; `SendConnection` dopo il dial; log di gin dopo il flush della risposta | `conn.go:72-131`, `state.go:321-322`, `channels.go:543-551`, `httpmuxer.go:216-227`, `requests.go:520`, `:553` | percorso critico libero; elimina lo stallo di B-03 e il blocco dei primi 2 s (B-28) |
| C2 | Liveness basata sulla ricezione: la read deadline si estende a ogni `Read` riuscita | `sshmuxer.go:411-437` | niente disconnessioni sotto carico (B-05) |
| C3 | Attese di 1 s solo quando servono. Prima un breve periodo (es. 200 ms) per l'eventuale apertura di una sessione; se la sessione c'è, attesa di `Exec` fino a 1 s (configurabile); senza sessione, si procede subito | `channels.go:466-467`, `requests.go:121-125` | −1 s per connessione alias senza sessione; setup `-N` da N+1 s a ~0,2 s (insieme a C1) |
| C4 | `FlushInterval: -1`, oppure flush esplicito a fine proxy | `proxy.go:184` | fino a −100 ms sugli stream di lunghezza nota; le risposte piccole non aspettano il logging |
| C5 | `Transport` con `ResponseHeaderTimeout`, `MaxConnsPerHost`, buffer da 32-64 KiB e `IdleConnTimeout` configurabile; `BufferPool` per la `ReverseProxy` | `proxy.go:59-69`, `:181-184` | robustezza; meno 502 (B-13, B-27); meno syscall e allocazioni |
| C6 | Console fuori dal percorso caldo: dati costruiti solo con spettatori connessi o history attiva; lock per route; nessun inflate WebSocket con limite 0 | `console.go:618-690`, `proxy.go:270-306`, `websocket.go:18-70`, `wsinspect` | meno CPU e contesa (B-12) |
| C7 | `verifyDNS` con contesto, timeout di ~2 s e cache | `utils.go:933-953` | setup prevedibile (B-15) |
| C8 | Metriche e pprof dietro un flag (§6) | nuovo | misurabilità |

**P2 — interventi più invasivi:**

| ID | Intervento | Guadagno | Costo |
|---|---|---|---|
| C9 | Finestra SSH più ampia, o dinamica, lato server (patch o fork di x/crypto) | solo per l'uplink della nave, con uplink veloce e RTT alto (§3.1) | manutenzione di un fork |
| C10 | Forward TCP senza il salto unix: dal listener TCP direttamente all'`OpenChannel` | −2 fd e −2 goroutine per connessione; la latenza cambia poco | refactoring di `Handle` e `handleRemoteForward` |
| C11 | Canali HTTP pre-aperti verso la nave | −1 RTT sulla prima richiesta dopo una pausa | complessità; N12 ottiene quasi lo stesso senza codice |

---

## 6. Osservabilità da aggiungere

Oggi non esistono metriche, pprof o expvar [C, grep]. L'unico dato disponibile è `runtime.NumGoroutine()`, solo in modalità debug (`sshmuxer.go:107`, `:175`) [C].

Senza metriche non si possono verificare i guadagni, né accorgersi in produzione di B-01, B-02 o B-03.

**Metriche proposte** (Prometheus su un listener interno, oppure expvar):

| Metrica | Perché |
|---|---|
| **RTT del keepalive per nave**: tempo tra `SendRequest("keepalive@sish")` e la risposta (`sshmuxer.go:427`) | **Gratis**: sish fa già questa richiesta a ogni tick. Dà per ogni nave una serie temporale dell'RTT, coda compresa: un indicatore diretto del bufferbloat e del rischio B-05 |
| Latenza di `OpenChannel` per nave (istogramma) | RTT più la connect locale sulla nave; rileva i servizi giù |
| Byte in/out per tunnel e per nave | capacità e link a consumo |
| TTFB e durata delle richieste HTTP per tunnel (istogramma) | latenza percepita |
| Tempo di blocco di `SendMessage`; messaggi scartati | B-03 |
| Errori di accept per listener; numero di loop `Handle` attivi | B-01, B-02 |
| fd aperti, goroutine, heap | leak; dimensionamento di `ulimit` |
| Messaggi scartati dalla console (il contatore `dropped` esiste già); dimensione della history | B-12 |
| Durata dell'handshake SSH; handshake abortiti da `cleanup-unauthed` | B-04 |
| Disconnessioni per timeout del ping | B-05 |

**pprof:** dietro un flag e solo su localhost, per i profili CPU e heap durante le misure di §7.

---

## 7. Piano di misura Starlink / 5G

**Obiettivi:**
1. fissare il baseline reale, che manca in BEST_PARAMETERS §1.4;
2. validare le stime di questo documento;
3. scegliere i valori di N1-N5 e V1-V4.

### 7.1 Matrice delle condizioni

| Asse | Valori |
|---|---|
| Link | laboratorio (§7.2) · Starlink a riposo · Starlink carico · 5G buono · 5G congestionato · failover tra Starlink e 5G |
| Configurazione | baseline attuale (BEST_PARAMETERS §2.1) · + flag S1-S4 · + nave N1-N4 · + VPS V1-V4 · tutto |
| Client | `-N` · `-n -T` (con sink non bloccante) |

### 7.2 Prima in laboratorio

Lo stesso schema del test di B-05 permette di confrontare le configurazioni prima di andare in mare: una nave e un VPS di prova separati da un router con netem.

```sh
# Router di laboratorio, interfaccia verso il VPS (= uplink della nave):
# 20 Mbit/s, RTT ~60 ms, 0,5 % di perdite, buffer profondo
# (4000 pacchetti ≈ 6 MB ≈ 2,4 s di coda a 20 Mbit/s: bufferbloat)
tc qdisc replace dev lab-up root netem delay 30ms rate 20mbit loss 0.5% limit 4000
# Stessa cosa, con il rate del downlink, sull'interfaccia verso la nave.

# Host "nave", per provare N1: CAKE appena sotto il rate di netem,
# così la coda resta sulla nave e non nel "modem"
tc qdisc replace dev eth0 root cake bandwidth 18mbit besteffort
```

Note:
- Con il jitter (`delay 30ms 10ms`) netem può riordinare i pacchetti: va aggiunto con cautela [V].
- Gli handover di Starlink si emulano cambiando `delay` e `loss` ogni ~15 s con uno script [V].

### 7.3 Misure

| ID | Misura | Strumento o comando (indicativo) | Metrica |
|---|---|---|---|
| M0 | Link nudo nave ↔ VPS, fuori dal tunnel | `iperf3 -c <vps> -t 60 [-R] [-P 1/4]`; `flent rrul -H <vps>` | capacità per direzione; RTT a riposo e sotto carico; perdite |
| M1 | Throughput di un forward TCP | `iperf3 -s` sulla nave, esposto con `-R 45003:localhost:5201`; poi `iperf3 -c sish.adiprint.it -p 45003 -t 60 [-R] [-P 1/4/8]` da un host esterno | throughput per stream e aggregato; confronto con M0 e con il tetto della finestra (App. A.1) |
| M2 | HTTP attraverso il tunnel | `curl -o /dev/null -w '%{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{speed_download}\n' https://<tunnel>/file-{4k,1m,50m}`, a freddo (dopo 2 min di pausa) e a caldo | TTFB e durata; effetto di slow start e pool |
| M3 | Bufferbloat e HOL dentro il tunnel | mentre M1 satura il tunnel: GET ripetute di una risorsa minuscola sulla stessa connessione (`curl` con più URL sulla riga di comando) e, sulla nave, `ss -tin dst <vps>` sul socket SSH (`rtt`, `notsent`, `cwnd`) | aumento di latenza sotto carico, prima e dopo N1-N4 |
| M4 | Interattività | servizio di eco TCP sulla nave (es. `socat TCP-LISTEN:7007,fork EXEC:cat`) dietro un forward; un client invia 1 byte ogni 100 ms e misura l'eco, a riposo e con M1 attivo | latenza dei pacchetti piccoli; verifica Nagle e `IPQoS` |
| M5 | Setup | ssh con 1, 3 e 5 forward, con `-N` e con `-n -T`: tempo dall'avvio all'ultima riga `remote forward success` di `ssh -v` e alla prima risposta 200 attraverso il tunnel | conferma di N+1 s contro ~1,5 RTT |
| M6 | Alias | `time ssh -J sish barca1-ssh true`, 20 volte; confronto con lo stesso target via `-L` su una sessione già aperta | conferma dell'attesa di +1 s (C3) |
| M7 | Stabilità sotto carico | 8 upload paralleli dalla nave per 30 min (es. `iperf3 -R -P 8` attraverso M1) | disconnessioni per timeout del ping (B-05): devono essere 0 |
| M8 | Byte a consumo | contatori nftables sul flusso SSH della nave per 24 h, con e senza `--log-to-client` | MB/giorno |
| M9 | Lato sish | `ss -tin` sui socket WAN; `tc -s qdisc`; metriche di §6, se presenti; pprof CPU durante M1 e M2 | conferma che sish non è il collo di bottiglia |

### 7.4 Criteri di accettazione (proposta)

- Aumento di latenza sotto carico (M3) **< 50 ms** con N1-N4 attivi.
- Throughput di un singolo stream nel tunnel (M1) **≥ 80 %** di min(link nudo M0; 2 MiB / RTT misurato).
- **Nessuna** disconnessione in M7.
- Con `-n -T`, forward pronti (M5) entro **handshake + 2 RTT**.
- Risultati registrati in BEST_PARAMETERS §1.4, con data, link e configurazione.

---

## Appendice A — Calcoli

### A.1 Tetto per canale = finestra / RTT

Finestra = 2 MiB = 16 777 216 bit.

| RTT | Mbit/s |
|---|---|
| 50 ms | 335,5 |
| 100 ms | 167,8 |
| 150 ms | 111,8 |
| 300 ms | 55,9 |
| 600 ms | 28,0 |
| 1 s | 16,8 |

RTT oltre il quale la finestra diventa il limite = 16,78 Mbit / uplink:
- 40 Mbit/s → 0,42 s;
- 20 Mbit/s → 0,84 s;
- 5 Mbit/s → 3,4 s.

### A.2 Ritardo di coda = byte in coda / banda

| Byte in coda | Banda | Ritardo |
|---|---|---|
| 4 MiB (`tcp_wmem` max di default) | 20 Mbit/s | 1,68 s |
| 4 MiB | 1 Mbit/s | 33,6 s |
| 4 MiB | 0,5 Mbit/s | **67 s**, oltre la deadline di 60 s di B-05 |
| 128 KiB (`tcp_notsent_lowat`) | 20 Mbit/s | 52 ms |

Le righe a 1 e 0,5 Mbit/s coincidono con la tabella di B-05.

### A.3 Slow start dopo inattività

**Ipotesi:**
- finestra iniziale di 10 segmenti × 1448 B ≈ 14,5 KB, che raddoppia a ogni RTT;
- nessuna perdita;
- uplink a 20 Mbit/s (2,5 MB/s);
- risposta da 1 MiB.

**Finestra azzerata, RTT 100 ms (BDP 250 KB):**
- in 5 RTT si inviano 14,5 × 31 ≈ 450 KB e la finestra raggiunge il BDP;
- il resto (~600 KB) passa alla velocità del link in ~0,24 s;
- totale ≈ 0,5 + 0,24 + 0,05 ≈ **0,8 s**.

**Finestra azzerata, RTT 600 ms (BDP 1,5 MB):**
- servono 7 giri (14,5 × 127 KB ≥ 1 MiB), cioè 6 giri pieni più una coda;
- totale ≈ 3,6 + 0,05 + 0,3 + 0,3 (andata della richiesta) ≈ **4,2 s**.

**Finestra conservata:** mezzo RTT per la richiesta, più 0,42 s di serializzazione di 1 MiB, più mezzo RTT di propagazione:

| RTT | Finestra azzerata | Finestra conservata | Differenza |
|---|---|---|---|
| 100 ms | ~0,8 s | ~0,5 s | ~0,3 s |
| 600 ms | ~4,2 s | ~1,0 s | ~3 s |

**Comportamento del kernel.**
- Con `tcp_slow_start_after_idle=1` (default) Linux dimezza la finestra per ogni RTO di inattività, fino alla finestra iniziale [C-likely, RFC 2861].
- I keepalive ogni 10-15 s non lo evitano: l'intervallo tra due keepalive supera di molto l'RTO.
- Con le CC che gestiscono da sé la ripartenza (BBR) il controllo potrebbe non applicarsi [V].

### A.4 Tempo di setup dei forward

| Client | Formula |
|---|---|
| `-N` | handshake (~5 RTT) + 1 s (primo forward) + 1 s (`SendMessage` fino al drain a 2 s) + 1 s × (N − 1) = **5 RTT + N + 1 s**, per N ≥ 2 |
| `-n -T` | handshake (~5 RTT) + ~1,5 RTT (apertura della sessione e richiesta `shell`) + ε × N = **~6,5 RTT** |

Con `-n -T` l'attesa del forward termina all'arrivo della `shell`, cioè ~1 RTT dopo il forward. La formula vale quindi finché l'RTT resta sotto ~1 s. Oltre, scatta il timeout di 1 s e, con opzioni exec, la race di B-06 (BEST_PARAMETERS §9.2).

### A.5 File descriptor, per dimensionare `nofile`

| Elemento | Fd |
|---|---|
| Connessione TCP di un visitatore | 3 (TCP, unix lato client, unix lato server) |
| Connessione del pool HTTP | 2 (unix) |
| Connessione nginx → sish | 1 (keepalive condiviso) |
| Connessione SSH di una nave | 1, più 1 listener unix per forward e 1 listener TCP per porta |

**Esempio:** 2000 connessioni TCP concorrenti + 500 del pool + 100 navi × (1 + 5) ≈ **7600 fd**.

---

## Appendice B — Configurazioni d'esempio

> Esempi da adattare e validare con §7. Tutto ciò che riguarda nginx, sslh, Docker e gli host è [V deployment]: le configurazioni reali non sono nel repo.

### B.1 Nave: sysctl e qdisc

```sh
# /etc/sysctl.d/90-sish-tunnel.conf  (host della nave)
net.core.default_qdisc = fq                # pacing per BBR; lo shaping CAKE va sull'interfaccia WAN
net.ipv4.tcp_congestion_control = bbr      # [V] richiede il modulo tcp_bbr
net.ipv4.tcp_notsent_lowat = 131072
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 131072 16777216
net.ipv4.tcp_wmem = 4096 16384 16777216

# Uscita WAN (interfaccia verso la dish o il router 5G, oppure sul gateway della nave):
# shaping al ~90-95 % dell'uplink misurato; con banda variabile valutare cake-autorate.
tc qdisc replace dev wan0 root cake bandwidth 18mbit besteffort
```

### B.2 Nave: container client

Rispetto all'esempio di BEST_PARAMETERS §7.6 cambiano solo `logging` e `-o IPQoS=af21`:
- con `network_mode: host` valgono i sysctl dell'host (B.1);
- con la rete host Docker non accetta `sysctls: net.*` [C-likely];
- con la rete bridge, invece, i sysctl per netns si passano nella sezione `sysctls:` del servizio.

```yaml
services:
  sish-barca1:
    image: sish-client:latest
    container_name: sish-barca1
    network_mode: host            # valgono i sysctl dell'host (B.1)
    restart: always
    logging:
      driver: json-file
      options:
        mode: non-blocking        # B-03: ssh non si blocca se il logging rallenta
        max-buffer-size: "4m"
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
      -o IPQoS=af21
      -R barca1:80:localhost:8080
      -R 45001:localhost:5432
      -R barca1-ssh:22:localhost:22
      sish.adiprint.it
```

Note:
- Con systemd gli esempi di BEST_PARAMETERS §6.3 usano già `-n -T`: basta aggiungere `-o IPQoS=af21` a `SSH_ARGS`.
- Per N9, sulle navi x86 si può aggiungere `-o Ciphers=aes128-gcm@openssh.com,chacha20-poly1305@openssh.com`; su ARM conviene il default di OpenSSH.

### B.3 VPS: sysctl, container, nginx

```sh
# host del VPS (sysctl globali)
net.core.default_qdisc = fq
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216

# container sslh / nginx / sish: sysctl per netns e limiti
# (bbr richiede il modulo tcp_bbr sull'host; tcp_rmem/tcp_wmem sono per netns da Linux 4.15 [V])
docker run … --sysctl net.ipv4.tcp_congestion_control=bbr \
             --sysctl net.ipv4.tcp_notsent_lowat=131072 \
             --sysctl net.ipv4.tcp_slow_start_after_idle=0 \
             --sysctl net.ipv4.tcp_mtu_probing=1 \
             --sysctl net.ipv4.tcp_rmem='4096 131072 16777216' \
             --sysctl net.ipv4.tcp_wmem='4096 16384 16777216' \
             --ulimit nofile=1048576:1048576 \
             --log-opt mode=non-blocking --log-opt max-buffer-size=4m \
             --log-opt max-size=50m --log-opt max-file=5 …
```

```nginx
# location che inoltrano a sish (:80)
location / {
    proxy_pass http://sish;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;   # variabile del map esistente (BEST_PARAMETERS :183), nome [V deployment]
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;     # sovrascrive, non accoda: B-10
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_request_buffering off;                       # upload in pipeline verso la nave
    proxy_buffering on;                                # off (o X-Accel-Buffering: no) per SSE e streaming
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;
    client_max_body_size 0;                            # oppure un limite esplicito
}
```

### B.4 Server sish (da aggiungere al comando di BEST_PARAMETERS §2.1)

```sh
--verify-dns=false \
--cleanup-unauthed-timeout=30s \
--service-console-websocket-messages=0 \
--log-to-client=false     # oppure lasciarlo attivo, solo con le navi su sink non bloccanti (N7)
```
