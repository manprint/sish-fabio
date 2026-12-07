# BUG ASSESSMENT — sish-fabio (fork privato di sish) — 07/12/2026

> Revisione QA del codice su `main` @ `9cf229f`. Il lavoro è solo di analisi: nessun file del repo è stato modificato, a parte l'aggiunta di questo documento e di `PERFORMANCE_ASSESSMENT_07122026.md`.
> Tutti i riferimenti `file:riga` si riferiscono a `9cf229f`.
>
> **Stato dei fix:** i finding sono stati corretti dopo questa analisi. Il registro (cosa è cambiato, dove, quali test) è in `BUG_FIXES_07122026.md`.

## Indice

0. [Sintesi esecutiva](#0-sintesi-esecutiva)
1. [Perimetro, metodo, legenda](#1-perimetro-metodo-legenda)
2. [Contesto: topologia, profilo di produzione, matrice di copertura](#2-contesto-topologia-profilo-di-produzione-matrice-di-copertura)
3. [Finding a severità Alta](#3-finding-a-severità-alta)
4. [Finding a severità Media](#4-finding-a-severità-media)
5. [Finding a severità Bassa](#5-finding-a-severità-bassa)
6. [Informativi: hardening, osservabilità, packaging, documentazione](#6-informativi-hardening-osservabilità-packaging-documentazione)
7. [Catene di guasto composte](#7-catene-di-guasto-composte)
8. [Lacune nei test e piano di regressione](#8-lacune-nei-test-e-piano-di-regressione)
9. [Azioni immediate senza modifiche al codice](#9-azioni-immediate-senza-modifiche-al-codice)
- [Appendice A — Codice dei test di riproduzione](#appendice-a--codice-dei-test-di-riproduzione)
- [Appendice B — Comandi ed esiti](#appendice-b--comandi-ed-esiti)

---

## 0. Sintesi esecutiva

**Il codice Go del fork coincide con l'upstream di base `a4fd30f`.** `git diff --stat a4fd30f..HEAD -- '*.go'` è vuoto: le 7 commit del fork toccano solo documentazione, `Justfile`, `.github` e `Dockerfile.client`. La produzione (`ghcr.io/antoniomika/sish:v4.1.2`, BEST_PARAMETERS §2.1) esegue lo stesso codice.

- Ogni finding vale quindi anche per la produzione, salvo i casi in cui il profilo di flag lo esclude (colonna "Prod.").
- Per distribuire le correzioni bisogna passare dall'immagine upstream a un'immagine del fork, costruita con `just ci-image`.

**Stato dei test.**
- La baseline `go test -race -count=1 ./...` è verde con go1.27.3.
- I test esistenti non coprono nessuno dei finding sotto.
- 6 comportamenti sono stati **riprodotti** con test eseguibili in una copia usa-e-getta del repo (`/tmp/sish-qa`); il codice è in Appendice A.

### 0.1 Finding principali

| ID | Titolo | Sev. | Stato | Prod. |
|---|---|---|---|---|
| [B-01](#b-01--forwarder-tcp-zombie-handle-esce-al-primo-errore-di-accept) | Forwarder TCP "zombie": `Handle` esce al primo errore di `Accept` e la porta pubblica diventa un buco nero | **Alta** | C, repro | sì (porte 45000-45004) |
| [B-02](#b-02--il-loop-di-accept-del-socket-unix-di-ogni-forward-termina-al-primo-errore) | Il loop di accept del socket unix di ogni forward termina al primo errore: il forward sparisce con la sessione SSH ancora viva | **Alta** | C | sì (tutti i forward) |
| [B-03](#b-03--log-verso-il-client-bloccanti-un-client-che-non-drena-la-sessione-congela-i-tunnel) | Log verso il client bloccanti: un client vivo che non drena la sessione congela HTTP, TCP, alias, SNI e il setup, a tempo indefinito | **Alta** | C, repro (TCP) | sì (`--log-to-client`) |
| [B-04](#b-04--cleanup-unauthed-timeout5s-handshake-ssh-abortiti-sui-link-ad-alta-latenza) | `cleanup-unauthed-timeout=5s`: l'handshake SSH viene abortito con RTT ≳ 0,8-1 s, quindi la nave non riesce a riconnettersi | Media | C (entità V) | sì (default) |
| [B-05](#b-05--deadline-di-liveness-assoluta-connessione-chiusa-mentre-i-dati-scorrono) | Deadline del ping assoluta: la connessione viene chiusa mentre i dati scorrono, se la risposta al keepalive resta in coda più di ~50 s | Media | C (entità V) | sì |
| [B-06](#b-06--data-race-sulle-opzioni-di-sessione-quando-lexec-arriva-dopo-1-s) | Data race sulle opzioni di sessione quando l'`exec` arriva dopo 1 s | Media | C | sì (RTT alto) |
| [B-07](#b-07--header-proxy-deciso-da-una-connessione-a-caso-negli-holder-condivisi) | Header PROXY deciso da una connessione a caso negli holder condivisi | Media | C, repro | no (serve LB/SNI) |
| [B-08](#b-08--copyboth-senza-half-close-risposte-perse) | `CopyBoth` non gestisce l'half-close: le risposte vanno perse | Media | C, repro | sì (TCP/alias) |
| [B-09](#b-09--la-revoca-di-una-chiave-non-chiude-le-sessioni-attive) | La revoca di una chiave non chiude le sessioni attive | Media | C-likely | sì |
| [B-10](#b-10--ip-reale-dei-client-dietro-sslh--nginx-spoofing-e-filtri-inefficaci) | IP reale dei client dietro sslh/nginx: spoofing di `X-Forwarded-For` e filtri IP inefficaci | Media | V deployment | da verificare |
| [B-11](#b-11--proxy-protocol-upstream-fidati-per-default-stallo-dei-protocolli-server-first-timeout-fuorvianti) | PROXY protocol: tutti gli upstream sono fidati per default, i protocolli server-first stallano 10 s, i flag di timeout sono fuorvianti | Media | C | no |
| [B-12](#b-12--console-memoria-cpu-e-dati-sensibili) | Console: memoria e CPU (ispezione WebSocket attiva di default) e dati sensibili | Media | C | sì (admin console) |
| B-13 … B-30 | 18 finding a severità Bassa | Bassa | vedi §5 | vari |
| B-31 … B-33 | Informativi, packaging, documentazione | Info | vedi §6 | — |

### 0.2 Rischio per la flotta in una frase

Il punto debole sono i **loop che smettono di servire senza abbattere la sessione** (B-01, B-02) e i **messaggi bloccanti verso il client** (B-03). Insieme possono lasciare una nave "connessa ma morta" per un tempo indefinito, e questo stato sfugge sia a `ExitOnForwardFailure` sia ai keepalive. B-03 può inoltre esaurire i file descriptor e innescare B-01 e B-02 anche sulle altre navi (§7).

### 0.3 Cosa fare subito, senza modificare il codice (dettagli in §9)

1. Server sish:
   - `--cleanup-unauthed-timeout=30s`
   - `--verify-dns=false`
   - `--service-console-websocket-messages=0`
   - valutare `--log-to-client=false`
2. Navi su Docker: logging con `mode: non-blocking` (`max-buffer-size: 4m`).
3. Verificare che sslh sia in modalità trasparente e restringere `--http-trusted-proxies` all'IP di nginx.

---

## 1. Perimetro, metodo, legenda

### 1.1 Perimetro

**Codice del repo**
- Codice: `main.go`, `cmd/`, `sshmuxer/`, `httpmuxer/`, `utils/`, `wsinspect/`, `templates/` (solo in superficie).
- Packaging e deploy: `Dockerfile`, `Dockerfile.client`, `deploy/docker-compose.yml`, `go.mod`.
- `BEST_PARAMETERS_FOR_SHIP.md`: sezioni §1, §2, §3, §4.1, §4.4, §6.2, §8, §9, oltre a grep mirati sul resto.

**Sorgente delle dipendenze**, letto per verificare il comportamento reale:

| Dipendenza | Parti lette |
|---|---|
| `golang.org/x/crypto` v0.59.0 `ssh` | `channel.go`, `mux.go`, `handshake.go`, `common.go`, `cipher.go` |
| `pires/go-proxyproto` v0.16.0 | `protocol.go`, `v2.go` |
| `antoniomika/multilistener` | intero file |
| `spf13/viper` v1.21.0 | `WatchConfig`, `ReadInConfig`, `Set`/`Get` |
| `antoniomika/syncmap` v1.0.0 | — |
| `vulcand/oxy/v2` v2.3.2 | `forward` |

**Stdlib di Go 1.27.3**

| File | Parti lette |
|---|---|
| `net/http/httputil/reverseproxy.go` | flush |
| `net/http/transport.go` | buffer |
| `net/http/server.go` | — |
| `net/splice_linux.go`, `net/tcpsock.go`, `net/unixsock.go` | — |
| `internal/poll/fd_unix.go` | retry di `Accept` |
| `runtime/signal_unix.go` | `dieFromSignal` |

**Letto solo in parte.** I finding che dipendono da queste parti sono marcati [V]:
- `utils/state.go` ~250-300.
- `sshmuxer/requests.go` ~330-384.
- `sshmuxer/channels.go`: il parsing delle opzioni (~180-425) è stato visto per grep, non riga per riga; anche ~560-630.
- `sshmuxer/tcphandler.go` ~135-191; `sshmuxer/httphandler.go` ~120-145.
- `utils/utils.go` ~1015-1100, ~1269-1366, ~1390-1470.
- `utils/console.go` ~295-494, ~784-930; `httpmuxer/https.go` ~140-215.
- Il JavaScript di `templates/`, il `Justfile`, `docs/`.

**Non eseguito:**
- test di carico, fuzzing e test su link Starlink/5G reali;
- lettura delle configurazioni di nginx e sslh, che non sono nel repo.

### 1.2 Metodo

1. **Revisione statica per flusso.** Ogni flusso è stato seguito per tutte le modalità e tutti i flag in `cmd/sish.go`:
   1. accept SSH;
   2. handshake e autenticazione;
   3. richieste globali;
   4. canali;
   5. setup dei forward;
   6. connessioni dei visitatori;
   7. cleanup.
2. **Verifica delle ipotesi sul sorgente** di dipendenze e stdlib, ad esempio quali errori di `accept` vengono ritentati, la semantica di `multilistener` e le finestre SSH.
3. **Baseline:** `go test -race -count=1 ./...` passa per tutti i pacchetti.

   | Pacchetto | Tempo |
   |---|---|
   | httpmuxer | 1,7 s |
   | sshmuxer | 13,1 s |
   | templates | 1,0 s |
   | utils | 3,8 s |
   | wsinspect | 1,0 s |

4. **Harness di riproduzione** in una copia usa-e-getta, `/tmp/sish-qa`:
   - creata con `tar` del repo, esclusi `.git`, `dist` e `docs/public`;
   - con i file aggiunti `utils/qa_repro*_test.go`;
   - eseguita offline: `GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local go test -count=1 -race -run QARepro -v ./utils/`.

   L'esito è `ok`, senza alcun DATA RACE. I test servono anche da test di regressione con l'asserzione invertita (Appendice A).
5. **Pesatura della severità** sul profilo di produzione (§2.2) e sul contesto delle navi: RTT alto e variabile, perdite, cambi di IP e di stato NAT, link a consumo.

### 1.3 Legenda

**Severità**

| Livello | Significato |
|---|---|
| **Alta** | Può rendere un tunnel inutilizzabile in modo silenzioso o prolungato, oppure coinvolgere più navi; è plausibile in produzione. |
| **Media** | Malfunzionamento significativo in condizioni specifiche (latenza alta, configurazioni diverse dal default), oppure rischio di sicurezza con precondizioni. |
| **Bassa** | Impatto limitato, workaround semplice, oppure configurazioni non usate in produzione. |
| **Info** | Hardening, osservabilità, qualità, documentazione. |

**Stato di verifica**

| Tag | Significato |
|---|---|
| **[C, repro]** | Riprodotto con un test eseguibile (Appendice A). |
| **[C]** | Confermato leggendo il codice di sish e delle dipendenze, con il percorso verificato per intero. |
| **[C-likely]** | Codice letto, ma un anello della catena è dedotto: il comportamento di un componente esterno (es. OpenSSH) oppure un dettaglio non riletto. |
| **[V]** | Da verificare: codice non letto per intero, o comportamento non osservato. |
| **[V deployment]** | Dipende da configurazioni fuori dal repo: nginx, sslh, daemon Docker, sysctl dell'host. |

---

## 2. Contesto: topologia, profilo di produzione, matrice di copertura

### 2.1 Topologia (BEST_PARAMETERS :8, :167-:184, :211)

```
Nave (OpenSSH/autossh) ──TCP 443──▶ sslh ──▶ sish :2222 (SSH, x/crypto)
                                                │  1 connessione TCP per nave,
                                                │  N canali multiplexati
Visitatore HTTPS ──443──▶ sslh ──▶ nginx (TLS) ──HTTP──▶ sish :80 (gin + ReverseProxy)
                                                └─▶ socket unix ─▶ canale forwarded-tcpip ─▶ nave
Visitatore TCP ──45000-45004 (publish Docker)──▶ sish TCPHolder.Handle
                                                └─▶ socket unix ─▶ canale forwarded-tcpip ─▶ nave
Operatore (-J / -L alias) ──443──▶ sslh ──▶ sish :2222 ─direct-tcpip─▶ socket unix ─▶ canale ─▶ nave
```

Le configurazioni di nginx e sslh non sono nel repo: tutto ciò che ne dipende è marcato [V deployment].

### 2.2 Profilo di produzione (§2.1) e default rilevanti

| Flag | Valore in produzione | Effetto sui finding |
|---|---|---|
| `--log-to-client` | on | B-03 attivo sui percorsi dati |
| `--admin-console` + token | on | B-12, ispezione WebSocket attiva (vedi sotto) |
| `--service-console-max-content-length` | 0 | niente buffering dei body (B-12, punto 2, non si applica) |
| `--idle-connection` | false | pool backend 90 s (B-13); splice possibile (vedi doc performance) |
| `--ping-client-interval` / `-timeout` | 10 s / 50 s | deadline di 60 s (B-05) |
| `--force-requested-{aliases,ports,subdomains}` | true | B-19 (`-R 0:` rifiutato); interazione con B-04 e B-06 |
| `--port-bind-range` | 45000-45004 | B-01 riguarda queste porte |
| `--tcp-aliases` | true | B-06 (opzione `tcp-alias`) |
| `--https=true` (TLS terminato da nginx) | on | B-14 (trappola latente) |
| `--http-trusted-proxies` | 172.29.0.0/16 | B-10 |
| `--authentication-password` + chiavi | entrambe | B-09; utenti password senza fingerprint (B-15, B-31) |
| **Default non sovrascritti:** `verify-dns` | true | B-15 |
| `cleanup-unauthed` / `-timeout` | true / **5 s** | B-04 |
| `service-console-websocket-messages` | **200** | ispezione WS **attiva** con la console accesa (B-12) |
| `service-console-history` | 25 | B-12 |
| `http-read-header-timeout` / `http-idle-timeout` | 30 s / 2 m | — |
| `strip-http-path` / `rewrite-host-header` / `localhost-as-all` | true | B-21, B-24 |
| `proxy-protocol*`, `*-load-balancer`, `sni-proxy`, `force-all-https`, `force-https` | false | B-07, B-11, B-14 latenti |

### 2.3 Matrice di copertura: funzionalità, modalità e flag

Copertura della revisione:
- **Completa:** listener SSH e handshake, autenticazione (a parte gli endpoint `*-request-url`, letti in parte), keepalive e pulizia, forward TCP, alias, log, config e processo, packaging.
- **Buona:** forward HTTP (alcuni rami di `GetOpenHost` letti in parte), HTTPS e SNI (`https.go` ~140-215 letto in parte, ACME non approfondito), console (`console.go` letto in parte).
- **Parziale:** sessione ed exec (il parsing delle opzioni è stato visto per grep); la documentazione è stata coperta per sezioni.

| Area | Flag / modalità | Produzione | Finding |
|---|---|---|---|
| Listener SSH e handshake | `ssh-address`, `cleanup-unauthed(-timeout)`, `proxy-protocol` (lato SSH), filtri `banned-*` / `whitelisted-*` / `geodb` | :2222, 5 s | B-04, B-10, B-11, B-29 |
| Autenticazione | `authentication`, `authentication-password(-request-url/-timeout)`, `authentication-keys-directory(-watch-interval)`, `authentication-key-request-url/-timeout`, `private-keys-directory`, `private-key-passphrase` | password + chiavi | B-09, B-25, B-31 |
| Keepalive e pulizia | `ping-client(-interval/-timeout)`, `cleanup-unbound(-timeout)`, `idle-connection(-timeout)` | 10s/50s, false, false | B-03, B-05, B-08 |
| Sessione ed exec | `log-to-client`, `log-format`; opzioni `proxy-protocol`, `host-header`, `strip-path`, `sni-proxy`, `tcp-alias`, `local-forward`, `auto-close`, `force-https`, `tcp-address`, `tcp-aliases-allowed-users`, `deadline` | `-n -T` o `-N` | B-03, B-06, B-21, B-28, B-31 |
| Forward HTTP | `http-address`, `domain`, `bind-random-subdomains(-length)`, `force-requested-subdomains`, `bind-http-auth`, `bind-http-path`, `strip-http-path`, `rewrite-host-header`, `http-load-balancer`, `bind-any-host`, `bind-root-domain`, `bind-wildcards`, `append-user-to-subdomain(-separator)`, `banned-subdomains`, `verify-dns`, `http(-request)-port-override`, `redirect-root(-location)`, `force-all-https`, `force-https`, `http-trusted-proxies`, `http-read-header-timeout`, `http-idle-timeout` | subdomain fissi | B-02, B-03, B-10, B-13, B-14, B-15, B-21, B-24, B-27 |
| HTTPS / TLS / SNI | `https`, `https-address`, `https-certificate-directory(-watch-interval)`, `https-ondemand-certificate(-email/-accept-terms/-wildcards)`, `https(-request)-port-override`, `proxy-ssl-termination`, `sni-proxy`, `sni-proxy-https`, `sni-load-balancer`, `verify-ssl` | TLS su nginx | B-03, B-07, B-14, B-31 |
| Forward TCP | `port-bind-range`, `bind-random-ports`, `force-requested-ports`, `tcp-address`, `force-tcp-address`, `localhost-as-all`, `tcp-load-balancer`, `proxy-protocol-listener`, `proxy-protocol-version/-policy/-trusted-upstreams/-use-timeout/-timeout` | 45000-45004 | B-01, B-02, B-07, B-08, B-11, B-18, B-19, B-20, B-26, B-30 |
| Alias TCP | `tcp-aliases`, `bind-random-aliases(-length)`, `force-requested-aliases`, `alias-load-balancer`, `banned-aliases`, `tcp-aliases-allowed-users` | alias forzati | B-02, B-03, B-08, B-22, B-23, B-31 |
| Console | `admin-console(-token)`, `service-console(-token)`, `service-console-max-content-length`, `service-console-history`, `service-console-websocket-messages` | admin on, limite 0 | B-12, B-31 |
| Log | `log-to-stdout`, `log-to-file(-path/-max-size/-max-backups/-max-age/-compress)`, `log-format`, `time-format`, `debug(-interval)` | stdout | B-03, B-31, B-32 |
| Config e processo | `config`, hot reload, `load-templates(-directory)`, `welcome-message`, segnali, avvio | solo flag | B-16, B-17, B-18 |
| Packaging | `Dockerfile`, `Dockerfile.client`, `deploy/docker-compose.yml` | immagine upstream v4.1.2 | B-32 |
| Documentazione | `BEST_PARAMETERS_FOR_SHIP.md` | — | B-33 |

---

## 3. Finding a severità Alta

### B-01 — Forwarder TCP "zombie": `Handle` esce al primo errore di `Accept`

- **Categoria:** forwarder stale / starvation
- **Severità:** **Alta**
- **Stato:** **[C, repro]**
- **In produzione:** sì (porte 45000-45004)
- **Dove:**
  - `utils/state.go:162-167`: `for { cl, err := tH.Listener.Accept(); if err != nil { break } … }`;
  - avvio del loop in `sshmuxer/requests.go:458-459`: `if !tH.NoHandle { go tH.Handle(state) }`;
  - listener costruito in `sshmuxer/tcphandler.go:60-100`: `multilistener` più l'eventuale `proxyproto.Listener` (`:86-95`).

**Descrizione.** `TCPHolder.Handle` è l'unico consumatore del listener TCP pubblico di un forward.

- Al primo errore di `Accept` il loop esce senza chiudere il listener e senza deregistrare l'holder.
- `internal/poll.FD.Accept` ritenta da solo soltanto `EINTR`, `EAGAIN` ed `ECONNABORTED` (`/usr/local/go/src/internal/poll/fd_unix.go:614-628`) [C].
- Ogni altro errore di `accept4` risale fino a sish: `EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, e gli errori di rete pendenti che Linux riporta proprio su `accept`.
- `multilistener.Accept` inoltra l'errore del sotto-listener (`return res.conn, res.err`) [C].

Dopo l'uscita:

1. La goroutine interna di `multilistener` accetta la connessione successiva e resta bloccata per sempre sull'invio `m.accept <- msg`, che passa per un canale non bufferizzato.
2. Il kernel continua a completare gli handshake nella backlog. Il visitatore vede il `connect` riuscire e poi silenzio, cioè un **buco nero**.
3. Holder, balancer e listener restano registrati in `state.TCPListeners` e `state.Listeners`. La nave risulta connessa e "in forward"; un nuovo bind della stessa porta con `force-requested-ports` fallisce perché la porta risulta occupata.
4. L'unica auto-guarigione avviene con `--tcp-load-balancer`: un join successivo avvia un nuovo `Handle` sullo stesso listener (B-30).

**Confronto.** Gli altri loop ritentano con backoff:

| Loop | Dove |
|---|---|
| SSH | `sshmuxer/sshmuxer.go:241-261` |
| HTTPS | `httpmuxer/https.go:52` (`acceptLoop`) |
| HTTP | `http.Server.Serve` (errori temporanei) |

**Riproduzione [C, repro].** `TestQAReproHandleExitsOnTransientAcceptError` usa un listener finto che restituisce una sola volta `accept4: EMFILE`. Output:

```
REPRO: Handle returned after ONE transient EMFILE (Accept calls=1); listener still open, nobody accepts
```

**Scenario reale.** L'esaurimento dei file descriptor, anche indotto da B-03 (vedi §7), uccide ogni porta TCP che in quel momento è in `Accept`. Quando i fd tornano disponibili, le porte **non si riprendono**.

**Impatto.** Il guasto è silenzioso e permanente finché dura la sessione SSH della nave, che con ping-client e autossh può restare su per settimane.
- `ExitOnForwardFailure` agisce solo al setup.
- Lato nave non arriva alcun segnale.
- Lato server c'è soltanto l'assenza di log "accepted connection".

**Fix suggerito.**
1. In `Handle`, uscire solo se `errors.Is(err, net.ErrClosed)` o `errors.Is(err, multilistener.ErrClosed)`.
2. Per gli altri errori: log, backoff esponenziale da 5 ms a 1 s come in `sshmuxer.go:241-261`, poi `continue`.
3. In alternativa, su un errore non recuperabile, chiudere la connessione SSH proprietaria, così che la nave si riconnetta.
4. Aggiungere un contatore degli errori di accept (log Warn rate-limited o metrica).

**Test di regressione.** Il repro con l'asserzione invertita: dopo un `EMFILE`, una seconda connessione in coda deve raggiungere il backend (`Accept calls >= 2`).

---

### B-02 — Il loop di accept del socket unix di ogni forward termina al primo errore

- **Categoria:** forwarder stale
- **Severità:** **Alta**
- **Stato:** **[C]**
- **In produzione:** sì (ogni forward: HTTP, TCP, alias)
- **Dove:**
  - `sshmuxer/requests.go:522-528`: `defer cleanupOnce.Do(cleanupChanListener)`, poi `for { cl, err := listenerHolder.Accept(); if err != nil { break } … }`;
  - `cleanupChanListener` in `sshmuxer/requests.go:287-318`.

**Descrizione.** Ogni forward termina su un socket unix interno. Il loop che accetta da quel socket esce al primo errore e il `defer` esegue `cleanupChanListener`, che:
- chiude il listener;
- lo rimuove da `sshConn.Listeners`;
- cancella il file del socket;
- esegue il `deferHandler`, cioè la rimozione dal balancer e dall'holder.

La connessione SSH però resta su e i keepalive continuano. La nave non riceve né un `cancel` né un messaggio: "forwarding stopped" finisce solo nel log del server.

**Scenario.** Lo stesso innesco di B-01: `EMFILE`, `ENFILE`, `ENOMEM` sull'`accept` del socket unix.

| Tipo di forward | Effetto |
|---|---|
| HTTP | 404 `cannot find connection for host` |
| Alias | `unable to load tcp alias` e chiusura della connessione dell'operatore (B-22) |
| TCP | Se era l'ultimo balancer, holder rimosso e porta chiusa (connection refused) |

**Impatto.** Come B-01 ma su tutti i tipi di forward. La nave resta "connessa ma vuota" fino alla caduta della sessione.

**Fix suggerito.**
1. Ritentare con backoff sugli errori diversi da `net.ErrClosed`.
2. Se il loop deve comunque terminare per un errore inatteso, chiamare `sshConn.CleanUp(state)`. Così la nave si riconnette e, grazie a `ExitOnForwardFailure` e autossh, ripristina tutti i forward.

**Test di regressione.**
1. Introdurre un seam per iniettare il listener, ad esempio `var listenUnix = net.Listen` nel pacchetto `sshmuxer`.
2. Usare un listener che fallisce una volta con un errore transitorio.
3. Asserire che il forward continui a servire connessioni, oppure che la connessione SSH venga chiusa.

---

### B-03 — Log verso il client bloccanti: un client che non drena la sessione congela i tunnel

- **Categoria:** deadlock / starvation / leak
- **Severità:** **Alta**
- **Stato:** **[C]** lato sish; **[C, repro]** per il percorso TCP; **[C-likely]** per il comportamento di OpenSSH
- **In produzione:** sì (`--log-to-client`)
- **Dove:**

| Ruolo | Riferimento |
|---|---|
| Invio | `utils/conn.go:72-97`, `SendMessage(block=true)`: `select { case s.Messages <- message: case <-s.Close: }`, senza timeout |
| Wrapper sempre bloccanti | `utils/conn.go:122-131` (`SendLog`, `SendConnection`) |
| Canale | `Messages` non bufferizzato (`sshmuxer/sshmuxer.go:349`) |
| Unico lettore | il writer della sessione (`sshmuxer/channels.go:88-97`), che chiama `writeToSession` → `ssh.Channel.Write` |

Il writer si blocca quando il client smette di leggere e la finestra del canale si esaurisce: la finestra della sessione OpenSSH vale 2 MiB [V].

**Punti di chiamata sul percorso dei dati**, attivi con `--log-to-client`:

| Percorso | Dove | Quando blocca |
|---|---|---|
| HTTP | `httpmuxer/httpmuxer.go:216-227` | Dentro `gin.LoggerWithFormatter`, eseguito dopo `c.Next()` e prima che il handler ritorni. Se `proxySocket` manca (401, redirect, errori prima del proxy), l'invio va a **tutte** le connessioni dell'holder (`:226-227`). |
| TCP | `utils/state.go:321-322` | Prima di `net.Dial("unix")` (`:325`) |
| SNI / HTTPS proxy | `httpmuxer/https.go:190` | — |
| Alias | `sshmuxer/channels.go:543-551` | Prima del dial |
| `OpenChannel` verso la nave fallito | `sshmuxer/requests.go:553` | `SendLog` prima di chiudere il visitatore |

**Punti di chiamata indipendenti dal flag:**
- setup del forward, `sshmuxer/requests.go:520`: `SendMessage(mainRequestMessages, true)` **dentro il loop sequenziale delle richieste globali**;
- messaggi sulle opzioni, `channels.go` ~:185-416;
- `reportUnavailable`, `utils/utils.go:990`, `:1414`, `:1461`, `:1550`;
- monitor di deadline e auto-close, `sshmuxer/sshmuxer.go:393-403`.

**Meccanismo.** Il client resta vivo ma smette di leggere il canale di sessione.
- Risponde ancora a `keepalive@sish` (`sshmuxer.go:427`), quindi la deadline del ping viene rinnovata.
- Il writer resta bloccato in `Write`.
- Nessuno legge più `Messages`, quindi ogni `SendLog` si blocca fino a `Close`.
- `Close` si chiude solo in `CleanUp`, e nessuno chiama `CleanUp`: anche il monitor di deadline e auto-close è bloccato in `SendLog` (`sshmuxer.go:394`, `:401`).

**Effetti.**
1. **HTTP.** La risposta del backend è già arrivata, ma il handler non ritorna: `net/http` non completa la risposta, cioè non fa il flush degli ultimi byte nel bufio da 4 KiB e non invia il terminatore chunked [C-likely].
   - Il visitatore, o nginx, aspetta fino a `proxy_read_timeout` [V deployment] e poi ottiene 504.
   - Goroutine e fd lato sish restano bloccati fino alla fine della sessione della nave (leak).
2. **TCP e alias.** Il dial verso il tunnel non avviene mai: la connessione viene accettata e resta muta (repro).
3. **Setup.** Un nuovo forward blocca il loop delle richieste globali su `requests.go:520`.
   - Le richieste successive aspettano, compreso il `keepalive@openssh.com` del client.
   - Oltre 16 richieste in coda si blocca il mux di x/crypto (`mux.go:305`, `chanSize=16` in `handshake.go:27`), e con lui tutti i canali della connessione.
   - In questo caso il `ServerAlive` del client chiude la connessione dopo ~60 s. Il caso davvero indefinito è il regime stabile.
4. **Opzioni di sessione.** `deadline=` e auto-close / `cleanup-unbound` non vengono applicati.
5. **Leak.** Ogni visita al tunnel congelato tiene una goroutine e un fd, alimentando l'esaurimento dei fd (§7).

**Innesco nel contesto delle navi.** BEST_PARAMETERS raccomanda client `-n -T` (:785, :823, :854, :1205), con stdout che finisce nel driver json-file di Docker.
- Il driver usa per default la modalità `blocking`.
- Gli esempi impostano solo `max-size` e `max-file` (:764, :776, :808-812, :839-843, :888-892, :1151-1155, :1191-1195).
- Se la pipeline dei log del daemon si ferma (disco pieno, I/O lento, daemon sovraccarico), le scritture di `ssh` su stdout si bloccano.
- A quel punto OpenSSH smette di consumare il canale di sessione ma continua a servire gli altri canali e i keepalive [C-likely].

Altri inneschi possibili:
- terminale interattivo in pausa (XOFF / Ctrl-S);
- pipeline `ssh … | tee` con un consumatore bloccato;
- client basati su librerie che aprono la sessione e non la leggono mai.

**Nota su BEST_PARAMETERS :165.** "Con `-N` non bloccano nulla" è vero solo a regime, grazie al drain di `checkSession` (`handle.go:65-73`). Nei primi 2 s il primo forward resta bloccato su `requests.go:520` finché il drain non parte (vedi B-28 e il documento sulle performance).

**Riproduzione [C, repro].** `TestQAReproLogToClientBlocksTCPForward` usa un `*ssh.ServerConn` reale, `Messages` senza lettore e `log-to-client=true`. Esito:

```
REPRO: log-to-client + undrained session: 0/5 visitor TCP connections reached the backend after 3.003s
REPRO: first backend dial only 3.003s after the visitor connected, right after Close fired
REPRO: 5/5 visitor connections released only by Close
```

Il percorso HTTP non è stato riprodotto: il meccanismo è lo stesso, nel formatter di gin [C].

**Impatto.** Congelamento indefinito di tutti i tunnel di una nave, più un leak di goroutine e fd proporzionale al traffico dei visitatori.

**Fix suggerito.**
1. **Separare due classi di messaggi.**
   - *Best effort* (log delle richieste e delle connessioni): `Messages` bufferizzato (256-1024 elementi) e `select { case Messages <- m: default: dropped.Add(1) }`.
   - *Setup*: invio bloccante con timeout (ad esempio 5-10 s), oltre il quale si esegue `CleanUp`.
2. **Togliere i log dal percorso critico.**
   - Nessun `SendConnection` prima di `net.Dial`: loggare dopo, oppure in una goroutine.
   - Nel formatter di gin: fare il flush della risposta prima, oppure inviare il log in modo asincrono.
3. **Watchdog:** se il writer della sessione resta bloccato più di T (ad esempio 60 s), chiamare `CleanUp`.
4. **Mitigazione immediata**, senza codice:
   - sulle navi Docker, `--log-opt mode=non-blocking --log-opt max-buffer-size=4m` (in compose: `logging.options.mode: non-blocking`);
   - oppure togliere `--log-to-client` dal server;
   - oppure usare client `-N`, accettando ~2 s in più al setup.

**Test di regressione.**
1. Il repro con l'asserzione invertita: il backend va raggiunto in meno di 1 s anche con il writer bloccato.
2. HTTP: engine gin con un holder la cui connessione ha `Messages` senza lettore; la risposta al visitatore deve completarsi entro un timeout.
3. `deadline=1s` con il writer bloccato: la connessione va chiusa entro circa 2 s.

---

## 4. Finding a severità Media

### B-04 — `cleanup-unauthed-timeout=5s`: handshake SSH abortiti sui link ad alta latenza

- **Categoria:** starvation / disponibilità
- **Severità:** Media (Alta per le navi su 5G congestionato)
- **Stato:** **[C]** per il meccanismo; il numero di RTT dell'handshake è [C-likely]; la durata reale sulla flotta è [V]
- **In produzione:** sì (default non sovrascritto)
- **Dove:**
  - `sshmuxer/sshmuxer.go:298-312`: timer `<-time.After(cleanup-unauthed-timeout)` seguito da `conn.Close()` se `!clientLoggedIn`;
  - `clientLoggedIn` diventa true solo dopo il ritorno di `ssh.NewServerConn` (`:320-322`);
  - default: `cleanup-unauthed=true` (`cmd/sish.go:93`), `cleanup-unauthed-timeout=5s` (`cmd/sish.go:156`).

**Descrizione.** L'intero handshake deve chiudersi entro 5 s dall'accept TCP di sish, che avviene dopo sslh. L'handshake comprende:
1. scambio dei banner e di `KEXINIT`;
2. ECDH e `NEWKEYS`;
3. `service-request`;
4. autenticazione: `none`, query `publickey`, `publickey` firmato.

Con OpenSSH e chiave servono circa **5 RTT** più il tempo di CPU; con password circa 4 RTT. Il timer **non viene esteso** quando l'handshake fa progressi.

| RTT tipico | Tempo per l'handshake | Esito con 5 s |
|---|---|---|
| 50 ms (Starlink scarico) | ~0,25 s | ok |
| 600 ms (bufferbloat) | ~3 s | ok, ma un solo RTO (~1 s) lo porta vicino al limite |
| 1 s (5G congestionato, §9.2 :968) | ≥ 5 s | **fallisce**: è al limite già senza perdite |

**Effetto.** sish chiude la connessione durante l'autenticazione.
- Il client vede `Connection closed by … port 443`.
- autossh ritenta e ottiene lo stesso esito finché la latenza resta alta.
- La connessione già stabilita sopravvive (ping a 60 s), ma **ogni nuovo tentativo** fallisce, proprio dopo un cambio di IP o di stato NAT, cioè quando serve riconnettersi.
- Per confronto, OpenSSH `sshd` usa `LoginGraceTime 120`.
- Con `--cleanup-unauthed=false` il problema sparisce, ma l'handshake resta senza alcuna deadline (slowloris sul listener SSH): meglio alzare il timeout che spegnerlo.

**Fix suggerito.**
- Config: `--cleanup-unauthed-timeout=30s` (oppure 60 s).
- Codice:
  - timeout per fase, o esteso a ogni progresso dell'autenticazione;
  - un log Info "unauthenticated connection closed after X", oggi assente (c'è solo un Error se il `Close` fallisce).

**Test di regressione.** Un test in `sshmuxer` con un wrapper di `net.Conn` che aggiunge 1,2 s di ritardo a ogni scrittura (oppure, in laboratorio, `tc qdisc add dev … root netem delay 600ms`), e un client x/crypto o OpenSSH:
- con 5 s l'handshake fallisce;
- con 30 s riesce.

---

### B-05 — Deadline di liveness assoluta: connessione chiusa mentre i dati scorrono

- **Categoria:** affidabilità sotto carico
- **Severità:** Media
- **Stato:** **[C]** per il meccanismo; l'entità è [V]
- **In produzione:** sì (deadline di 60 s)
- **Dove:**
  - `sshmuxer/sshmuxer.go:411-437`: a ogni giro `conn.SetDeadline(now + interval + timeout)` (`:417`) sulla `net.Conn` grezza;
  - poi `SendRequest("keepalive@sish", true, nil)` (`:427`), che aspetta la risposta senza timeout (x/crypto `mux.go:161`).

**Descrizione.**
- La deadline è assoluta e vale per **tutte** le letture e scritture della connessione.
- Viene rinnovata solo dopo aver ricevuto la risposta al keepalive.
- Se la risposta arriva più di ~`ping-client-timeout` dopo la richiesta (50 s in produzione, **5 s** col default di `cmd/sish.go:155`), la connessione viene chiusa anche se nel frattempo i dati dei canali scorrono.

**Perché succede sulle navi.** Con l'uplink saturo, la risposta (pochi byte) si accoda dietro i dati:
- nel buffer di invio del socket della nave (autotuning fino a `tcp_wmem` max, 4 MiB di default);
- nella qdisc;
- nel buffer del modem (bufferbloat).

Il ritardo vale circa byte in coda / banda di uplink. Ad esempio, 4 MiB su un uplink degradato:

| Uplink | Ritardo stimato | Esito con deadline di 60 s |
|---|---|---|
| 1 Mbit/s | ≈ 34 s | sopravvive |
| 0,5 Mbit/s | ≈ 67 s | disconnessione a metà upload |

OpenSSH non accoda più di ~128 KiB nel proprio buffer applicativo, quindi l'accumulo avviene nel kernel [C-likely].

**Impatto.**
- Cicli di riconnessione proprio durante i trasferimenti lunghi (backup, video) sui link degradati.
- Ogni ciclo costa ~60-75 s (§1.3) e azzera il trasferimento.
- Si combina con B-04 (§7).

**Fix suggerito.**
- Codice: basare la liveness sull'**attività in ricezione**.
  - Un wrapper della `net.Conn` che, a ogni `Read` riuscita, estende la read deadline a `now + timeout`.
  - Il keepalive serve solo a generare traffico quando la linea è ferma.
  - Niente deadline assoluta sulle scritture: per le scritture bloccate basta una write deadline separata e generosa.
- Config lato nave:
  - `net.ipv4.tcp_notsent_lowat=131072`;
  - fq_codel o CAKE in uscita, con shaping leggermente sotto l'uplink;
  - BBR.

  Riducono la coda; dettagli nel documento sulle performance.
- Config lato server: tenere `ping-client-timeout` ≥ al ritardo di coda peggiore misurato.

**Test di regressione.**
- Unit: una connessione finta con traffico continuo nei canali e una risposta al keepalive ritardata oltre il timeout. La connessione **non** deve essere chiusa.
- Laboratorio: `netem rate 1mbit` più `limit` ampio in uscita dalla nave, con 8 upload paralleli.

---

### B-06 — Data race sulle opzioni di sessione quando l'`exec` arriva dopo 1 s

- **Categoria:** race condition
- **Severità:** Media (contesto navi; Bassa altrove)
- **Stato:** **[C]** per il codice; non riprodotto
- **In produzione:** sì, con RTT o perdite che ritardano l'`exec`

**Dove.** I campi delle opzioni sono campi semplici, senza lock (`utils/conn.go:24-49`).

| Opzione | Scrittura in `sshmuxer/channels.go` | Lettura (senza sincronizzazione) |
|---|---|---|
| StripPath | `:124`, `:218` | `httpmuxer/httpmuxer.go:358-375` |
| ProxyProto | `:183` | `utils/state.go:345-371` |
| HostHeader | `:197` | `httpmuxer/httpmuxer.go:358-375`, `:384-399` |
| SNIProxy | `:242` | `sshmuxer/requests.go:198-199` |
| TCPAddress | `:268` | — |
| TCPAlias | `:291` | `sshmuxer/requests.go:198-199` |
| AutoClose | `:310` | `sshmuxer/sshmuxer.go:393-400` (monitor) |
| ForceHTTPS | `:331` | `httpmuxer/httpmuxer.go:321-329` |
| LocalForward | `:349` | `channels.go:548` |
| TCPAliasesAllowedUsers | `:376-380` | `sshmuxer/aliashandler.go:97-155` |
| Deadline | `:415` | `sshmuxer/sshmuxer.go:393-400` (monitor) |

**Descrizione.** L'unico arco happens-before tra la scrittura delle opzioni e i lettori è `ExecReceived()` (`channels.go:434`, che chiude `Exec`). `handleRemoteForward` lo aspetta al massimo 1 s (`requests.go:121-125`).

Se l'`exec` arriva dopo 1 s (RTT > ~1 s, una perdita, o un client lento):
1. Il forward viene creato con le opzioni di default. È il sintomo documentato in §8: "alias forzato diventato HTTPS".
2. Poi le opzioni vengono scritte mentre i gestori HTTP e TCP le leggono.

Ne derivano:
- una data race secondo il memory model di Go: letture "strappate" di stringhe e slice, in teoria anche un panic;
- un comportamento non deterministico, con alcune richieste servite con i valori vecchi e altre con i nuovi.

**Fix suggerito.**
1. Fare il parsing dell'`exec` in una struct `SessionOptions` immutabile, pubblicata con `atomic.Pointer` (oppure sotto `SetupLock`); i lettori usano uno snapshot.
2. Rifiutare le opzioni che arrivano dopo il primo forward (con un messaggio al client), oppure applicarle solo ai forward successivi.
3. Rendere configurabile l'attesa dell'`exec`.

**Test di regressione.** Un test `-race` in `sshmuxer`:
1. il client apre la sessione e invia `tcpip-forward`;
2. dopo 1,5 s invia `exec "host-header=x force-https=true"`, mentre un client HTTP martella il tunnel.

Oggi ci si aspetta un DATA RACE; dopo il fix nessuno.

---

### B-07 — Header PROXY deciso da una connessione a caso negli holder condivisi

- **Categoria:** correttezza, non determinismo
- **Severità:** Media
- **Stato:** **[C, repro]**
- **In produzione:** no; serve `--tcp-load-balancer` o il proxy SNI con più connessioni sullo stesso holder
- **Dove:** `utils/state.go:343-371`. Il callback di `tH.SSHConnections.Range(...)`:
  - **oscura** il proprietario `sshConn` già individuato a `:308` con `ListenerOwner`;
  - termina con un `return false` incondizionato (`:371`).

  Quindi solo la prima connessione nell'ordine di iterazione decide se scrivere l'header PROXY e con quale versione.

**Riproduzione [C, repro].** `TestQAReproProxyHeaderFromWrongConn` usa un holder con 2 connessioni.

| Caso | Proprietario | Altra connessione | Atteso |
|---|---|---|---|
| A | senza PROXY | v1 | 0/60 header |
| B | v1 | senza PROXY | 60/60 header |

Su 10 iterazioni (`-count=10`, 20 holder):
- `A=60 B=0 A=0 B=0 A=60 B=0 A=60 B=60 A=0 B=0 A=0 B=60 A=60 B=60 A=60 B=0 A=0 B=60 A=0 B=60`;
- A e B sono **sbagliati** ciascuno in 5 casi su 10;
- dentro lo stesso holder l'esito è costante (60/60 oppure 0/60).

L'ordine dipende dall'hash interno della mappa (`sync.Map`, casuale per istanza): il comportamento è **sorteggiato per holder** e può cambiare a ogni riavvio.

**Impatto.**
- Un backend che non si aspetta l'header riceve uno stream corrotto: ad esempio Postgres riceve `PROXY TCP4 …`.
- Un backend che lo richiede perde l'IP del client, oppure rifiuta la connessione.

**Fix suggerito.**
1. Usare il proprietario calcolato a `:308`; se è `nil`, non scrivere l'header.
2. Gestire gli indirizzi non TCP senza type assertion non controllate (B-26).

**Test di regressione.** Il repro con l'asserzione invertita, eseguito con `-count=20`: A deve dare sempre 0/60 e B sempre 60/60.

---

### B-08 — `CopyBoth` senza half-close: risposte perse

- **Categoria:** correttezza dei dati
- **Severità:** Media
- **Stato:** **[C, repro]**
- **In produzione:** sì (forward TCP e alias)
- **Dove:** `utils/conn.go:315-372`.
  - La prima direzione che termina chiama `closeBoth`, che chiude sia `reader` sia `writer`.
  - `CloseWrite` non viene mai usato, anche se `TCPConn` e `UnixConn` lo implementano e `ssh.Channel.CloseWrite` invia `SSH_MSG_CHANNEL_EOF`.
  - Usato su due tratti: tra visitatore e socket unix (`state.go:404`) e tra socket unix e canale (`requests.go:571`).

**Riproduzione [C, repro].** In `TestQAReproCopyBothNoHalfClose`:
1. il visitatore invia `REQ` e chiama `CloseWrite()`;
2. il backend legge fino a EOF e risponde.

Esito:

```
REPRO: visitor half-closed after request; got response "" (read err <nil>); backend write err: write: broken pipe
```

**Scenario.** Tutti i protocolli e gli strumenti che chiudono il proprio lato dopo la richiesta:
- `nc -N`;
- `socat` con shutdown;
- alcuni client RPC o di sincronizzazione;
- pipeline in cui stdin termina prima della risposta [V per i singoli strumenti].

Postgres e SSH normalmente non usano l'half-close, quindi l'impatto sugli usi documentati della flotta è limitato.

**Impatto.** Perdita silenziosa di dati (risposte troncate), limitata a quei protocolli.

**Fix suggerito.**
1. Quando una direzione arriva a EOF, chiamare `CloseWrite()` sulla destinazione se implementa `interface{ CloseWrite() error }`, e lasciare viva l'altra direzione.
2. Chiudere tutto quando sono finite entrambe le direzioni, oppure dopo un timeout dall'half-close (ad esempio `idle-connection-timeout`).

**Test di regressione.** Il repro con l'asserzione invertita: il visitatore deve ricevere `"RESPONSE-to-REQ"`. Lo stesso test va ripetuto su un `ssh.Channel` reale, con x/crypto in-process.

---

### B-09 — La revoca di una chiave non chiude le sessioni attive

- **Categoria:** sicurezza
- **Severità:** Media
- **Stato:** **[C-likely]**: l'assenza di codice di revoca è verificata con grep su `certHolder` e `CleanUp`, ma non tutti i file sono stati letti per intero
- **In produzione:** sì
- **Dove:**
  - `utils/utils.go:524-600`: `loadKeys` sostituisce `certHolder` sotto `holderLock` (`:597`);
  - `PublicKeyCallback` (`:637`) viene consultato solo durante l'autenticazione;
  - nessun codice scorre `state.SSHConnections` dopo il ricaricamento.

**Descrizione.** Togliere una chiave pubblica da `/pubkeys`, che il watcher controlla ogni 200 ms, impedisce i nuovi login ma lascia in piedi le connessioni già stabilite. Con autossh e il ping attivi, una nave compromessa (o una chiave rubata) conserva tunnel e nomi **a tempo indefinito**, fino alla disconnessione successiva.

Lo stesso vale:
- per un cambio di `authentication-password`, che in produzione richiede comunque un riavvio, dato che si usano solo flag;
- per gli esiti di `authentication-key-request-url`.

**Impatto.** Una revoca diventa efficace solo con un riavvio di sish, che però fa cadere tutte le navi.

**Fix suggerito.**
1. Dopo `loadKeys`, chiudere le connessioni il cui `Permissions.Extensions["pubKey"]` non è più nell'insieme delle chiavi, con un log Info. Serve passare `state` al watcher.
2. Opzionale: un flag `--revoke-on-key-removal`.

**Test di regressione.**
1. Connettersi con la chiave A.
2. Rimuovere il file della chiave.
3. Attendere due intervalli del watcher.
4. Verificare che la connessione sia chiusa e che i nomi di A siano liberi.

---

### B-10 — IP reale dei client dietro sslh / nginx: spoofing e filtri inefficaci

- **Categoria:** sicurezza / auditing
- **Severità:** Media
- **Stato:** **[V deployment]**
- **In produzione:** da verificare
- **Dove:**
  - `httpmuxer/httpmuxer.go`: trusted proxies di gin (`setTrustedProxies`), `dropForwardHeaders` (`:406`, `:604`), filtro IP su `RemoteAddr` più `ClientIP` (`:140-142`);
  - `--http-trusted-proxies=172.29.0.0/16` (§2.1).

**Descrizione.** gin calcola `ClientIP` scorrendo `X-Forwarded-For` da destra verso sinistra e saltando gli indirizzi fidati. Il range fidato è **l'intera rete Docker `def`**.

Se sslh **non** è IP-trasparente (il doc a :182 dice "proxy TCP trasparente", ma la modalità non è documentata):

1. **Lato HTTP.**
   - nginx vede l'IP di sslh come `$remote_addr`.
   - Se quell'IP è dentro 172.29.0.0/16, gin lo salta come fidato e usa il valore precedente di `X-Forwarded-For`, che il **visitatore controlla**.
   - Il `ClientIP` risulta quindi falsificabile in log, console, filtri IP e geo, e nell'`X-Forwarded-For` inoltrato al backend della nave.
2. **Lato SSH.**
   - Tutte le connessioni arrivano con l'indirizzo di sslh.
   - I filtri IP sulle connessioni SSH diventano inefficaci e i log inutili.
   - Aumenta il rischio di collisioni in `CleanUp` (B-29).

**Fix e verifica.**
1. Verificare che sslh abbia `transparent: true` con il routing e le regole iptables necessari.
2. In nginx, usare `proxy_set_header X-Forwarded-For $remote_addr;`, che sovrascrive invece di accodare.
3. Restringere `--http-trusted-proxies` al solo IP di nginx (`/32`).

**Test.** Da fuori, `curl -H 'X-Forwarded-For: 1.2.3.4' https://<tunnel>/`, poi controllare:
- il `clientIP` nel log "http request" di sish;
- l'IP visto dal backend.

---

### B-11 — PROXY protocol: upstream fidati per default, stallo dei protocolli server-first, timeout fuorvianti

- **Categoria:** sicurezza / latenza
- **Severità:** Media
- **Stato:** **[C]**
- **In produzione:** no (`proxy-protocol*` disattivi)
- **Dove:**

| Dove | Cosa |
|---|---|
| `utils/utils.go:160-178` | `upstreamTrusted`: con la lista vuota, tutti sono fidati |
| `utils/utils.go:186-200` | `LoadProxyProtoConfig` imposta `ReadHeaderTimeout` solo con `proxy-protocol-use-timeout` (`:188`) |
| `sshmuxer/tcphandler.go:86-95` | wrapping dei listener dei forward TCP |
| `utils/state.go:170` | il primo `RemoteAddr()` innesca la lettura bloccante dell'header |
| go-proxyproto v0.16.0 | `DefaultReadHeaderTimeout = 10s`; `LocalAddr`/`RemoteAddr` bloccanti (`protocol.go:332`, `:348`) |

**Problemi.**
1. **Spoofing.** Con `--proxy-protocol-listener` (o `--proxy-protocol` sul lato SSH) e `--proxy-protocol-trusted-upstreams` vuoto, che è il default, chiunque può inviare un header `PROXY` e scegliere il proprio IP sorgente.
   - Elude `whitelisted-ips`, `banned-ips` e i filtri per paese.
   - Falsifica i log.
2. **Protocolli server-first** (MySQL, SMTP, FTP, POP/IMAP) sui forward TCP con `proxy-protocol-listener`.
   - La lettura dell'header aspetta dati dal client, mentre il client aspetta il banner del server.
   - Ogni connessione senza header (policy `USE`) **stalla 10 s**.
3. **Timeout fuorvianti.**
   - `--proxy-protocol-use-timeout=false` non significa "nessun timeout": si applicano i 10 s della libreria.
   - `--proxy-protocol-timeout` (default 200 ms) vale solo con `use-timeout=true`.
   - Il valore 0 non disabilita il timeout.

**Fix suggerito.**
- Rendere obbligatorio `trusted-upstreams` quando il PROXY protocol è attivo (Fatal all'avvio se è vuoto), oppure usare `REJECT` per default sugli upstream non fidati.
- Per i protocolli server-first: policy `REQUIRE` per gli upstream fidati, oppure un timeout breve.
- Documentare la semantica dei timeout.

**Test di regressione.**
- Un header `PROXY TCP4 6.6.6.6 …` inviato da un IP non fidato deve essere ignorato o rifiutato.
- Con un server finto di tipo MySQL, il banner deve arrivare entro 100 ms.

---

### B-12 — Console: memoria, CPU e dati sensibili

- **Categoria:** memory leak / DoS / privacy
- **Severità:** Media
- **Stato:** **[C]**
- **In produzione:** sì (admin console attiva, `service-console-websocket-messages` lasciato al default di 200)
- **Dove:**

| Dove | Cosa |
|---|---|
| `httpmuxer/proxy.go:263` | ispezione WebSocket se `consoleEnabled() && service-console-websocket-messages > 0`; default 200 in `cmd/sish.go:148` |
| `wsinspect/parser.go:22`, `:250-278` | un payload compresso viene tenuto **intero** fino a 8 MiB, qualunque sia il limite |
| `wsinspect/deflate.go:16`, `:61-98` | inflate fino a 64 MiB anche con limite 0, solo per contare i byte |
| `httpmuxer/proxy.go:281-303` (risposte) e `:329-351` (richieste) | con limite `-1`, `io.ReadAll` completo |
| `utils/console.go:499-513` | `AddRoute` per ogni tunnel HTTP |
| `utils/console.go:618-647` | `BroadcastRoute` serializza e salva la history anche senza nessuno spettatore |
| `utils/console.go:121-122` | token letto dalla query string (`:121`) o dall'header `x-authorization` (`:122`) |
| `requestData` | clona gli header della richiesta, inclusi `Authorization` e `Cookie` |

**Problemi.**
1. **Ispezione WebSocket in produzione.** Ogni WebSocket di qualunque tunnel viene ispezionato.
   - Un visitatore può inviare messaggi compressi (permessage-deflate) fino a 8 MiB: sish li bufferizza e li decomprime fino a 64 MiB.
   - Il costo è in memoria (per connessione e per direzione) e in CPU.
   - Esempio: 100 WS concorrenti × 8 MiB × 2 direzioni ≈ 1,6 GiB.
2. **Buffering dei body.**
   - Con `service-console-max-content-length=-1` ("illimitato") ogni richiesta e risposta di lunghezza nota viene bufferizzata per intero prima dell'inoltro: memoria illimitata (OOM su download o upload grandi) e niente streaming.
   - Col default (1 MiB) lo stesso accade per i body sotto 1 MiB.
   - In produzione (limite 0) il problema non si pone.
3. **History.**
   - Restano le ultime 25 richieste per route (≤ 64 MiB per route, ≤ 512 MiB in totale), anche senza spettatori.
   - Gli header dei visitatori vengono conservati: chi ha il token admin vede le credenziali dei visitatori di **tutte** le navi.
4. **Token admin nella query string.** La console accetta il token anche via header (`console.go:122`), ma l'help (`cmd/sish.go:109`) e l'uso da browser portano alla forma `?x-authorization=` (`:121`): il token finisce nei log di accesso di nginx e nella cronologia del browser [V deployment].

`CheckOrigin` restituisce sempre true (`console.go:30-32`), ma da solo non è sfruttabile perché l'autenticazione è a token e non usa cookie (Info).

**Fix suggerito.**
- Ispezione e history solo quando c'è uno spettatore connesso, oppure su opt-in esplicito.
- Saltare l'inflate quando il limite è 0, e limitare il numero di ispezioni concorrenti.
- Redazione di `Authorization`, `Proxy-Authorization`, `Cookie` e `Set-Cookie`.
- Token via header, oppure scambio una tantum con un cookie `HttpOnly`.
- Rifiutare `-1`, oppure applicare un tetto rigido.

**Mitigazione immediata.**
- `--service-console-websocket-messages=0`.
- `--service-console-history=0` se basta la vista live.
- Disattivare `--admin-console` quando non serve.

**Test di regressione.**
- wsinspect: un messaggio compresso da 8 MiB con limite 0 non deve essere decompresso (asserzione su allocazioni e tempo).
- console: per una richiesta con `Authorization`, il campo nel JSON deve risultare redatto.

---

## 5. Finding a severità Bassa

### B-13 — Pool di connessioni verso il backend "stale": 502 sporadici sulle richieste non idempotenti

- **Stato:** [C] per il meccanismo. La semantica di retry di `net/http` (solo richieste ripetibili) è [C-likely], perché questo punto della stdlib non è stato riletto.
- **In produzione:** sì, perché con `--idle-connection=false` l'`IdleConnTimeout` è di 90 s.
- **Dove:** `httpmuxer/proxy.go:56-69` (`IdleConnTimeout` 90 s, `MaxIdleConnsPerHost: 64`).

**Descrizione.**
- Le connessioni verso i backend delle navi restano nel pool per 90 s.
- Molti backend chiudono i keep-alive prima: Node.js e Apache dopo 5 s, gunicorn dopo 2 s.
- La chiusura impiega la latenza one-way nave→sish per arrivare a sish.
- In quella finestra sish può riusare una connessione già chiusa. Per POST, PUT e PATCH non c'è retry automatico, quindi il visitatore riceve un 502.

**Impatto.** 502 sporadici dopo periodi di inattività, con probabilità proporzionale alla latenza one-way.

**Fix.** Rendere `IdleConnTimeout` configurabile, ad esempio `--http-backend-idle-timeout`, con un default inferiore al keep-alive tipico dei backend. In alternativa, documentare di portare il keep-alive dei backend sopra i 90 s.

**Test.** Backend con keep-alive di 1 s e netem a 100 ms. Ripetere 1000 volte la sequenza GET → pausa di ~1 s → POST e contare i 502.

### B-14 — Redirect loop dietro il terminatore TLS (`force-all-https` / `force-https`)

- **Stato:** [C]
- **In produzione:** no; è una trappola latente.
- **Dove:**
  - `httpmuxer/httpmuxer.go:272-285`: redirect se `force && c.Request.TLS == nil && https`;
  - `:321-339`: il forcing viene da `force-all-https` oppure dal `ForceHTTPS` di una connessione;
  - l'opzione per client è ammessa solo con `--force-https` (`sshmuxer/channels.go:320`).

**Descrizione.**
- Dietro nginx, che inoltra a sish `:80`, `c.Request.TLS` è sempre nil.
- Con `--https=true` (come in produzione) più `--force-all-https`, o `--force-https` con l'opzione client `force-https=true`, ogni richiesta riceve un 302 verso lo stesso URL https: loop infinito.
- `X-Forwarded-Proto` viene ignorato.
- `--proxy-ssl-termination` esiste, ma cambia solo gli URL mostrati (`sshmuxer/httphandler.go:152-174`).
- In produzione `--https=true` avvia anche il listener TLS di sish su :443 e il watcher dei certificati, che con nginx davanti probabilmente non servono. `--proxy-ssl-termination=true` è il flag pensato per questo caso [V deployment: verificare che nessuno usi direttamente sish :443].

**Fix.** Niente redirect se `RemoteAddr` è un proxy fidato e `X-Forwarded-Proto` vale `https`, oppure se è attivo `proxy-ssl-termination`.

**Test.** Richiesta senza TLS con `X-Forwarded-Proto: https` da un proxy fidato, con `force-all-https`: deve rispondere 200 e non 302.

### B-15 — `verifyDNS` sincrono, senza timeout, sul percorso di binding

- **Stato:** [C]
- **In produzione:** sì per gli utenti a chiave; nessuna lookup per gli utenti a password, che non hanno `Permissions`.
- **Dove:**
  - `utils/utils.go:933-953`: `net.LookupTXT` senza context (`:943`);
  - chiamanti: `:1275` (`GetOpenSNIHost`) e `:1423` (`GetOpenHost`);
  - default `verify-dns=true` (`cmd/sish.go:92`).

**Descrizione.**
- Ogni bind HTTP o SNI di un utente a chiave esegue una lookup TXT sincrona di `_sish.<nome>.`, dentro il loop sequenziale delle richieste.
- L'errore viene scartato: `verifyDNS` restituisce `err` solo quando c'è un match, quindi i log Debug "error looking up txt records for host" a `:1278` e `:1426` sono codice morto.
- Con un DNS lento, ogni forward si somma all'attesa di 1 s per un massimo di 5 s × 2 tentativi (resolver di Go).
- La funzione serve a dimostrare i domini custom tramite record TXT, che la produzione non usa: i subdomain sono fissi.
- I nomi dei tunnel finiscono inoltre al DNS upstream.

**Fix.**
- Config: `--verify-dns=false`.
- Codice: `net.Resolver.LookupTXT(ctx)` con un timeout di ~2 s e una cache, propagando l'errore.

**Test.** Resolver che punta a un server che non risponde: il bind deve completarsi entro il timeout.

### B-16 — Nessuno shutdown ordinato (SIGTERM) e tre handler `os.Interrupt` → `os.Exit(0)`

- **Stato:** [C]
- **Dove:**
  - `sshmuxer/sshmuxer.go:233-239`;
  - `utils/utils.go:438-442` e `:489-493`.

**Descrizione.**
- SIGTERM non viene gestito.
- Come PID 1, il runtime di Go esce con `exit(128+sig)`, cioè **143** (`runtime/signal_unix.go:969-995`) [C stdlib; la versione di Go usata per l'immagine v4.1.2 è [V]].
- Non c'è nessun drain:
  - i listener non vengono chiusi in modo ordinato;
  - le richieste in corso vengono troncate;
  - i client non ricevono alcun messaggio;
  - i socket unix restano nel `/tmp` del container, che sopravvive a `docker restart`.

**Impatto.** Basso: il riavvio interrompe comunque tutti i tunnel. Le navi vedono il FIN e si riconnettono in ~30 s (§2.5).

**Fix.**
- Usare `signal.NotifyContext(ctx, SIGINT, SIGTERM)` con un unico handler.
- Alla ricezione:
  - chiudere gli accept;
  - chiamare `httpServer.Shutdown(ctx)`;
  - inviare ai client un log "server restarting";
  - chiudere le connessioni SSH;
  - rimuovere i socket.

**Test.** Test di integrazione sul binario: SIGTERM, poi exit 0 entro N s e socket rimossi.

### B-17 — Configurazione: errori di parsing ignorati, hot reload parziale, `os.Exit(1)` dentro viper

- **Stato:** [C]
- **Dove:**
  - `cmd/sish.go:183`: errore di `ReadInConfig` ignorato;
  - `cmd/sish.go:190`: `WatchConfig` sempre attivo;
  - `cmd/sish.go:243-245`: `OnConfigChange` si limita a loggare;
  - `cmd/sish.go:247`: `utils.Setup()` eseguito una volta sola. Non è idempotente: accoda alle liste dei ban (`utils/utils.go:114-116`).
  - viper v1.21.0:
    - `WatchConfig` (`viper.go:318-368`) chiama `os.Exit(1)` se `fsnotify.NewWatcher` fallisce, invoca il callback anche dopo un reload fallito, e un evento Remove termina il watcher;
    - `ReadInConfig` (`:1518-1544`) esegue `v.config = config` **senza lock**.

**Problemi.**
1. Un YAML malformato fa partire sish con i default, cioè con nomi casuali, senza alcun errore.
2. L'hot reload cambia i valori letti a runtime ma non quelli derivati in `Setup` (filtri IP, ban, upstream, logger).
   - Il risultato è uno stato misto.
   - Un salvataggio non atomico può caricare un file vuoto.
   - "reloaded configuration file" viene loggato anche quando il reload fallisce.
3. Data race tra il reload e i `viper.Get*` sui percorsi caldi.
   - In produzione non c'è un file di config, ma il watcher sulla directory è comunque attivo.
4. Se le istanze inotify sono esaurite, `os.Exit(1)` all'avvio provoca un crash loop. `fs.inotify.max_user_instances` vale 128 per UID ed è condiviso da tutti i container root dell'host [C dep; probabilità V deployment].

**Fix.**
- Fallire subito se `--config` è passato e il parsing fallisce.
- Attivare il watch solo se il file esiste e su opt-in.
- Fare il reload sotto lock, con validazione e ricostruzione dello stato derivato.
- Usare un watcher proprio al posto di `viper.WatchConfig`.

**Test.**
- Avvio con un YAML invalido: exit diverso da 0.
- Reload con un file invalido: resta la config precedente e viene loggato un Error.

### B-18 — `ParseAddress` va in panic o in "missing port"; `GenerateAddress` rompe IPv6

- **Stato:** [C, repro]
- **Dove:**
  - `utils/listen.go:44-53`: a `:49-50` viene controllato `len(addressList) == 2` invece di `len(addressSplit) == 2`;
  - `utils/listen.go:56`: `GenerateAddress` usa `"%s:%d"`.

**Riproduzione.** `TestQAReproParseAddress`:

| Input | Esito |
|---|---|
| `localhost:2222` | ok |
| `tcp://localhost:2222` | `address tcp: missing port in address` → Fatal all'avvio |
| `localhost:80,localhost:81` | **panic** `index out of range [1] with length 1` |
| `tcp://127.0.0.1:80,127.0.0.1:81` | ok (`127.0.0.1`, `80`) |
| tre indirizzi, tutti con `tcp://` | `missing port` |
| `[::1]:2222` | ok |
| `GenerateAddress("::1", 8080)` | `"::1:8080"` (invalido; atteso `[::1]:8080`) |

**Impatto.**
- Fallimenti all'avvio con indirizzi multipli o con lo schema, che `Listen` dichiara di supportare.
- Bind IPv6 dei forward TCP rotti [V per ogni chiamante].

**Fix.** Usare `net.JoinHostPort`. Per ogni elemento, togliere `scheme://` e poi usare `net.SplitHostPort`.

**Test.** La tabella sopra, con i risultati attesi.

### B-19 — Porte: `-R 0:` sempre rifiutato con force, parsing in base 0, probing O(range)

- **Stato:** [C, repro]
- **Dove:**
  - `utils/utils.go:220-253`: `ParseUint(…, 0, 16)` accetta esadecimale e ottale;
  - `:255-300`: start casuale, poi Listen+Close sequenziali;
  - `:305-317`: `CheckPort`;
  - `sshmuxer/tcphandler.go:27`: `tcpPort != bindPort && force-requested-ports`.

**Riproduzione.**
- `CheckPort(0, "45000-45004")` restituisce `not a safe port`.
- `parsePortRanges("0x50, 010")` restituisce `[{80 80} {8 8}]` con `err=nil`.

**Problemi.**
1. Con `--force-requested-ports=true`, una richiesta di porta casuale (`-R 0:…`) viene sempre rifiutata con il messaggio fuorviante "error assigning requested port to tunnel".
2. `0100-0200` viene interpretato come 64-128, mentre `08000` dà un errore. È una trappola.
3. Nel caso peggiore il probing esegue un numero di syscall pari all'ampiezza del range (64k con il default). Il check è affetto da TOCTOU, e range sovrapposti vengono contati due volte (bias nella scelta).

**Fix.**
- Usare la base 10.
- Con force, interpretare la porta 0 come "casuale nel range", oppure dare un messaggio chiaro.
- Fare il probing per campionamento casuale, con un limite di tentativi.

**Test.** Quelli del repro, con i risultati attesi.

### B-20 — `-R :porta` e `-R '*:porta'` diventano un alias invece di una porta TCP

- **Stato:** [C] lato sish; [C-likely] lato OpenSSH (`channel_rfwd_bind_host`, sorgente non letto qui).
- **Dove:** `sshmuxer/requests.go:198-211`. Per le porte diverse da 80 e 443, un indirizzo che non è un IP né `localhost`, compreso `""`, diventa un `AliasListener`.

**Descrizione.**
- OpenSSH invia `""` per `-R :45001:…` e `-R '*:45001:…'`, e `"localhost"` quando l'indirizzo è omesso.
- sish crea quindi un alias `:45001` senza errori. La nave crede di aver pubblicato la porta, che invece non è aperta.
- La forma corretta, già usata in §3, è `-R 45001:localhost:5432`.

**Fix.** Trattare `""`, `"*"`, `"0.0.0.0"` e `"::"` come forward TCP, coerentemente con la semantica `GatewayPorts` di OpenSSH.

**Test.** Un `tcpip-forward` con `Addr=""` e porta 45001 deve creare un listener TCP sulla 45001.

### B-21 — Client `-N`: `StripPath` mai inizializzato, il path non viene rimosso

- **Stato:** [C]
- **Dove:**
  - `sshmuxer/sshmuxer.go:343-358`: il costruttore non imposta `StripPath`;
  - `sshmuxer/channels.go:124`: il campo viene scritto solo all'avvio della sessione;
  - `httpmuxer/httpmuxer.go:358-375`: un valore diverso dal globale sovrascrive il globale.

**Descrizione.**
- Senza sessione, `StripPath` resta `false`. Con il default `strip-http-path=true`, httpmuxer usa `false` e il prefisso dei tunnel basati su path non viene rimosso.
- Succede lo stesso con i client a sessione, per le richieste che arrivano prima della riga `:124`.

**Impatto.** Solo per i tunnel HTTP basati su path; la produzione usa i subdomain.

**Fix.** Inizializzare `StripPath: viper.GetBool("strip-http-path")` nel costruttore, oppure usare un valore a tre stati.

**Test.** Holder `/api` con una connessione senza sessione: una richiesta a `/api/x` deve arrivare al backend come `/x`.

### B-22 — Un errore sull'alias chiude l'intera connessione dell'operatore

- **Stato:** [C]
- **Dove:** `sshmuxer/channels.go:456-560`. Ogni errore in `handleAlias` chiama `sshConn.CleanUp(state)`:
  - `unable to load tcp alias` (`:489-496`);
  - errori di selezione del backend (`:510-521`);
  - errori di dial (`:559`).

**Descrizione.**
- Un operatore con più `-L` o ProxyJump verso navi diverse perde **tutto** se anche un solo alias manca per un momento, ad esempio mentre una nave si riconnette (finestra di ~60-75 s, §1.3).
- Il log non riporta il nome dell'alias richiesto, quindi la diagnosi è difficile.
- §8 descrive questo comportamento come normale ("Il -L cade").

**Fix.** Rifiutare solo il canale con `newChannel.Reject(ssh.ConnectionFailed, …)`, senza `CleanUp`, e loggare il nome dell'alias.

**Test.** Due `-L` verso due alias, di cui uno assente: l'altro deve continuare a funzionare.

### B-23 — `banned-aliases` funziona solo con la forma `nome:porta`

- **Stato:** [C]
- **Dove:**
  - `utils/utils.go:72` e `:114-116` (normalizzazione);
  - `:1535` (`alias = lower(addr):port`);
  - `:1565` (`inList`, che fa un match esatto).

**Descrizione.** `--banned-aliases=admin` non impedisce di registrare `admin:22`: funziona solo `admin:22`. Né l'help né la documentazione lo dicono.

**Fix.** Confrontare anche la sola parte del nome, oppure supportare `admin:*`.

**Test.** Con `banned-aliases=admin`, il bind di `admin:22` deve essere rifiutato.

### B-24 — Matching HTTP: prefisso del path senza confine di segmento, Host case-sensitive, opzioni non deterministiche con il LB

- **Stato:** [C]
- **Dove:**
  - `utils/utils.go:1647`: `strings.HasPrefix(path, l.HTTPUrl.Path)` e confronto dell'host case-sensitive;
  - `httpBindingConflict`, ~`:1145`;
  - `httpmuxer/httpmuxer.go:268-269`: hostname non convertito in minuscolo;
  - `:377-381`: `TrimPrefix` senza confine;
  - `:358-375` e `:384-399`: vince la prima connessione con un `HostHeader`.

**Descrizione.**
- Il tunnel `/api` intercetta anche `/apix`, che viene riscritto come `x`, senza lo `/` iniziale.
- `Host: Barca1.…` dà 404 se nginx non converte l'host in minuscolo; il `$host` di nginx è già in minuscolo [V deployment].
- Con `http-load-balancer`, l'`HostHeader` e lo `StripPath` effettivi sono quelli di una connessione a caso.

**Fix.**
- Confine di segmento: `p == path || strings.HasPrefix(path, p+"/")`.
- `strings.ToLower(hostname)`.
- Garantire lo `/` iniziale dopo `TrimPrefix`.
- Tenere le opzioni per holder e non per connessione.

**Test.** Test a tabella su `MatchHTTPHolder` e sulla riscrittura del path.

### B-25 — Host key: `ssh_key` corrotta dà un crash loop, `ssh_key` assente fa ruotare la chiave in silenzio

- **Stato:** [C-likely]
- **Dove:**
  - `utils/utils.go:342-418`: `loadPrivateKeys`, che con `count == 0` chiama `loadPrivateKey`;
  - `:885-~920`: `loadPrivateKey`. Se il file non è leggibile ne genera uno nuovo; se il parsing fallisce chiama `Fatal("unable to parse private key")`.

**Descrizione.**
1. Una `ssh_key` corrotta (ad esempio scritta con il disco pieno) fa fallire ogni avvio: con `--restart=always` si ottiene un crash loop.
2. Una `ssh_key` assente (volume non montato, path sbagliato) fa generare in silenzio una nuova host key. Tutta la flotta fallisce con `Host key verification failed` e serve un intervento manuale su ogni nave.
3. La passphrase di default (`cmd/sish.go:66`) è pubblica, quindi la cifratura della chiave su disco non protegge nulla.

**Fix.**
- Non generare mai una chiave se `--private-keys-directory` è stato configurato esplicitamente; usare un opt-in `--generate-host-key`.
- Scrivere la chiave generata in modo atomico (file temporaneo + rename).
- Dare un messaggio d'errore chiaro.

**Test.**
- Chiave corrotta: errore esplicito.
- Directory vuota in modalità strict: exit diverso da 0.

### B-26 — Possibile panic per type assertion non controllata `.(*net.TCPAddr)` (header PROXY)

- **Stato:** [C] per il codice. Il trigger è stretto e non è stato riprodotto.
- **Dove:** `utils/state.go:349-351`: `sshConn.SSHConn.RemoteAddr().(*net.TCPAddr)` e `LocalAddr().(*net.TCPAddr)`, senza controllo `ok`, quando l'indirizzo del visitatore non è `*net.TCPAddr`.

**Condizioni.** Servono tutte insieme:
- `--proxy-protocol-listener`, con un upstream fidato;
- un tunnel con l'opzione `proxy-protocol`;
- un visitatore con un header v2 di famiglia UDP (go-proxyproto restituisce `*net.UDPAddr`, `v2.go:337`);
- la connessione SSH del proprietario arrivata anch'essa con un indirizzo PROXY non TCP.

Il risultato è un panic in una goroutine senza recover, cioè il **crash dell'intero processo**. Inoltre, in quel ramo l'header PROXY riporta gli indirizzi della nave invece di quelli del visitatore.

**Fix.** Un type switch con fallback (nessun header, oppure il comando `LOCAL`) e un `recover` nelle goroutine per connessione.

**Test.** Unit test con una connessione finta che restituisce un `*net.UDPAddr`.

### B-27 — Transport verso il tunnel senza `ResponseHeaderTimeout` né limite di connessioni

- **Stato:** [C]
- **Dove:** `httpmuxer/proxy.go:37-71`.
  - Mancano `ResponseHeaderTimeout` e `MaxConnsPerHost`.
  - A `:39-45`, un errore nella decodifica base64 viene solo loggato e il dial parte con un indirizzo spazzatura.

**Descrizione.**
- Un backend che accetta e non risponde tiene ferme richieste e goroutine finché il visitatore o nginx non rinunciano (`proxy_read_timeout`, 60 s di default [V deployment]).
- Un burst apre N canali `forwarded-tcpip` verso la nave, senza limite.

**Fix.**
- `ResponseHeaderTimeout` configurabile (60-120 s).
- `MaxConnsPerHost` (64-128).
- Restituire un errore quando la decodifica fallisce.

**Test.** Con un backend muto, sish deve restituire 504 entro il timeout.

### B-28 — Il drain di `checkSession` resta attivo anche dopo che la sessione si è aperta

- **Stato:** [C] per il meccanismo; frequenza [V].
- **Dove:** `sshmuxer/handle.go:54-83`. Se la sessione non si apre entro 2 s dal primo `tcpip-forward`, parte una goroutine che legge `Messages` fino a `Close`, anche se la sessione si apre più tardi.

**Descrizione.**
- Da quel momento due consumatori si contendono i messaggi: circa metà di quelli destinati al client (URL assegnati, avvisi, log) va persa a caso.
- Con `-n -T` la sessione si apre subito dopo i forward, quindi serve un ritardo anomalo superiore a 2 s tra i due eventi, ad esempio per perdite al setup.

**Fix.** Nel drain, fare `select` anche su `<-sshConn.Session` e terminare quando la sessione si apre.

**Test.** Con la sessione aperta a 3 s, tutti i messaggi devono arrivare alla sessione.

### B-29 — `CleanUp` cancella `state.SSHConnections` per indirizzo remoto, senza controllarne l'identità

- **Stato:** [C]. Gli effetti sono [C-likely], perché gli usi di `state.SSHConnections` sono stati letti solo in parte.
- **Dove:** `utils/conn.go:151-166`: `state.SSHConnections.Delete(s.SSHConn.RemoteAddr().String())`.

**Descrizione.**
- Dietro uno sslh non trasparente tutte le connessioni arrivano dall'IP di sslh, con porte effimere riutilizzate.
- Il `CleanUp` tardivo di una connessione vecchia può quindi rimuovere la voce di quella nuova.
- Di conseguenza la console admin e le statistiche non vedono più quella nave.

**Fix.** Usare `CompareAndDelete`, oppure indicizzare per un ID univoco.

**Test.** Due `SSHConnection` con lo stesso `RemoteAddr`: il `CleanUp` della prima non deve rimuovere la seconda.

### B-30 — Loop `Handle` duplicati sugli holder condivisi; listener pubblicato prima del balancer

- **Stato:** [C]
- **Dove:**
  - `sshmuxer/requests.go:458-459` avvia `go tH.Handle(state)` anche sugli holder a cui ci si è uniti (join);
  - `sshmuxer/tcphandler.go:99-100` pubblica il listener prima di `Balancers.Store` (`:147`).

**Descrizione.**
- Con il load balancer TCP o SNI, ogni join aggiunge un loop di accept sullo stesso listener.
- Un visitatore che arriva nella finestra tra `:100` e `:147` non trova il balancer, viene loggato "unable to load connection location" e la connessione viene chiusa.

**Fix.**
- Avviare `Handle` solo se l'holder è stato appena creato.
- Pubblicare il listener dopo la registrazione, sotto `BindLock`.

**Test.** Dopo tre join, i loop di accept attivi devono essere uno solo.

---

## 6. Informativi: hardening, osservabilità, packaging, documentazione

### B-31 — Elenco di punti minori [C, salvo diversa indicazione]

**Log e osservabilità**
- `utils/utils.go:533` logga a livello Debug i `keyBytes` grezzi di ogni file non parsabile della directory delle chiavi.
- `loadPrivateKeys` logga un Error per ogni `.pub` presente nella directory delle chiavi private (rumore).
- `httpmuxer/httpmuxer.go:114` chiama `gin.ForceConsoleColor()`, quindi codici ANSI nelle righe di log [C-likely].
- Viene loggato a Info `accepted ssh connection` per ogni connect TCP, scanner compresi (`sshmuxer.go:315-318`). Gli errori degli hello SNI sono loggati a livello Error.

**Parsing delle opzioni**
- Opzioni `exec`: `strings.Split(commandFlag, "=")` (`channels.go:168`) tronca i valori al secondo `=`.
- `bind-http-auth`: `strings.Split(…, ":")` (`utils.go:1389`) tronca la password al secondo `:`.

**Comportamento di console, alias e forward**
- Console: a ogni riconnessione di una nave la route cambia ID e perde la history (`console.go:538-564`, `AddRoute`).
- La risposta a `tcpip-forward` riporta come porta quella richiesta, anche se ne è stata assegnata un'altra. È innocuo, perché OpenSSH legge la porta solo per le richieste con porta 0.
- `GetOpenAlias` gira in un `for checkAlias() {}` senza limite di tentativi (`utils.go:1582`). Con nomi casuali da 3 caratteri lo spazio è di 46.656 alias.
- Allowlist alias e utenti a password: la loro fingerprint è `""` (`sshmuxer.go:352`), quindi con `--tcp-aliases-allowed-users` gli alias degli utenti a password non sono raggiungibili, salvo `tcp-aliases-allowed-users=any`. Il comportamento è fail-closed, quindi corretto.
- Con la console attiva, il prefisso `/_sish/` viene intercettato su tutti i tunnel (`httpmuxer.go:401-404`): un backend non può servire path che iniziano così.
- `streamlocal-forward@openssh.com` (`-R /path`) non è supportato.

**Sicurezza**
- `CheckOrigin` restituisce sempre true (`console.go:30-32`). Non è sfruttabile, perché l'autenticazione richiede il token e non usa cookie.
- `NewForwarder` usa `forward.New(true)` di oxy (`httpmuxer/proxy.go:182`). L'`HeaderRewriter` aggiunge sempre `X-Forwarded-Server` con l'hostname del container, in produzione `sish.noc` (`--hostname` in §2.1). Con `TrustForwardHeader: true` conserva inoltre `X-Real-Ip` e `X-Forwarded-Proto/Host/Port` già presenti quando `dropForwardHeaders` non li rimuove, cioè per le richieste che arrivano da proxy fidati [C].
- Il canale `forwarded-tcpip` riporta come origine l'indirizzo del bind (o `127.0.0.1`), mai l'IP del visitatore (`sshmuxer/requests.go`, loop :522-571). Senza PROXY protocol la nave non sa chi si connette ai forward TCP e agli alias [C].
- Timer `cleanup-unauthed`: una goroutine con timer per ogni connect TCP, mai cancellata; `clientLoggedIn` diventa true anche quando l'handshake fallisce (`sshmuxer.go:298-322`) [C].
- `append-user-to-subdomain`: lo username lo sceglie il client, quindi non è un confine di sicurezza (soprattutto con una password condivisa).
- Default deboli: passphrase pubblica, nomi casuali di 3 caratteri con force disattivo, `redirect-root-location` che punta al GitHub upstream.

**Avvio, watcher e gestione degli errori**
- `multilistener.Listen` non chiude i listener già aperti se un indirizzo successivo fallisce (leak all'avvio).
- `acceptLoop` di HTTPS (`https.go:52`) ritenta anche su un listener chiuso dall'esterno, con backoff di 1 s [C-likely].
- Watcher di certificati e chiavi: `w.Error` viene scartato (`utils.go:453`, `:504`); polling ogni 200 ms.
- Gli errori di `UpsertServer` vengono solo loggati (`httphandler.go:44`, `tcphandler.go:158`).

### B-32 — Packaging e immagini

- **`Dockerfile`**
  - L'immagine è `FROM scratch`, eseguita come root, con sish come PID 1 senza init (vedi B-16 per i segnali).
  - I ldflags usano `-X github.com/${REPOSITORY}/cmd.Version` con `ARG REPOSITORY=unknown`. Senza build-arg la versione resta `dev`. AGENTS.md chiede di puntare al module path `github.com/antoniomika/sish`.
- **`deploy/docker-compose.yml`** è l'esempio upstream, non usato in produzione, e non va copiato:
  - usa `antoniomika/sish:latest` senza pin;
  - usa `network_mode: host`;
  - monta `/var/run/docker.sock` nel container `dnsrobocert`, cioè privilegi equivalenti a root sull'host.
- **`Dockerfile.client`**: `SISH_PASSWORD` sta in una variabile d'ambiente, visibile con `docker inspect` e in `/proc/1/environ`. Meglio un file o un secret, come già in §10.5.
- **Server, `docker run` di §2.1** [V deployment]:
  - mancano `--log-opt`, quindi niente rotazione dei log del server salvo default in `daemon.json`;
  - manca `--ulimit nofile`, che conta per B-01, B-02 e §7.

### B-33 — Documentazione (`BEST_PARAMETERS_FOR_SHIP.md`)

| Riga / sezione | Problema |
|---|---|
| :255 | `Compression yes` non ha effetto: il server x/crypto offre solo `none` (`common.go:322`, `handshake.go:506-507`). |
| :165 | "Con `-N` non bloccano nulla" vale solo a regime, non nei primi 2 s (B-03, B-28). |
| Esempi Docker | Usano `json-file` senza `mode: non-blocking`: è l'innesco di B-03. |
| §10 | Usa `StrictHostKeyChecking=no` con `UserKnownHostsFile=/dev/null`: rischio MITM se copiato. Preferire `accept-new` con un known_hosts persistente, come in §4.1. |
| §9.1 | Propone una modifica nel fork: chi si presenta con la stessa chiave si riprende subito i propri nomi. Se più istanze condividono la chiave, si rubano i nomi a vicenda (flapping); per gli utenti a password non c'è una chiave su cui basarsi. |
| §2.1 | Contiene segreti d'esempio (`ciaociccofintapassword`, `fintotoken`): evitare che vengano riusati, e ricordare che il token admin finisce negli URL. |
| §2.2 :142 | La colonna «Prima» riporta il vecchio comando di produzione (`5m`). Il default del codice è `5s` (`cmd/sish.go:155`), quindi chi parte dai default ha una deadline di 10 s, molto aggressiva su Starlink/5G. Conviene esplicitarlo. |
| — | Non tratta `cleanup-unauthed-timeout` (B-04). |
| — | Non ha una sezione sul tuning di rete (vedi il documento sulle performance). |

---

## 7. Catene di guasto composte

1. **Da una nave bloccata a tutta la flotta** [C-likely]:
   1. B-03: una nave non drena la sessione.
   2. Ogni visita ai suoi tunnel lascia una goroutine e un fd bloccati.
   3. I fd si esauriscono (`EMFILE`).
   4. Scattano B-01 e B-02 su **tutte** le navi che in quel momento sono in `accept`.

   Le porte TCP e i forward di quelle navi restano morti anche quando i fd tornano disponibili. Un attaccante può accelerare la catena aprendo connessioni verso il tunnel bloccato. Mitigazioni:
   - fix di B-03 e di B-01/B-02;
   - `--ulimit nofile` alto, con monitoraggio;
   - Docker non-blocking sulle navi.
2. **Link degradato e disservizio prolungato:**
   1. B-05: sotto carico la deadline del ping chiude la connessione.
   2. B-04: la riconnessione fallisce finché la latenza resta sopra ~1 s.
   3. Il risultato è un disservizio di minuti, non di 60-75 s.
3. **Exec tardivo e flapping:**
   1. B-06: l'`exec` arriva dopo 1 s e il forward nasce con il tipo sbagliato.
   2. Con `force-requested-*` e `ExitOnForwardFailure` si può innescare un ciclo di riconnessioni.
   3. Combinato con B-04 il ciclo si allunga.
4. **sslh non trasparente** (B-10):
   - i filtri IP diventano inefficaci;
   - si apre la possibilità di collisioni in `CleanUp` (B-29);
   - si perde l'attribuzione nei log.

---

## 8. Lacune nei test e piano di regressione

**Copertura attuale.** I test esistenti (§1.2) coprono:
- binding e routing;
- console e redazione;
- trusted proxy;
- pipeline del forwarder;
- sessioni, exec e cancel;
- il parser di wsinspect.

Non coprono nessuno dei percorsi sotto.

| Finding | Test proposto | Tipo | Priorità |
|---|---|---|---|
| B-01 | `TestQAReproHandleExitsOnTransientAcceptError` con l'asserzione invertita | unit (utils) | P1 |
| B-02 | accept unix con errore transitorio iniettato tramite un seam | unit (sshmuxer) | P1 |
| B-03 | `TestQAReproLogToClientBlocksTCPForward` invertito; varianti HTTP (gin) e `deadline=` | unit e integrazione | P1 |
| B-04 | handshake con latenza iniettata di 1,2 s per scrittura | integrazione / laboratorio | P1 |
| B-05 | keepalive con risposta ritardata e traffico continuo | unit / laboratorio | P2 |
| B-06 | exec tardivo e traffico concorrente con `-race` | integrazione | P2 |
| B-07 | `TestQAReproProxyHeaderFromWrongConn` invertito, con `-count=20` | unit | P2 |
| B-08 | `TestQAReproCopyBothNoHalfClose` invertito, anche su `ssh.Channel` | unit | P2 |
| B-09 | rimozione della chiave → la connessione viene chiusa | integrazione | P2 |
| B-11, B-12 | header PROXY falsificato; banner server-first; WS compresso con limite 0; redazione degli header | unit | P2 |
| B-13 … B-30 | come indicato nei singoli finding | unit | P3 |

**Nota per chi scrive i test.** viper non è sicuro per `Set` e `Get` concorrenti. Le chiavi vanno impostate in `TestMain` o in `init()`, prima di avviare qualunque goroutine, come già indica il commento in `sshmuxer/handle_test.go`. Durante la scrittura dell'harness, due `viper.Set` dentro i test hanno prodotto DATA RACE spurie, sparite spostando l'impostazione in `init()`.

---

## 9. Azioni immediate senza modifiche al codice

| # | Dove | Azione | Finding mitigati |
|---|---|---|---|
| 1 | server | `--cleanup-unauthed-timeout=30s` | B-04 |
| 2 | server | `--verify-dns=false` | B-15 |
| 3 | server | `--service-console-websocket-messages=0`; valutare `--service-console-history=0`, o la console spenta quando non serve | B-12 |
| 4 | server | valutare `--log-to-client=false`; se resta attivo, applicare il punto 5 | B-03 |
| 5 | navi (Docker) | `logging: { driver: json-file, options: { mode: non-blocking, max-buffer-size: 4m, max-size: …, max-file: … } }` | B-03 |
| 6 | VPS | verificare che sslh sia trasparente; `--http-trusted-proxies=<IP nginx>/32`; nginx `proxy_set_header X-Forwarded-For $remote_addr` | B-10, B-29 |
| 7 | VPS | `--ulimit nofile=1048576:1048576` sul container sish e monitoraggio del numero di fd | B-01, B-02, §7 |
| 8 | navi | BBR, fq_codel/CAKE e `tcp_notsent_lowat` (vedi il documento sulle performance) | B-05 |
| 9 | operativo | dopo ogni rimozione di una chiave, forzare la disconnessione di quella nave, ad esempio con un riavvio pianificato | B-09 |
| 10 | doc | correggere :255 e :165, gli esempi Docker e §10 | B-33 |

---

## Appendice A — Codice dei test di riproduzione

I test vanno aggiunti a una **copia** del repo, come file del pacchetto `utils`. Per il passaggio a test di regressione si invertono le asserzioni come indicato nei singoli finding.

### A.1 `utils/qa_repro_test.go` (B-01, B-18, B-19)

```go
package utils

import (
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/antoniomika/syncmap"
	"github.com/vulcand/oxy/v2/roundrobin"
)

type flakyListener struct {
	calls int
	conns chan net.Conn
}

func (f *flakyListener) Accept() (net.Conn, error) {
	f.calls++
	if f.calls == 1 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	}
	c, ok := <-f.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (f *flakyListener) Close() error   { return nil }
func (f *flakyListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestQAReproHandleExitsOnTransientAcceptError(t *testing.T) {
	l := &flakyListener{conns: make(chan net.Conn, 1)}
	tH := &TCPHolder{Listener: l, SSHConnections: syncmap.New[string, *SSHConnection](), Balancers: syncmap.New[string, *roundrobin.RoundRobin]()}
	done := make(chan struct{})
	go func() { tH.Handle(NewState()); close(done) }()
	select {
	case <-done:
		t.Logf("REPRO: Handle returned after ONE transient EMFILE (Accept calls=%d); listener still open, nobody accepts", l.calls)
	case <-time.After(2 * time.Second):
		t.Logf("Handle kept accepting (no repro)")
	}
}

func TestQAReproParseAddress(t *testing.T) {
	cases := []string{"localhost:2222", "tcp://localhost:2222", "localhost:80,localhost:81", "tcp://127.0.0.1:80,127.0.0.1:81", "tcp://127.0.0.1:80,tcp://127.0.0.1:81,tcp://127.0.0.1:82", "[::1]:2222"}
	for _, c := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Logf("%-55q -> PANIC: %v", c, r)
				}
			}()
			h, p, err := ParseAddress(c)
			t.Logf("%-55q -> host=%q port=%q err=%v", c, h, p, err)
		}()
	}
	t.Logf("GenerateAddress(\"::1\", 8080) = %q", GenerateAddress("::1", 8080))
	_, err := CheckPort(0, "45000-45004")
	t.Logf("CheckPort(0, 45000-45004) err=%v", err)
	r, err := parsePortRanges("0x50, 010")
	t.Logf("parsePortRanges(\"0x50, 010\") = %+v err=%v", r, err)
}
```

### A.2 `utils/qa_repro2_test.go` (B-07)

```go
package utils

import (
	"encoding/base64"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/antoniomika/syncmap"
	"github.com/jpillora/ipfilter"
	"github.com/vulcand/oxy/v2/roundrobin"
)

func runProxyCase(t *testing.T, ownerPP, otherPP byte) (withHeader, n int) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "b.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	got := make(chan string, 100)
	go func() {
		for {
			c, err := ul.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 128)
				k, _ := c.Read(buf)
				got <- string(buf[:k])
				c.Close()
			}(c)
		}
	}()
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rr, _ := roundrobin.New(nil)
	_ = rr.UpsertServer(&url.URL{Host: base64.StdEncoding.EncodeToString([]byte(sock))})
	tH := &TCPHolder{Listener: tl, SSHConnections: syncmap.New[string, *SSHConnection](), Balancers: syncmap.New[string, *roundrobin.RoundRobin]()}
	tH.Balancers.Store("", rr)
	tH.SSHConnections.Store(sock, &SSHConnection{Listeners: syncmap.New[string, net.Listener](), ProxyProto: ownerPP})
	tH.SSHConnections.Store(filepath.Join(dir, "other.sock"), &SSHConnection{Listeners: syncmap.New[string, net.Listener](), ProxyProto: otherPP})
	st := NewState()
	st.IPFilter = ipfilter.New(ipfilter.Options{})
	go tH.Handle(st)
	defer tl.Close()
	n = 60
	for i := 0; i < n; i++ {
		c, err := net.Dial("tcp", tl.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("HELLO\n"))
		s := <-got
		if strings.HasPrefix(s, "PROXY ") {
			withHeader++
		}
		c.Close()
	}
	return
}

func TestQAReproProxyHeaderFromWrongConn(t *testing.T) {
	h, n := runProxyCase(t, 0, 1)
	t.Logf("REPRO A: owner did NOT ask proxy-protocol, other tunnel on same holder asked v1 -> backend got PROXY header on %d/%d conns", h, n)
	h, n = runProxyCase(t, 1, 0)
	t.Logf("REPRO B: owner asked proxy-protocol v1, other tunnel did not -> backend got PROXY header on %d/%d conns (expected %d)", h, n, n)
}
```

> Nota: in `runProxyCase` il "proprietario" è la connessione registrata con la chiave `sock`. Nessuna delle due connessioni ha listener in `Listeners`, quindi `ListenerOwner` restituisce `nil`: il test isola il solo ramo `Range` di `state.go:343-371`. Il fix proposto, cioè usare il proprietario, richiede di registrare `ul` nei `Listeners` del proprietario, come fa A.3.

### A.3 `utils/qa_repro3_test.go` (B-03, B-08)

```go
package utils

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/antoniomika/syncmap"
	"github.com/jpillora/ipfilter"
	"github.com/spf13/viper"
	"github.com/vulcand/oxy/v2/roundrobin"
	"golang.org/x/crypto/ssh"
)

func init() { viper.Set("log-to-client", true) }

// qaServerConn returns a real *ssh.ServerConn over loopback TCP (net.Pipe would
// deadlock on the simultaneous version exchange).
func qaServerConn(t *testing.T) *ssh.ServerConn {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	type res struct {
		c   *ssh.ServerConn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		a, err := l.Accept()
		if err != nil {
			ch <- res{nil, err}
			return
		}
		sc, chans, reqs, err := ssh.NewServerConn(a, cfg)
		if err == nil {
			go ssh.DiscardRequests(reqs)
			go func() {
				for nc := range chans {
					_ = nc.Reject(ssh.Prohibited, "")
				}
			}()
		}
		ch <- res{sc, err}
	}()

	b, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cc, cchans, creqs, err := ssh.NewClientConn(b, "qa", &ssh.ClientConfig{User: "barca1", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(creqs)
	go func() {
		for nc := range cchans {
			_ = nc.Reject(ssh.Prohibited, "")
		}
	}()
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { _ = cc.Close(); _ = r.c.Close() })
	return r.c
}

// TestQAReproLogToClientBlocksTCPForward: with log-to-client, a visitor TCP
// connection is only dialed to the tunnel after SendConnection hands the log
// line to the session writer. If the client does not drain its session, the
// visitor waits until the SSH connection closes.
func TestQAReproLogToClientBlocksTCPForward(t *testing.T) {
	// log-to-client is set in init(), before any goroutine starts: viper is
	// not safe for concurrent Set/Get (see handle_test.go TestMain comment).

	dir := t.TempDir()
	sock := filepath.Join(dir, "b.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	accepted := make(chan time.Time, 10)
	go func() {
		for {
			c, err := ul.Accept()
			if err != nil {
				return
			}
			accepted <- time.Now()
			_ = c.Close()
		}
	}()

	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	rr, _ := roundrobin.New(nil)
	_ = rr.UpsertServer(&url.URL{Host: base64.StdEncoding.EncodeToString([]byte(sock))})

	owner := &SSHConnection{
		SSHConn:   qaServerConn(t),
		Listeners: syncmap.New[string, net.Listener](),
		Closed:    &sync.Once{},
		Close:     make(chan bool),
		Exec:      make(chan bool),
		Messages:  make(chan string), // unbuffered, as in sshmuxer.go:349; nobody drains it (stuck session writer)
		Session:   make(chan bool),
	}
	owner.Listeners.Store(sock, ul)

	tH := &TCPHolder{Listener: tl, SSHConnections: syncmap.New[string, *SSHConnection](), Balancers: syncmap.New[string, *roundrobin.RoundRobin]()}
	tH.Balancers.Store("", rr)
	tH.SSHConnections.Store(sock, owner)
	st := NewState()
	st.IPFilter = ipfilter.New(ipfilter.Options{})
	go tH.Handle(st)

	start := time.Now()
	var visitors []net.Conn
	for i := 0; i < 5; i++ {
		c, err := net.Dial("tcp", tl.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		visitors = append(visitors, c)
	}
	defer func() {
		for _, c := range visitors {
			_ = c.Close()
		}
	}()

	select {
	case <-accepted:
		t.Fatalf("backend reached although the session writer is stuck")
	case <-time.After(3 * time.Second):
		t.Logf("REPRO: log-to-client + undrained session: 0/5 visitor TCP connections reached the backend after %v", time.Since(start).Round(time.Millisecond))
	}

	close(owner.Close)
	got := 0
	deadline := time.After(2 * time.Second)
	for got < 5 {
		select {
		case at := <-accepted:
			got++
			if got == 1 {
				t.Logf("REPRO: first backend dial only %v after the visitor connected, right after Close fired", at.Sub(start).Round(time.Millisecond))
			}
		case <-deadline:
			t.Fatalf("only %d/5 reached the backend after Close", got)
		}
	}
	t.Logf("REPRO: %d/5 visitor connections released only by Close", got)
}

// TestQAReproCopyBothNoHalfClose: a visitor that half-closes (shutdown SHUT_WR)
// after its request never gets the backend's response, because the first
// direction that ends closes both sides.
func TestQAReproCopyBothNoHalfClose(t *testing.T) {
	// idle-connection is left unset (false), so CopyBoth uses the raw conn.
	dir := t.TempDir()
	sock := filepath.Join(dir, "be.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	backendErr := make(chan error, 1)
	go func() {
		c, err := ul.Accept()
		if err != nil {
			backendErr <- err
			return
		}
		defer c.Close()
		req, _ := io.ReadAll(c) // read request until EOF (half-close propagated or full close)
		time.Sleep(50 * time.Millisecond)
		_, err = c.Write([]byte("RESPONSE-to-" + string(req)))
		backendErr <- err
	}()

	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	go func() {
		w, err := tl.Accept()
		if err != nil {
			return
		}
		r, err := net.Dial("unix", sock)
		if err != nil {
			return
		}
		CopyBoth(w, r)
	}()

	c, err := net.Dial("tcp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("REQ"))
	_ = c.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, rerr := io.ReadAll(c)
	berr := <-backendErr
	t.Logf("REPRO: visitor half-closed after request; got response %q (read err %v); backend write err: %v", resp, rerr, berr)
	if len(resp) == 0 {
		t.Logf("REPRO: response lost: CopyBoth has no half-close")
	}
}
```

---

## Appendice B — Comandi ed esiti

**Preparazione della copia usa-e-getta** (il repo resta intatto):

```sh
rm -rf /tmp/sish-qa && mkdir -p /tmp/sish-qa
tar --exclude=.git --exclude=dist --exclude=docs/public -cf - . | tar -C /tmp/sish-qa -xf -
# aggiungere i tre file dell'Appendice A in /tmp/sish-qa/utils/
cd /tmp/sish-qa
GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local go test -count=1 -race -run 'QARepro' -v ./utils/
```

**Esito dell'ultima esecuzione completa** (`-race -count=1`, 07/12/2026):

```
qa_repro2_test.go:73: REPRO A: owner did NOT ask proxy-protocol, other tunnel on same holder asked v1 -> backend got PROXY header on 60/60 conns
qa_repro2_test.go:75: REPRO B: owner asked proxy-protocol v1, other tunnel did not -> backend got PROXY header on 60/60 conns (expected 60)
--- PASS: TestQAReproProxyHeaderFromWrongConn (0.02s)
qa_repro3_test.go:162: REPRO: log-to-client + undrained session: 0/5 visitor TCP connections reached the backend after 3.002s
qa_repro3_test.go:173: REPRO: first backend dial only 3.003s after the visitor connected, right after Close fired
qa_repro3_test.go:179: REPRO: 5/5 visitor connections released only by Close
--- PASS: TestQAReproLogToClientBlocksTCPForward (3.01s)
qa_repro3_test.go:235: REPRO: visitor half-closed after request; got response "" (read err <nil>); backend write err: write unix /tmp/TestQAReproCopyBothNoHalfClose2517213030/001/be.sock->@: write: broken pipe
qa_repro3_test.go:237: REPRO: response lost: CopyBoth has no half-close
--- PASS: TestQAReproCopyBothNoHalfClose (0.05s)
qa_repro_test.go:40: REPRO: Handle returned after ONE transient EMFILE (Accept calls=1); listener still open, nobody accepts
--- PASS: TestQAReproHandleExitsOnTransientAcceptError (0.00s)
qa_repro_test.go:56: "localhost:2222"                                        -> host="localhost" port="2222" err=<nil>
qa_repro_test.go:56: "tcp://localhost:2222"                                  -> host="" port="" err=address tcp: missing port in address
qa_repro_test.go:52: "localhost:80,localhost:81"                             -> PANIC: runtime error: index out of range [1] with length 1
qa_repro_test.go:56: "tcp://127.0.0.1:80,127.0.0.1:81"                       -> host="127.0.0.1" port="80" err=<nil>
qa_repro_test.go:56: "tcp://127.0.0.1:80,tcp://127.0.0.1:81,tcp://127.0.0.1:82" -> host="" port="" err=address tcp: missing port in address
qa_repro_test.go:56: "[::1]:2222"                                            -> host="::1" port="2222" err=<nil>
qa_repro_test.go:59: GenerateAddress("::1", 8080) = "::1:8080"
qa_repro_test.go:61: CheckPort(0, 45000-45004) err=not a safe port
qa_repro_test.go:63: parsePortRanges("0x50, 010") = [{low:80 high:80} {low:8 high:8}] err=<nil>
--- PASS: TestQAReproParseAddress (0.00s)
ok  	github.com/antoniomika/sish/utils	4.099s
```

L'output non contiene alcun `WARNING: DATA RACE`. I test sono **dimostrativi**: passano quando il bug si manifesta e loggano `REPRO:`. Le asserzioni per l'uso come regressione sono indicate nei singoli finding.

In questa esecuzione B-07 dà A=60/60 (sbagliato) e B=60/60 (corretto). Il singolo campione dipende dall'ordine della mappa, quindi la prova è la distribuzione su più iterazioni.

**Distribuzione di B-07** su 10 iterazioni (`-count=10 -run QAReproProxyHeader`, esecuzione precedente):

```
A=60 B=0 A=0 B=0 A=60 B=0 A=60 B=60 A=0 B=0 A=0 B=60 A=60 B=60 A=60 B=0 A=0 B=60 A=0 B=60
```

L'atteso è A=0 e B=60 in ogni iterazione. A è sbagliato in 5 iterazioni su 10 e B in 5 su 10; in 3 iterazioni (1, 3 e 8) lo sono entrambi.

**Baseline del repo** (non modificato): `go test -race -count=1 ./...` passa per tutti i pacchetti; `main`, `assets`, `cmd` e `docs/cmd` non hanno file di test.
