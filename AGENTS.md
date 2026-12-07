# AGENTS.md — sish-fabio (fork privato di sish)

## Repo
- `origin`  → https://github.com/manprint/sish-fabio.git (repo di lavoro, push qui)
- `upstream` → https://github.com/antoniomika/sish (solo fetch; push `DISABLED`, `tagOpt=--no-tags`)
- Nessuna MR verso upstream: sviluppi privati.

## Sync con upstream
- `just sync-upstream`: fetch, pre-check conflitti (`git merge-tree`), merge `--no-ff` in `main` locale. Mai push, mai build: si fanno a mano.
- In caso di conflitti la recipe non modifica nulla e stampa un report (file, commit di entrambi i lati, messaggi git): usarlo per risolvere.
- Merge, non rebase (main è pubblicato).

## Policy
- Tag: solo nostri (`v1.0.0` = punto di partenza, upstream `a4fd30f`). Mai `git fetch upstream --tags` (upstream ha tag con stessi nomi).
- GitHub Actions disabilitate sul repo; workflow upstream (`build.yml`, `docs.yml`, `release.yml`) richiedono secret assenti.
- `.github/dependabot.yml` rimosso: se upstream lo modifica → conflitto modify/delete, risolvere con `git rm .github/dependabot.yml`.

## CI locale (workflow originali in container, Actions GitHub spente)
- `just ci` = `ci-lint` (golangci-lint) → `ci-test` (go test -race) → `ci-docs` (make ssg → docs/public) → `ci-goreleaser` (snapshot → dist/) → `ci-image`.
- `ci-image [plat=...]`: buildx multi-arch (arm/v7, arm64, amd64) caricata nel docker locale come `ghcr.io/<origin-repo>[-build-image]:{branch,tag,latest,sha}`; mai push (comandi stampati). Tree sporco → suffisso `-dirty`.
- Ldflags: `REPOSITORY`/goreleaser puntano al module path (`github.com/antoniomika/sish`), non al repo fork, altrimenti la versione resta `dev`.
- Limiti risorse: container `--cpus 8 --memory 8g`, builder buildx `sish-ci` con cpuset 0-7. Cache Go in `~/.cache/sish-ci`.
- `just ci-clean`: rimuove builder, cache, dist/ e docs/public (immagini conservate).
- Versioni tool pinnate in testa al `Justfile`.

## Tunnel dalle navi (Starlink/5G)
- `docs/BEST_PARAMETERS_FOR_SHIP.md`: config server (`force-requested-*`, `ping-client 10s/50s`), client ssh/autossh (manuale, systemd, Docker), motivazioni e limiti. Regola: `T_server (~60s) ≤ T_client (ServerAlive 15×4)`.
- `Dockerfile.client`: Alpine + autossh + tini, `command` = soli argomenti ssh, supporta `SISH_NOTE`/`SISH_NOTE_FILE`. Pubblicata come `ghcr.io/manprint/sish-fabio-client:{vX.Y.Z,latest,sha}` (multi-arch, buildx `--push - < Dockerfile.client`, niente `-f` con stdin; comando in `docs/BEST_PARAMETERS_FOR_SHIP.md` §7.2). Pacchetto GHCR nuovo = privato: visibilità da cambiare a mano nella UI.
- Note di connessione: `SISH_NOTE` (SendEnv) o `note=` (ultima opzione exec), flag `--client-note-max-length` (default 1024), pulsante Notes nella dashboard; doc §11.
- Server di produzione: `sish.adiprint.it` (v4.1.2 = `a4fd30f`). Non toccarlo: test solo con sish locale.
