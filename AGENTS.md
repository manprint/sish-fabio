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

## Build
- Go (`go build ./...`), Docker (`Dockerfile`), docs via `Makefile`.
