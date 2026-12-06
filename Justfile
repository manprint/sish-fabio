set positional-arguments := true
set dotenv-load := true
set shell := ["bash", "-c"]

# List all tasks
_default:
    @just --list

# Merge upstream/main into local main with a conflict pre-check (no push, no build)
sync-upstream:
    #!/usr/bin/env bash
    set -euo pipefail
    R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; B=$'\e[1m'; N=$'\e[0m'
    die()  { echo "${R}${B}✗ ERRORE:${N} $*" >&2; exit 1; }
    info() { echo "${C}${B}▶${N} $*"; }
    ok()   { echo "${G}✓${N} $*"; }
    warn() { echo "${Y}! ATTENZIONE:${N} $*"; }

    info "Controlli preliminari"
    git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "Non sei in un repository git."
    cd "$(git rev-parse --show-toplevel)"
    git remote get-url upstream >/dev/null 2>&1 || die "Remote 'upstream' mancante. Esegui: git remote add upstream https://github.com/antoniomika/sish && git remote set-url --push upstream DISABLED"
    git remote get-url origin >/dev/null 2>&1 || die "Remote 'origin' mancante. Esegui: git remote add origin https://github.com/manprint/sish-fabio.git"
    BR=$(git symbolic-ref --short -q HEAD || echo "(detached HEAD)")
    [[ "$BR" == "main" ]] || die "Sei su '$BR', non su 'main'. Esegui: git checkout main"
    for f in MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD rebase-merge rebase-apply; do
      [[ -e "$(git rev-parse --git-path "$f")" ]] && die "Operazione git in corso ($f). Completala o annullala (es. git merge --abort / git rebase --abort)."
    done
    if ! git diff --quiet || ! git diff --cached --quiet; then
      echo "${Y}Modifiche non committate:${N}"; git status -s --untracked-files=no | sed 's/^/    /'
      die "Working tree non pulito. Fai commit o stash prima del sync (git stash -u)."
    fi
    UNTR=$(git ls-files --others --exclude-standard)
    [[ -n "$UNTR" ]] && warn "File non tracciati presenti (git blocca il merge se upstream crea file con lo stesso nome):" && echo "$UNTR" | sed 's/^/    /'
    ok "Repository pronto (branch main, working tree pulito)"

    info "Fetch da upstream e origin (senza tag)"
    git fetch --no-tags --quiet upstream main || die "Fetch da upstream fallito (rete/permessi?)."
    git fetch --no-tags --quiet origin main || die "Fetch da origin fallito (rete/credenziali?)."
    read -r BEHIND AHEAD < <(git rev-list --left-right --count origin/main...main)
    if (( BEHIND > 0 && AHEAD > 0 )); then
      die "main locale e origin/main divergono (locale +$AHEAD, remoto +$BEHIND). Allinea prima: git pull --rebase origin main"
    elif (( BEHIND > 0 )); then
      die "main locale è indietro di $BEHIND commit rispetto a origin/main. Esegui: git pull --ff-only origin main"
    elif (( AHEAD > 0 )); then
      warn "main locale ha $AHEAD commit non ancora pushati su origin."
    fi
    ok "main allineato con origin/main"

    INCOMING=$(git rev-list --count main..upstream/main)
    UP_SHA=$(git rev-parse --short upstream/main)
    if (( INCOMING == 0 )); then
      ok "Già aggiornato: nessun nuovo commit su upstream/main ($UP_SHA)."
      exit 0
    fi
    BASE=$(git merge-base main upstream/main)
    info "Nuovi commit da upstream/main: $INCOMING (base $(git rev-parse --short "$BASE") → $UP_SHA)"
    git log -n 40 --no-decorate --format='    %h %ad %s' --date=short main..upstream/main
    (( INCOMING > 40 )) && echo "    ... e altri $((INCOMING - 40))"

    OVERLAP=$(comm -12 <(git diff --name-only "$BASE" main | sort) <(git diff --name-only "$BASE" upstream/main | sort) || true)
    if [[ -n "$OVERLAP" ]]; then
      warn "File modificati sia da te che da upstream (da rivedere anche se il merge è automatico):"
      echo "$OVERLAP" | sed 's/^/    /'
    fi

    info "Verifica conflitti (simulazione, nessuna modifica al repository)"
    if MT=$(git merge-tree --write-tree --name-only --messages main upstream/main 2>&1); then
      ok "Nessun conflitto previsto"
    else
      RC=$?
      (( RC == 1 )) || die "git merge-tree fallito (rc=$RC): $MT"
      FILES=$(echo "$MT" | sed -n '2,/^$/p' | sed '/^$/d' | sort -u)
      MSGS=$(echo "$MT" | sed -n '/^$/,$p' | sed '/^$/d')
      echo
      echo "${R}${B}==================== CONFLITTI RILEVATI ====================${N}"
      echo "Nessuna modifica è stata applicata: main è invariato."
      echo "main          : $(git log -1 --format='%h %s' main)"
      echo "upstream/main : $(git log -1 --format='%h %s' upstream/main)"
      echo "merge-base    : $(git log -1 --format='%h %s' "$BASE")"
      echo "File in conflitto ($(echo "$FILES" | wc -l)):"
      while IFS= read -r f; do
        echo "  - $f"
        echo "      commit tuoi    : $(git log --format='%h %s' "$BASE"..main -- "$f" | paste -sd ';' -)"
        echo "      commit upstream: $(git log --format='%h %s' "$BASE"..upstream/main -- "$f" | paste -sd ';' -)"
      done <<< "$FILES"
      echo "Messaggi git:"
      echo "$MSGS" | sed 's/^/    /'
      echo "${R}${B}=============================================================${N}"
      die "Sync interrotto per conflitti. Passa questo report all'agente per la risoluzione."
    fi

    info "Merge di upstream/main in main"
    PRE=$(git rev-parse --short HEAD)
    if ! OUT=$(git merge --no-ff --no-edit -m "Merge upstream/main ($UP_SHA, $INCOMING commit) into main" upstream/main 2>&1); then
      echo "$OUT" | sed 's/^/    /'
      [[ -e "$(git rev-parse --git-path MERGE_HEAD)" ]] && git merge --abort
      die "Merge fallito: main ripristinato a $PRE."
    fi
    ok "Merge completato: $(git log -1 --format='%h %s')"
    git diff --stat "$PRE" HEAD | tail -n 1 | sed 's/^/    /'
    info "main allineato a upstream (solo locale). Annullare: git reset --hard $PRE"
