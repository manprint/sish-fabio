set positional-arguments := true
set dotenv-load := true
set shell := ["bash", "-c"]

go_image := "golang:1.27"
lint_image := "golangci/golangci-lint:v2.15.0"
goreleaser_image := "goreleaser/goreleaser:v2.20.5"
registry := "ghcr.io"
platforms := "linux/arm/v7,linux/arm64,linux/amd64"
ci_cpus := "8"
ci_mem := "8g"
ci_builder := "sish-ci"
ci_cache := env("XDG_CACHE_HOME", env("HOME") + "/.cache") + "/sish-ci"
_drun := "docker run --rm --init --cpus " + ci_cpus + " --memory " + ci_mem + " -u \"$(id -u):$(id -g)\" -e HOME=/tmp -e GOCACHE=/cache/go-build -e GOMODCACHE=/cache/go-mod -e GOLANGCI_LINT_CACHE=/cache/golangci-lint -e GOTOOLCHAIN=local -v \"" + ci_cache + "\":/cache -v \"" + justfile_directory() + "\":/src -w /src"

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

# CI: run all original workflows locally in containers (lint, test, docs, goreleaser, image)
ci: ci-lint ci-test ci-docs ci-goreleaser ci-image

_ci-prep:
    @mkdir -p "{{ci_cache}}/go-build" "{{ci_cache}}/go-mod" "{{ci_cache}}/golangci-lint"

# CI build.yml/test: golangci-lint
ci-lint: _ci-prep
    {{_drun}} {{lint_image}} golangci-lint run ./...

# CI build.yml/test: go test -race with coverage
ci-test: _ci-prep
    {{_drun}} {{go_image}} sh -c 'go test -v ./... -cover -race -coverprofile=/tmp/coverage.out && go tool cover -func=/tmp/coverage.out | tail -n 1'

# CI docs.yml: build docs site into docs/public (publish to pgs skipped)
ci-docs: _ci-prep
    {{_drun}} {{go_image}} make ssg

# CI release.yml: goreleaser snapshot into dist/ (no publish)
ci-goreleaser: _ci-prep
    #!/usr/bin/env bash
    set -euo pipefail
    MOD=$(awk '/^module /{print $2; exit}' go.mod)
    CFG=$(mktemp); trap 'rm -f "$CFG"' EXIT
    # ldflags must target the Go module path, not the fork repo path
    sed -E "s#github\.com/[^/]*httpRepo[^/]*/cmd#${MOD}/cmd#g" .goreleaser.yml > "$CFG"
    grep -q "${MOD}/cmd.Version" "$CFG" || { echo "ERRORE: patch ldflags di .goreleaser.yml fallita" >&2; exit 1; }
    chmod 644 "$CFG"
    {{_drun}} -v "$CFG":/goreleaser.yml:ro {{goreleaser_image}} release --snapshot --clean --parallelism 4 -f /goreleaser.yml
    for BIN in dist/*linux_amd64*/*; do [[ -x "$BIN" ]] && { echo "--- $BIN -v"; "$BIN" -v; break; }; done; true

# CI build.yml/build: multi-arch images loaded into local docker, tagged for the origin repo
ci-image plat=platforms:
    #!/usr/bin/env bash
    set -euo pipefail
    G=$'\e[32m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'
    ORIGIN=$(git remote get-url origin)
    REPO=${ORIGIN#*github.com[:/]}; REPO=${REPO%.git}; REPO=${REPO,,}
    MOD=$(awk '/^module /{print $2; exit}' go.mod)
    SHA=$(git rev-parse HEAD)
    BRANCH=$(git symbolic-ref --short -q HEAD || true)
    TAG=$(git describe --tags --exact-match --match 'v*' 2>/dev/null || true)
    VERSION=${TAG:-${BRANCH:-${SHA:0:7}}}
    SUFFIX=""
    if [[ -n "$(git status --porcelain)" ]]; then
      SUFFIX="-dirty"
      echo "${Y}! Working tree non pulito: tag e versione con suffisso -dirty${N}"
      git status -s | sed 's/^/    /'
    fi
    VERSION="${VERSION}${SUFFIX}"
    TAGS=()
    [[ -n "$BRANCH" ]] && TAGS+=("${BRANCH//\//-}${SUFFIX}")
    [[ -n "$TAG" ]] && TAGS+=("${TAG}${SUFFIX}")
    [[ -n "$TAG" && -z "$SUFFIX" ]] && TAGS+=("latest")
    TAGS+=("${SHA}${SUFFIX}")
    DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    LICENSE=$(head -n 1 LICENSE 2>/dev/null | awk '{print $1}')
    DESC=$(timeout 10 gh repo view "$REPO" --json description -q .description 2>/dev/null || true)
    LABELS=(
      --label "org.opencontainers.image.title=${REPO#*/}"
      --label "org.opencontainers.image.url=https://github.com/${REPO}"
      --label "org.opencontainers.image.source=https://github.com/${REPO}"
      --label "org.opencontainers.image.version=${VERSION}"
      --label "org.opencontainers.image.created=${DATE}"
      --label "org.opencontainers.image.revision=${SHA}"
    )
    [[ -n "$LICENSE" ]] && LABELS+=(--label "org.opencontainers.image.licenses=${LICENSE}")
    [[ -n "$DESC" ]] && LABELS+=(--label "org.opencontainers.image.description=${DESC}")
    ARGS=(--build-arg "DATE=${DATE}" --build-arg "VERSION=${VERSION}" --build-arg "COMMIT=${SHA}" --build-arg "REPOSITORY=${MOD#github.com/}")
    if ! docker buildx inspect {{ci_builder}} >/dev/null 2>&1; then
      docker buildx create --name {{ci_builder}} --driver docker-container \
        --driver-opt "cpuset-cpus=0-$(( {{ci_cpus}} - 1 ))" --driver-opt "memory={{ci_mem}}" >/dev/null
    fi
    PUSH_LIST=()
    for target in release build-image; do
      IMG="{{registry}}/${REPO}"; [[ "$target" == "build-image" ]] && IMG="${IMG}-build-image"
      TARGS=(); for t in "${TAGS[@]}"; do TARGS+=(-t "${IMG}:${t}"); PUSH_LIST+=("${IMG}:${t}"); done
      echo "${B}▶ build target=${target} platforms={{plat}} → ${IMG}${N}"
      docker buildx build --builder {{ci_builder}} --platform "{{plat}}" --target "$target" \
        "${TARGS[@]}" "${LABELS[@]}" "${ARGS[@]}" --load .
    done
    echo "${B}▶ verifica versione${N}"
    docker run --rm "{{registry}}/${REPO}:${SHA}${SUFFIX}" -v
    docker buildx stop {{ci_builder}}
    echo
    echo "${G}${B}✓ Immagini pronte in locale.${N} Per pubblicarle:"
    echo "    docker login {{registry}} -u ${REPO%%/*}"
    for i in "${PUSH_LIST[@]}"; do echo "    docker push $i"; done

# CI cleanup: remove buildx builder, CI caches and build artifacts (images are kept)
ci-clean:
    -docker buildx rm {{ci_builder}}
    -chmod -R u+w "{{ci_cache}}" 2>/dev/null; rm -rf "{{ci_cache}}"
    git clean -fdX -- dist docs/public
    @echo "Immagini locali conservate. Rimuoverle: docker images '{{registry}}/*/*sish*'"
