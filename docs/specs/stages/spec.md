# proxprobe: независимые этапы build/check/render

## Goal

Дать возможность собирать пул узлов, проверять его и рендерить профиль
отдельными запусками, не теряя совместимость с полным прогоном `proxprobe` и
с вызовом из `providermux egress_refresh`.

## Out of scope

- Новые проверки besides `tcp` и `http`.
- Изменение формата `sub.yaml`, `config.yaml` и `report.txt`.
- Изменение сетевых параметров проверок и портов mihomo.
- Замена `sources.yaml` или формата подписок.

## Acceptance

- AC-1: `proxprobe build` пишет `build.json` с каноническими узлами и
  метаданными источников; `sub.yaml` не создаёт. `check: go test ./cmd/proxprobe -run TestBuildCheckRenderNone`.
- AC-2: `proxprobe check --check=tcp|http` читает `build.json`, сохраняет
  вердикты в `checked.json`; повторный HTTP не стирает TCP, повторный TCP
  стирает HTTP. `check: go test ./internal/artifact -run TestResetFor`.
- AC-3: `proxprobe render` отказывается от устаревшего `checked.json` и пишет
  `sub.yaml`/`report.txt` только по живым узлам. `check: go test ./internal/artifact -run TestValidateRejectsStale`.
- AC-4: `proxprobe run` и вызов без подкоманды дают прежний результат, включая
  `--check=none`. `check: go test ./cmd/proxprobe`.
- AC-5: секреты не попадают в файлы с широкими правами. `check: go test ./internal/artifact -run TestSaveBuildIsPrivate`.
- AC-6: README описывает команды, артефакты, коды возврата и совместимость.
  `check: grep -q 'proxprobe build' README.md && grep -q -- '--checked' README.md`.

## Status

done

## Decisions

- `build.json` — канонический пул `model.Node`, а не `sub.yaml`: клиентская
  подписка является результатом `render`, а не промежуточным форматом.
- `checked.json` хранит хеш пула. `render` не может смешать новые узлы со
  старыми вердиктами.
- Проверки накладываются по каноническому порядку `tcp`, `http`; повторный
  запуск этапа сбрасывает его и все последующие, но сохраняет предыдущие.
- `run` остаётся полным конвейером и сохраняет артефакты этапов, чтобы
  отладка шла тем же кодом, что и раздельный запуск.
- Артефакты с секретами пишутся `0600`, каталог состояния — `0700`.

## Verify log

- `CGO_ENABLED=0 go build ./...` — exit 0.
- `CGO_ENABLED=0 go vet ./...` — exit 0.
- `CGO_ENABLED=0 go test ./... -count=1` — exit 0.
- `gofmt -l .` — clean outside `vendor/gopkg.in/yaml.v3`.
- Live smoke: `build` → 15 nodes; `check --check=none` → empty checks;
  `render` → 15 unchecked nodes; `check --check=http` → 15 verdicts, 0 alive;
  `render` → exit 1, report only; stale `checked.json` → exit 2.
