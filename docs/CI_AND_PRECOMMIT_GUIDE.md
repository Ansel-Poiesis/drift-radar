# DriftRadar CI/CD 与 Pre-commit 落地运维手册（v2.3）

本手册说明如何将 DriftRadar 接入 GitHub Actions、GitLab CI、本地 Git `pre-commit` Hook、Docker 容器环境，以及老项目“零阵痛”渐进式治理路线。

---

## 一、本地 Git Pre-commit 毫秒拦截

仓库根目录已提供标准 `.pre-commit-hooks.yaml`。在你的业务仓库 `.pre-commit-config.yaml` 中加入：

```yaml
repos:
  - repo: https://github.com/Ansel-Poiesis/drift-radar
    rev: v2.3.0
    hooks:
      - id: drift-radar
```

或直接在原生 `.git/hooks/pre-commit` 中写入：

```bash
#!/usr/bin/env sh
drift-radar scan . --staged --cache --fail-on high
```

- `--staged` 全仓构建规则图谱，但**只拦截触及本次 `git diff --cached` 暂存文件的冲突**，不因历史存量债务卡住提交；
- `--cache` 复用 `.driftradar/cache.db` 增量哈希缓存，大仓二次提交通常在几十毫秒内完成。

### 本地开发热监听（`watch`）

修改 Prompt、制度文档或代码期间可开一个终端实时监听：

```bash
drift-radar watch . --open-discovery --blame
```

保存文件即刻增量重编译，只输出新增与已修复的矛盾清单。

---

## 二、GitHub Actions 集成（SARIF + PR Comment + 自动补丁）

```yaml
name: DriftRadar Invariant Gate

on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  drift-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # `--diff` 与 `--blame` 均需要完整提交历史

      - name: Run DriftRadar
        uses: Ansel-Poiesis/drift-radar@v2
        with:
          target: "."
          diff-range: "origin/${{ github.base_ref }}...HEAD"
          open-discovery: "true"
          install-extras: "ci"   # 仅装 AST + Z3，不含 Office/Web，装包快一倍
          fail-on: "high"
          sarif-out: "driftradar.sarif"
          patch-out: "driftradar-alignment.diff"
          pr-comment-out: "driftradar-pr-comment.md"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: driftradar.sarif
```

---

## 三、Docker 轻量容器化（GitLab CI / Jenkins / 企业内网）

仓库根目录内置多阶段极简 `Dockerfile`（基于 `python:3.11-slim`，仅安装 `[ci]` 轻量依赖，非 root 用户运行）：

```bash
# 构建镜像
docker build -t drift-radar:2.3.0 .

# 挂载当前仓库执行离线扫描 + Git 归因 + 补丁导出
docker run --rm -v "$(pwd):/workspace" drift-radar:2.3.0 \
  scan /workspace --open-discovery --blame \
  --html-out /workspace/.runtime/report.html \
  --patch-out /workspace/.runtime/alignment.diff \
  --fail-on high
```

### GitLab CI 片段示例

```yaml
drift_radar:
  image: drift-radar:2.3.0
  stage: test
  variables:
    GIT_DEPTH: 0
  script:
    - drift-radar scan . --diff "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME...HEAD" --blame --sarif-out gl-drift.sarif --fail-on high
  artifacts:
    when: always
    paths:
      - gl-drift.sarif
```

---

## 四、老仓库“三步零阵痛”落地策略

直接对多年老项目开 `--fail-on medium` 全仓阻断通常会一次性炸出大量历史漂移，建议按三步推进：

1. **第 1 周（只拦新增，不拦存量）**
   - 运行 `drift-radar init .` 生成初版 `.driftradar.yaml`，在 `authority.paths` 中明确团队的唯一权威真源（法务制度或 OpenAPI 契约）；
   - CI 接入 `--diff origin/main...HEAD --blame --fail-on high`，本地接入 `--staged`，保证**不再引入新的跨介质打架**。
2. **第 2 周（存量盘点与到期豁免）**
   - 启动 `drift-radar serve .`，邀请研发与产品/法务一起查看「跨介质冲突拓扑图」与「Z3 反例试算沙盒」；
   - 短期内需保留兼容的老规则用「签收临时豁免」记入 `.driftradar-ignore.yaml` 并设定 30–90 天到期日。
3. **第 3 周起（趋势清零与自动补丁）**
   - 每周在主干跑 `drift-radar scan . --record --cache`，用 `drift-radar trend .` 观察存量曲线持续下降；
   - 对纯阈值滞后项运行 `drift-radar scan . --patch-out alignment.diff` → `git apply alignment.diff` 批量收口。
