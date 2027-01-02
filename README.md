# logpipe-audit

[![PyPI](https://img.shields.io/pypi/v/logpipe-audit)](https://pypi.org/project/logpipe-audit/) [![Python](https://img.shields.io/pypi/pyversions/logpipe-audit)](https://pypi.org/project/logpipe-audit/) [![License](https://img.shields.io/pypi/l/logpipe-audit)](LICENSE) [![CI](https://github.com/minato-works/logpipe-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/minato-works/logpipe-audit/actions/workflows/ci.yml)

Vector / Fluent Bit のログパイプライン設定を静的解析し、エラーなくログが消える
「サイレントロス」のリスクを、重大度・理由・修正方法・出典つきで指摘する監査CLI。
設定ファイルは外部送信せず、ローカルで完結する。[English](README.en.md)

> 状態: alpha（v0.2.1、513ルール＋G001/G002）。ルールは公式
> ドキュメントと実バイナリ（Vector 0.64.0 / Fluent Bit 5.2.2）での
> 実測に基づく。`main` が PyPI 版より新しい場合は、未リリース分が
> [CHANGELOG.md](CHANGELOG.md) に一覧されている。

## なぜ必要か

`vector validate` と `fluent-bit --dry-run` は「設定が読み込めるか」の検査で、
「障害時にログが残るか」までは判定しない。未設定バッファはメモリバッファ、
未設定 `Retry_Limit` は1回、`storage.type` 未設定は `memory` といった
既定値の罠や、どこにも届かない route は、検証を通ったまま静かにログを消す。
logpipe-audit はその運用セマンティクスをローカルで決定的に検査し、
重大度 high の指摘で CI を失敗させる（終了コード1）。既知のサイレントロス
パターンの検出であり、「何も消えない」ことの証明ではない。

実測例（2026-12-22、実バイナリ）:

- Fluent Bit: Tag がどの OUTPUT にも一致しない入力はルーティング時点で
  データが削除される。`--dry-run` は警告なしで終了コード0。
- Vector: `_unmatched` がどこにも接続されていない `route` は、一致しない
  イベントを全て捨てる。`vector validate` は警告するが終了コード0で CI を通る。
- Fluent Bit 5.2: `Retry-After` は既定で無視され、出力ごとの
  `throttle On` で初めて効く。アップグレードだけでは有効にならない。

Cribl / Bindplane はパイプライン自体の置換・管理が本体で、本製品は
既存の Vector / Fluent Bit 設定の監査専用という位置づけが異なる。

## こんな症状を検査する

ツール名ではなく症状から来た場合向けに、ルールが対象とする
故障の形を挙げる:

- 再起動・デプロイ後にエラーなくログが欠けている
  （メモリバッファ、ack無効、チェックポイント読み飛ばし。
  例: V001、V002、F003、F004）。
- 送信先が短時間落ちただけで Fluent Bit がログを捨てる
  （`Retry_Limit` 既定1回。F001）、`Mem_Buf_Limit` 到達で入力が
  障害中ずっと pause する（F258）。
- バッファ満杯で Vector が捨てる（`drop_newest`。V003）、`route` の
  `_unmatched` がどこにも接続されていない（V013）、Fluent Bit の
  Tag がどの OUTPUT の `Match` にも一致しない（F011）。
- 別リージョンへ配送される、時刻がずれて保存される
  （リージョン既定値。例: F167、F182、V116。タイムゾーンなし
  `Time_Format` は F091）。
- `vector validate` / `fluent-bit --dry-run` は通るのに、
  障害時にログが消える設定。

フィールド名の近似綴り（`.levle` 等）の検出は、監査対象の設定内で
上流が代入しているフィールド名との照合による。入力ペイロード由来で
設定内に代入が見えないフィールドは、正しい名前かタイプミスか
判定できないため指摘しない（誤検知回避）。近似綴り検査を効かせるには
remap / modify 等の代入段を含む設定全体を一緒に渡すこと。

## インストール

```sh
pipx install logpipe-audit
# または
uv tool install logpipe-audit
# または
pip install logpipe-audit
```

依存ゼロ（Python 3.11+ 標準ライブラリのみ）。

インストールせず試す場合（PyPI版を実行する。上記の通り `main`
より古い場合がある）:

```sh
uvx logpipe-audit audit path/to/vector.toml
uvx logpipe-audit audit path/to/fluent-bit.conf
```

AIコーディングエージェントを使う場合は、本リポジトリ同梱の
Agent Skill ラッパー
[skills/logpipe-audit/SKILL.md](skills/logpipe-audit/SKILL.md)
をエージェントの skills フォルダへコピー（またはシンボリック
リンク）すると、監査を実行すべき場面と指摘の報告方法を
エージェントが把握できます。

リポジトリのサンプルで試す場合（出力は抜粋）:

```sh
git clone https://github.com/minato-works/logpipe-audit
cd logpipe-audit
logpipe-audit audit examples/vector-risky.toml
# logpipe-audit audit: examples/vector-risky.toml (kind=vector)
#   [HIGH] V001 (sinks.out) acknowledgements が有効でない
#       ack無効では送信元は受理応答で完了とみなすが、チャネル滞留分が
#       kill/再起動で無言に消える。...
#       修正: sink単位で acknowledgements.enabled = true を設定する。...
#       出典: https://vector.dev/docs/architecture/guarantees/
```

## 使い方

```sh
logpipe-audit audit <config> [<config> ...] [--json | --sarif] [--format text|json|sarif|errorformat] [--kind vector|fluent-bit] [--fail-on high|medium|low|info] [--config .logpipe-audit.yaml] [--no-config] [--show-suppressed] [--lang ja|en] [--output PATH]
# 送信先障害に何分耐えるか（バッファ実効容量 ÷ 流入流量）
logpipe-audit tolerance <config> [<config> ...] --rate-mib-per-min 32 [--lang ja|en]
logpipe-audit tolerance <config> [<config> ...] --events-per-sec 1000 --avg-event-bytes 500
```

`tolerance` は、種別不明・送信先なし・重複コンポーネント名・読めない include など推定の前提が崩れた設定では、部分的な推定値を出さず終了コード2で拒否します。

GitHub Action:

```yaml
- uses: actions/checkout@v7
- uses: minato-works/logpipe-audit@v0.2.1
  with:
    paths: config/vector.yaml
    fail-on: high
    lang: ja
```

Action の `lang` 入力でレポート言語を固定できる（上の例は `ja`）。CLI の `--lang` も同様。なお、ロケール環境変数（LC_ALL / LC_MESSAGES / LANG）に従う自動判定は v0.2.1 から有効で、未指定だとロケールに従う（日本語ロケールまたは未設定なら日本語、それ以外は英語）。言語を固定したい場合は `--lang en` / `lang: en` のように明示すること。
Action はランナーの `python3` 3.11+ が必要（無い self-hosted では
`actions/setup-python` を足す）。`paths` は空白区切りのため空白入り
パスは不可。`@v0` は最新 0.x に追随する浮動タグで、ルール変更を
無告知で受けたくなければ上のように版固定する。

pre-commit:

```yaml
repos:
  - repo: https://github.com/minato-works/logpipe-audit
    rev: v0.2.1
    hooks:
      - id: logpipe-audit
```

pre-commit は hook の `files` パターン（ファイル名に `vector` /
`fluent-bit` を含むもの、または `vector/` / `fluent-bit/`
ディレクトリ直下の設定ファイル）に一致するステージ済みファイルしか
渡さないため、それ以外の名前・配置の分割設定は無言で対象外になり、
include 跨ぎの監査が全体監査とずれ得る。名前・配置が違う場合は
`.pre-commit-config.yaml` で `files:` を上書きし、全体監査は CI に
残すこと。パターンに一致するシンボリックリンクの設定もリンク先を
監査する（リンク切れは G002 high で、無言の合格にはならない）。
Python 3.11+ が必要。

MegaLinter: プラグイン descriptor を追加する（固定版 PyPI パッケージを
入れ、一致ファイルを1つのマージ済み設定として監査する）:

```yaml
PLUGINS:
  - https://raw.githubusercontent.com/minato-works/logpipe-audit/main/mega-linter-plugin-logpipe-audit/logpipe-audit.megalinter-descriptor.yml
```

URL は有効化済み descriptor を含むリリースタグが出るまで `main` 参照
（descriptor 自体がパッケージ版を固定する）。

- 終了コード: `--fail-on`（既定 high）以上の指摘があれば 1、なければ 0、使い方・抑制設定のエラーは 2。CIに組み込める。`--version` で版を表示する。
- 単体配布: 依存ゼロのため `python3 scripts/build_pyz.py` で単一実行ファイル（zipapp、`dist/logpipe-audit.pyz`）にもできる。
- `--json` で機械可読出力（rule / severity / title / detail / fix / source / applies_to /
  component）。指摘はコンポーネント単位（`sinks.risky`、`OUTPUT http (Match risky.*)` 等）で出る。
- `--sarif`（または `--format sarif`）で SARIF 2.1.0 を出す。GitHub code scanning の
  upload-sarif にそのまま渡せる。重大度は level（high=error / medium=warning /
  low・info=note）に写し（信頼性監査なので security-severity は付けない）、
  行番号は捏造せずファイル＋
  コンポーネント（logical location）で指す。重複排除用の partialFingerprint 付き。
  ```yaml
  - run: logpipe-audit audit config/vector.yaml --sarif > logpipe-audit.sarif
    continue-on-error: true  # 指摘で落ちても SARIF は上げる
  - uses: github/codeql-action/upload-sarif@v4
    with: { sarif_file: logpipe-audit.sarif }
  ```
- `--format errorformat` で reviewdog / Vim errorformat 形式
  （`file:1:1: e: [V001] (sinks.out) ...`、重大度文字 e/w/i/n）を1指摘1行で出す。
  reviewdog なら `-efm='%f:%l:%c: %t: %m'`、SARIF 経路なら `-f=sarif` でもよい
  （既定の added フィルタでは未変更行の指摘が落ちる点に注意。行番号は
  コンポーネント単位のため 1 に固定し、捏造しない）。
- 複数ファイル・ディレクトリを渡すと1つのマージ済み設定として監査する
  （Vector と Fluent Bit が混在する場合は種別ごとに分けて両方監査し
   `kind=mixed` を返す。混在時に種別不明のファイルは落とさず G002）。
  （Vector の複数 `--config` / `--config-dir` の `sinks/<id>.yaml` 形式、
  Fluent Bit classic の `@INCLUDE`（ワイルドカード・再帰・循環検出）と
  YAML の `includes:` に対応。相対パス解決は公式仕様どおり）。
  Fluent Operator CRD（ClusterOutput 等）は未対応で、監査済みに見せないためG002（high）として出す。Vector 設定内のコンポーネント／キーの重複定義（TOML の通常・ドット・インラインキー、YAML、後勝ちになる JSON の重複キー含む。validate が duplicate entry で拒否、0.64.0 実測）も、Fluent Bit の同一セクション内キー重複・`[SERVICE]` 二重定義（Path 等は読み込み中止、Match/Tag 等は警告のみで後勝ち上書き、5.2.2 実測）も、定義をマージして監査済みに見せないため G002（high）として出す。Vector JSON 設定も種別判定して監査する。include 先が読めない・一致しない・循環する場合も G002（high）として
  出し、監査が不完全なまま CI が通らないようにする。
- ディレクトリ監査はシンボリックリンク先のサブディレクトリも辿り（循環は検出して止まる）、拡張子なし／`.cfg`／`.ini` でもコンポーネント構造が読める設定は監査対象に含める。壊れた設定リンクや読めないサブディレクトリは黙って飛ばさず G002（high）。DaemonSet・Chart.yaml・kustomization・docker-compose・workflow・Ansible playbook・GitLab CI / Azure / Bitbucket Pipelines・Prometheus / Alertmanager / Grafana provisioning / Loki・OpenAPI・mkdocs・Taskfile・package.json / pyproject.toml / Cargo.toml・Buildkite / Concourse・Fly.io / Wrangler / Netlify / Render 等のデプロイ設定・nginx / Redis / PostgreSQL 等の非ログ系 `.conf` 等、設定を含まないマニフェストはディレクトリ走査の対象外（埋め込み設定を含む ConfigMap / Argo CD Application と、未対応の Fluent Operator CRD は対象に残る。Ansible ロール配置（defaults/vars/group_vars）や supervisord / logrotate / fail2ban / Samba / BIND / dhcpd / squid / keepalived / chrony / WireGuard / journald 等の古典的非ログ `.conf` も対象外。Promtail・Fluentd・rsyslog・Telegraf・Beats 系・syslog-ng・Grafana Alloy（`.alloy`）等の未対応ログパイプラインは、監査済みに見せないため G002 として残る。Terraform / Nomad 等の HCL に template / user_data で埋め込まれた Vector / Fluent Bit 設定は走査に含めて監査する（埋め込みのない素の IaC は対象外）。Ansible 等のテンプレート形式（`vector.yaml.j2` / `fluent-bit.conf.j2` 等、中身がログ設定の場合）、Vector Remap の `.vrl`、Fluent Bit Lua フィルタの署名を持つ `.lua`、Kafka Connect / Log4j2 の `.properties`、Logback / Log4j2 の `.xml`、Logstash `.pipeline` も走査に含める（nginx テンプレートや Neovim の `init.lua` 等、署名のない汎用ファイルは対象外）。マニフェストを明示的に渡した場合は未監査として G001/G002）。`--output` は入力・include 先・抑制設定と同じファイル（ハードリンク含む）への上書きを拒否する。 remap の `file:` / Lua フィルタの `script` 参照は設定の隣（または作業ディレクトリ）で解決して中身を監査し（abort / return -1 等）、相対参照先が無ければ G002（絶対パスのコンテナ内マウント先は対象外）。Helm values の `luaScripts:` や ConfigMap に埋め込まれた `.lua` / `.vrl` 本文も参照名で解決して監査し、`luaScripts` 宣言があるのに無い名前を `/fluent-bit/scripts/` で参照していれば G002。`existingConfigMap`（Fluent Bit）/ `existingConfigMaps`（Vector）指定時は values 内の設定が死に設定になるため、実効設定未監査として G002 を出す。Fluent Bit chart 既定の `Parsers_File` 絶対パス（イメージ同梱 `parsers.conf` / chart 描画 `custom_parsers.conf`）は部分上書き values でも欠落扱いせず、逆に `config.service` 上書きで `custom_parsers.conf` 行を落として `customParsers` が死んでいる場合は G002。後継 fluent-bit-collector chart の `config.pipeline` 構造化 values も監査し、`config.luaScripts` / `config.extraFiles`（死にキー、正はトップレベル `luaScripts` / `extraConfig`）は G002。`extraConfig` が `config.includes` 未列挙、`config.parsersFile` が chart の提供しないパスを指す場合も G002。旧 chart で `args` の `--config` を `fluent-bit.conf` 以外へ切り替えると `config.*` classic 設定は死に設定として G002、未参照の `config.extraFiles` も G002。Vector chart で `args` が既定 `--config-dir /etc/vector/` を置き換えると `customConfig` は死に設定として G002（追記マージは対象外）。後継 chart で include された（または `parsersFile` が指す）`extraConfig` の構造化本文は本体 pipeline と結合して監査し、文字列値・`service:` 重複・キー `fluent-bit` の衝突・includes ワイルドカードの自己一致は G002。Vector chart の `customConfig` は既定設定の完全置換なので、sources/sinks の片方欠落と、probe があるのに `api.enabled: true` が無い形も G002。これらの Helm values チェックは umbrella chart で `vector:` / `fluent-bit:` 配下に入れ子になった values にも効く。親 chart が `global.vectorConfig` を ConfigMap 化して `existingConfigMaps` で指す公式パターンでは、実効設定が同一ファイル内にあり監査済みのため G002 にしない。
- 対応形式: Vector TOML / YAML / JSON、Fluent Bit classic / YAML。
  Kubernetes ConfigMap のブロック文字列や Helm values（`customConfig:` /
  `config.inputs:` 等）に埋め込まれた設定も、コンポーネント単位で解析する。
  ただし監査対象は原則レンダリング後の設定で、Helm values を直接渡す場合は
  埋め込み設定として読める範囲だけが対象になる（`{{ .Values.x }}` 等の
  プレースホルダは実効値不明として info 格下げ）。確実なのは
  `helm template` の出力を監査すること。
  レンダリング結果はファイルに書かず `helm template ... | logpipe-audit audit -` と標準入力へ直接渡せる（`-` は audit / tolerance 共通、ファイルとの混在も可。Fluent Bit の相対 include はカレントディレクトリ基準で解決する）。
  Fluent Bit YAML の `defaults:`＋anchor/merge（`<<: *anchor`、5.2.1 以降）と
  input/output 配下の `processors:`、Vector YAML の anchor/merge/alias
  （コンポーネント全体のエイリアス含む）も展開・認識する（`defaults:` 単体では
  何も自動適用されない点も含め、5.2.2 / 0.64.0 実測）。
  安全な sink / output が1つあっても、危険な兄弟コンポーネントは隠れない。
- 環境変数・Helm テンプレートのプレースホルダ（`${VAR}` / `{{ .Values.x }}`）は
  実効値不明として info に格下げする（危険な既定値と断定しない）。
  sink type / 出力プラグイン名自体がプレースホルダの場合も同様。
  逆に Vector 設定内の不正な UTF-8・生の NUL バイトは Vector 自体が
  読み込みを拒否する（0.64.0 実測）ため G002 high とする
  （Fluent Bit はコメント内なら許容するため対象外、5.2.2 実測）。
- 意図的破棄（Vector blackhole / Fluent Bit null）は info の確認事項のみ。
  デバッグ併用が多い console / stdout、スクレイプ型 prometheus_exporter、
  fire-and-forget の statsd は info に格下げする（stdout を回収する本番経路なら
  high として扱う旨を指摘文に明記。配送型メトリクス sink は格下げしない）。
- 意図的な設定への指摘は、リポジトリにコミットする `.logpipe-audit.yaml`
  （カレントディレクトリから自動検出、`--config` で明示、`--no-config` で無効化）
  で抑制できる。各項目はルール・任意でコンポーネント・**必須の理由**・任意の
  期限（`expires`、過ぎると指摘が復活）を持つ。未知ルール・理由なしは
  設定エラー（終了コード2）で、どの指摘にも一致しない抑制は警告になる
  （陳腐化した例外を溜めないため）。抑制分は終了コードと SARIF から外れ、
  text / JSON には件数（JSON は理由付き明細）が残り、`--show-suppressed`
  で明細を表示する。インラインコメント方式は採らない（JSON にコメントが
  書けず、Helm レンダリングで消え、「設定が無い」系の指摘には付ける行が
  定まらないため）。
  ```yaml
  suppressions:
    - rule: F016
      component: OUTPUT http
      reason: "total_limit_size 1G は文書化済みの破棄ポリシー"
      expires: 2027-06-30
  ```
- サンプル: `examples/vector-risky.toml` / `fluent-bit-risky.conf`（指摘が出る側）、
  `vector-route-unmatched.toml` / `fluent-bit-unmatched.conf`（行き先のない経路）、
  `vector-safe.toml` / `fluent-bit-safe.conf`（high/medium が出ない側。誤検知チェック用）、
  `vector-mixed.toml` / `fluent-bit-mixed.conf`（安全と危険の混在。検出漏れチェック用）、
  `vector-template-missing.yaml`（V018 テンプレート参照フィールド欠落）。

## 対応バージョン

2026-12-22 時点で公式ドキュメントを確認した範囲: Vector 0.64 まで、Fluent Bit 5.2 まで。
これはドキュメント確認であり、全バージョンで実機検証したという意味ではない。
各指摘の `applies_to` に対象範囲、`source` に出典（公式ドキュメント、または
「自社実測（公開出典は未確認）」）を明記する。出典のないルールは追加しない。

## ルール（513件＋G001/G002）

全ルールに英語タイトルがある: `audit --lang en` は指摘ごとに
英語タイトル・コンポーネント・出典URLを出し、全515ルールには
英語の why/fix 1文も付く。エラー経路も `--lang` に追随し、
抑制設定のパースエラーと `tolerance` の失敗（ファイル不在・
include 読取不可・送信先なし）は `--lang en` で英語になる。
JSON の各指摘に `title_en` と
`why_en`/`fix_en`、SARIF の shortDescription と help は英語、
`rules` サブコマンドで全カタログを
一覧できる。

Vector: V001 acknowledgements 無効 / V002 メモリバッファ / V003 when_full=drop_newest /
V004 disk max_size 小さすぎ（公式最小未満は high） / V005 decrease_ratio 値域外（公式 0<値<1） /
V006 ewma_alpha 値域外（公式 0<値<1） / V007 initial_concurrency=0（0.32以降） /
V008 retry_max_duration_secs の意味（総時間ではなく間隔上限、既定30秒。2秒設定でも14秒間に12回試行継続を0.64.0で実測） /
V009 reduce に件数／周期のフラッシュ上限なし（アイドルは expire_after_ms 既定30秒で吐き出されるが、ホットグループは無期限。expire 明示が5分超は medium、それ以外は low） / V010 disk buffer に max_size なし /
V011 acknowledgements・healthcheck・nats jetstream・splunk_hec acknowledgements の bool 省略記法（true/false とも 0.64 で読み込み拒否、実測） /
V012 blackhole sink（意図的破棄、info） /
V013 行き先のない出力（route / exclusive_route の分岐・_unmatched 未接続、
remap の dropped 未接続、sink に到達しない source は high、transform は medium。
reroute_unmatched = false の明示破棄は info） /
V014 ES request_retry_partial 無効（bulk 部分失敗が再送されず消える。未設定 high・
明示 false medium・true でも id_key なしは low） /
V015 ファイル発見間隔が長い（kubernetes_logs 既定60秒。ローテーションで発見前に消える） /
V016 remap 破棄経路に DLQ なし（drop_on_error = true は medium。abort は既定で破棄されるため
low、明示 false なら無指摘。parse_json! 等の失敗は既定では元イベントが素通りするので info。
reroute_dropped 有効＋.dropped 接続済みなら無指摘、未接続は V013） /
V017 有限で小さい retry_attempts・retry_strategy none（既定は実質無限。
窓を超える送信先障害でバッチ破棄、0.64.0 実測。request 配下の
retry_strategy は無視されるため low） /
V018 sink テンプレート参照フィールドの保証がない（{{ tenant }} 等が欠落した
イベントは破棄される。フォールバック記法は無く、上流 remap の無条件代入・
公式推奨の if !exists 既定値・file/kubernetes_logs の標準フィールドは無指摘、
条件付き代入は medium、ペイロード由来は low、代入なしは high。ただし
loki labels は破棄でなくラベル省略で配送されるため一段下げる。いずれも
0.64.0 実測。YAML の source: | ブロック文字列も読む） /
V019 破棄型 transform の極端値・構造（sample 保持率1%以下、throttle 許容
1件/分以下、dedupe fields.match は欠落同士が一致して2件目以降が全落ちする
ため low、level/service/host 等の低カーディナリティ項目だけのキーは
message・id が異なる別イベントも潰れるため medium、filter は .dropped
接続不可で info。意図的破棄自体は指摘しない） /
V020 kafka librdkafka_options の喪失設定（acks=0 は配送確認なしで medium、
acks=1 は info、message.timeout.ms 30秒未満は low。validate は通る、0.64.0 実測） /
V021 loki out_of_order_action（drop は順序外破棄で low、旧表記 deny は
0.64 で読み込み拒否のため medium。既定は 0.39 で accept に変更） /
V022 source 側の旧 acknowledgements 設定（bool／オブジェクト形式とも 0.64 で削除・読み込み拒否、実測。splunk_hec のオブジェクト形式は対象外） /
V023 buffer topology（段リスト）の到達不能段・末段 overflow・空リスト・
公式外の type/when_full（前段が overflow でない disk 段は到達不能で
実効メモリのみとして V002 high、正常な memory→disk overflow は公式の
「本番用途にはまだ適さない・順序保証なし」警告として low。末段 overflow・
空リスト・到達不能 disk 段・公式外値は medium。validate の受理／拒否は
0.64.0 実測） /
V024 Kinesis（streams / firehose）request_retry_partial 無効（部分失敗が
再送されず消える。既定 false は 0.64.0 の generate-schema で確認。未設定
high・明示 false medium） /
V025 gcp_pubsub / sematext_logs の request_retry_partial は認識されるが
無視される（validate は警告のみで exit 0、0.64.0 実測。部分再送の保証は
得られていない、medium）
V026 aws_s3 / gcp_cloud_storage の filename_append_uuid 無効（既定 true の UUID が無いと key_prefix＋時刻粒度だけでキーが決まり、同一バケット内の後続バッチが前バッチを上書きする。時刻なし／日粒度は high、分粒度 medium、秒粒度 low。validate 通過は 0.64.0 実測） /
V027 file / kubernetes_logs の ignore_older_secs が短い（mtime が
それより古い未読ファイルは警告なく読まれない。0 は high、5分未満
medium、1時間未満 low。2時間前の未読5行が =60 で0件・未設定で5件を
0.64.0 実測、validate は通る）
V030 framing の max_length が小さい（超過フレームは既定 drop で
丸ごと破棄、truncate では切り捨て＋残り破棄。0 は high、1KiB以下
medium、8KiB以下 low、truncate は一段下げ。max_length=10 で
11バイト以上の行破棄・ERROR 抑制・送信側無通知を0.64.0実測、
validate は通る。decoding.framing は無視される点も実測）
V031 kubernetes_logs の max_merged_line_bytes（結合行が上限超で
既定 drop は全体破棄、truncate は末尾欠落。0 は high、1KiB以下
medium、8KiB以下 low、truncate は一段下げ。明示した
max_line_bytes より小さいとその引き上げが頭打ちになるため
medium。公式スキーマ／リリースノートに基づく。実測は未実施:
kubernetes_logs は Kubernetes API が必須）
V032 sink encoding が message を落とす（except_fields に
message、only_fields / csv.fields に message 無しは medium、
only_fields=[] は {} 配送で high。本文なし配送・終了コード0を
0.64.0 実測。PII 除去等の意図的なら抑制で明示）
V033 codec=text/raw_message だが上流 remap が message を消す
（del(.message) は空行配送で high、条件付き削除・全体置換
. = parse_json!(.message) は medium。再代入があれば対象外。
空行配送・終了コード0・警告なしを0.64.0実測）
V034 batch.timeout_secs 極端値（リアルタイム系は60秒超 low・
600秒超 medium、オブジェクトストレージ系は3600秒超 low・
21600秒超 medium。既定は1秒／300秒。未 flush ウィンドウ内の
kill/クラッシュで消える。配送遅延を0.64.0実測）
V035 dedupe の fields.match=[]（空キー一致で異なる5件中1件のみ
配送・警告なしを0.64.0実測、high）／fields.ignore に識別
フィールド（message/id等）を含む粗キー（medium、timestamp
のみは low、cache.num_events 巨大で一段上げ）
V036 sample の ratio_field/rate_field が欠落・無効（百分率形式
10・1/N形式・非数値等）だと静的 ratio/rate へ無言フォールバック
（静的保持率1%以下 medium・10%以下 low・他 info、exclude で
一段下げ。0.64.0実測）
V037 wildcard_matching: relaxed で入力ワイルドカードが何にも
一致しない（入力ゼロのまま正常起動し宛先だけ空になる。5件中0件
配送・validate通過を0.64.0実測、high。一致していても検証無効
として low）
V038 tag_cardinality_limit の limit_exceeded_action=drop_event
（value_limit 到達後に現れた新規タグ値のメトリクスがイベントごと
破棄。value_limit=3 で10件中3件のみ配送を0.64.0実測。10以下
high・100以下 medium・他 low、drop_tag／既定は無指摘）
V039 lua hooks.process の emit 漏れ（emit なしは全量破棄で high、
分岐の中だけの emit は条件外が破棄され medium。info5＋error5で
5件のみ配送・validate通過を0.64.0実測）
V040 aggregate event_time の既定値（event_time: {} だけで
allowed_lateness_ms=0・late_events=drop・missing_timestamp=drop・
max_future_ms=10000 が入り、遅延・timestamp欠落・未来メトリクスが
破棄される。2秒遅延と60秒未来の破棄・validate通過を0.64.0実測。
forward＋metric_types 制限でもリスト外・absolute の遅延分は破棄）
V041 incremental_to_absolute の cache eviction（time_to_live 既定300秒で
5分更新の無い系列はリセット、max_events=2 実測で累積巻き戻り。未設定 low、
小さい上限・短い TTL は medium） /
V042 window の保持イベント（時間 flush なし、flush 条件が来なければ終了時も
未配送で INFO 5件中0件、num_events_before 既定100・小さいと medium） /
V043 windows_event_log の include_xml 無効（既定 false。entity 参照が
警告なしに落ちる upstream issue #27666、0.62-0.64 の期限付きルール、low） /
V044 throttle の key_field（裸の文字列 `key_field: level` はフィールド参照で
なくリテラルで全イベント1バケット、medium。`{{ level }}` のような分類項目
だけのキー＋exclude 無しも枠の奪い合いとして指摘。threshold 2/60秒で
裸2件・`{{ level }}` 4件・`{{ message }}` 10件配送を0.64.0実測） /
V045 reduce の粗い group_by（空・分類項目だけ＋merge_strategies.message
無しでは窓内の別イベントが1件に畳まれ message は先頭分のみ、数値は合算。
10件→1件を0.64.0実測。concat 等の保持戦略・識別子キー・明示 discard は
無指摘） /
V046 request.rate_limit_num / rate_limit_duration_secs = 0（validate を
通過したうえで起動時にレートリミッタの assertion で panic し配送0件、
0.64.0実測。concurrency・batch・backoff 系の 0 は validate が拒否する
ためここだけ素通り、medium） /
V047 request.timeout_secs = 0（validate 通過、全リクエスト即時タイム
アウトで配送0件・無限リトライ滞留、有限リトライ併用で即時破棄。
「タイムアウト無効」のつもりの 0 が典型、0.64.0実測、high） /
V048 fingerprint lines 2以上（checksum フィンガープリントが作れる行数に
達するまでファイルは一切読まれず、ローテーション・削除で全欠落。
lines=5 で3行ファイル配送0件・6行で全量を0.64.0実測。10以上 medium、
他 low。kubernetes_logs の fingerprint_lines は未実測で一段下げ） /
V049 ack 非対応 source（socket 全 mode / syslog / stdin / statsd /
docker_logs / kubernetes_logs / http_client / mqtt / okta / redis /
nats / websocket / exec / dnstap / file_descriptor）に ack 有効 sink
が接続（sink の ack は end-to-end にならず送信側再送は不可。validate
は警告のみで終了コード0、0.64.0で全source行列を実測。UDP・dnstap・
file_descriptor info、他 low。file/http_server/amqp/gcp_pubsub/
pulsar 等の対応 source は対象外） /
V050 lua transform で ack が途切れる（ack 対応 source→lua→ack 有効
sink で、イベントは lua 到達時点で acknowledged 扱い。応答しない
sink の背後でも file チェックポイントが全量進むことを0.64.0実測、
validate は無警告。medium。remap/reduce は ack を保持し対象外） /
V051 文字列位置の ${VAR} は既定で展開されない（環境変数補間は0.57以降
既定無効で、起動フラグが無ければ認証情報・接続先がリテラルのまま送られ
401/接続失敗が続く。0.64.0実測、認証情報 high、他 medium） /
V052 read_from=end（ignore_checkpoints 併用で停止中の行が毎回の再起動で
捨てられる、medium。単体でも静かなファイルではチェックポイントが空のまま
停止中の行を捨て続ける、low。0.64.0実測） /
V053 elasticsearch/opensearch の id_key が低カーディナリティ項目
（bulk.action 既定 index は上書きで high、create は409再送なしで
medium。0.64.0実測） /
V054 kafka auto_offset_reset（未指定は既定 largest で新規 group・
オフセット期限切れ時にバックログを読み飛ばす、medium。明示 largest
は low。0.64.0 generate-schema 実測） /
V055 journald current_boot_only 未指定（既定 true で前回ブートの
停止後エントリを読まない、low。false は systemd 250〜257 で
起動エラーになる環境あり） /
V056 ルーティングテンプレートの接頭辞欠落（file.path / kafka.topic /
aws_s3・gcp_cloud_storage key_prefix / azure_blob blob_prefix /
http uri・ヘッダ / nats subject / mqtt・pulsar topic /
clickhouse database・table / splunk index・source・sourcetype /
ES・OpenSearch bulk.index / redis key / amqp exchange・
routing_key / humio index / greptimedb table・dbname /
webhdfs prefix / doris database・table / gcp_stackdriver log_id /
humio_metrics・splunk_hec_metrics index 等 / axiom org_id /
loki tenant_id・
ラベルキー等が {{ ... }} 始まりだと 0.57+ の template
confinement で起動失敗、medium。cloudwatch stream_name・loki
ラベル値・ES data_stream dataset は免除、file は base_dir でも
可。境界外レンダリングは実行時 drop。0.64.0実測） /
V057 dangerously_allow_unconfined_template_resolution 有効
（confinement の起動時・実行時両方を sink 全体で無効化、low。0.64.0実測） /
V058 Parquet batch_encoding の schema_mode relaxed（既定。スキーマ外
フィールドが無言破棄、low。公式明記＋0.64.0 validate実測） /
V059 batch_encoding 使用時の compression 併記（トップレベル圧縮は
bypass され効かない、info。公式明記） /
V060 log_to_metric に metrics 定義なし（入力を消費して何も出ない、
high。0.64.0実測） /
V061 filter の condition が定数 false（全量破棄、high。0.64.0実測） /
V062 exec source の include_stderr: false（標準エラーが消える、low。
既定 true、0.64.0実測） /
V063 非永続 pub/sub 宛先（mqtt atmostonce / redis channel は low、
nats JetStream 無効は info。購読者不在で消える。既定値は
generate-schema で確認） /
V064 datadog_logs の truncate_oversized_logs 未設定（巨大ログが
Datadog 側で切り捨てられ得る、low。max_payload_bytes 上限超は
medium。公式スキーマ明記） /
V065 aws_cloudwatch_logs の batch が PutLogEvents 上限超
（max_bytes 1,048,576 / max_events 10,000、medium。validate は
警告なく通過、0.64.0実測） /
V066 route / exclusive_route 分岐の condition が定数 false
（分岐先に何も届かない、medium。0.64.0実測） /
V067 remap が del(.) / . = {} でイベント全体を空にする
（{} が配送される、high。0.64.0実測） /
V068 azure_blob のキー衝突（blob_append_uuid 無効＋粗い
blob_time_format は上書き、append＋粗い粒度は 50,000 ブロック
上限。公式＋0.64.0実測） /
V069 file source の exclude が include を包含（対象が
収集されない、high。0.64.0実測） /
V070 journald include_units と exclude_units の重なり
（.service 補完込み、medium。validate通過を実測） /
V071 clickhouse skip_unknown_fields で未知フィールド破棄
（low。公式＋validate実測） /
V072 loki remove_label_fields でラベル元フィールドが
本文から消える（low。既定false、validate実測） /
V073 mqtt max_packet_size が小さい（既定10,240バイト。
超えるイベントは配送されず再接続ループ、low/medium。
0.64.0実測） /
V074 mqtt retain=true＋静的 topic（最後の1件だけ保持、
low。0.64.0実測） /
V075 websocket_server message_buffering 未設定
（遅れて接続したクライアントに再生されない、low。
公式＋validate実測） /
V076 azure_logs_ingestion batch.max_bytes が
Logs Ingestion API の1MB/回を超える（既定
10,000,000バイト、medium。Microsoft公式＋validate実測） /
V077 pulsar non-persistent topic（購読者不在で保存されず
欠落、medium。公式＋validate実測） /
V078 nats jetstream message_id 固定値（重複排除で
2件目以降が消える、high。公式＋validate実測） /
V079 postgres on_conflict（do_nothing は競合行破棄 low、
既定 error は1行でバッチ全体失敗 low/medium。公式） /
V080 delay overflow_strategy=drop_newest（キュー溢れ破棄、
medium/high。0.64.0実測） /
V081 amqp properties.expiration_ms が短い（キュー滞留分が
期限切れ破棄、low/medium。公式＋validate実測） /
V082 amqp unroutable publish 検知不可（mandatory 相当なし、
テンプレート宛先・routing_key 未設定、low/medium。公式 /
V083 doris headers.max_filter_ratio（不良行が成功扱いで
破棄、low〜high。公式＋validate実測） /
V084 doris headers.where（条件外行が取り込まれない、
medium。公式＋validate実測） /
V085 greptimedb_logs extra_params skip_error /
ignore_errors（失敗行スキップ、medium。公式） /
V086 aws_sns message_deduplication_id 固定値（重複排除で
消える、high。公式＋validate実測） /
V087 nats source subscriber_capacity が小さい（溢れ破棄、
low〜high。公式） /
V088 dnstap max_frame_length が小さい（長いフレーム破棄、
low〜high。公式） /
V089 docker_logs exclude_containers 前方一致（別コンテナまで
除外、medium/high。公式＋validate実測） /
V090 kubernetes_logs exclude_paths_glob_patterns（対象ファイル
未読、medium/high。公式＋validate実測） /
V091 windows_event_log ignore_event_ids / max_event_age_secs
（除外・古いイベント無視、medium。公式＋validate実測） /
V092 windows_event_log max_event_data_length（値の切り捨て、
low〜high。公式） /
V093 opentelemetry source max_concurrent_requests が小さい
（超過リクエスト拒否、low〜high。公式） /
V094 fluent/logstash connection_limit が小さい（同時接続
頭打ち、low〜high。公式） /
V095 datadog_agent 受け付けるデータ型がゼロ（入口で全破棄、high。
公式＋validate） /
V096 prometheus_scrape endpoints 空（対象ゼロ、high。validate） /
V097 host_metrics collectors 空（収集ゼロ、medium。validate） /
V098 opentelemetry batch.max_bytes が小さい（大きい単一イベント
拒否、low〜high。公式＋validate） /
V099 loki remove_structured_metadata_fields（本文から削除、low。
公式） /
V100 splunk_hec_logs/humio_logs timestamp_key 空（時刻なし、low。
公式＋実配送） /
V101 file truncate 期限が短い（未読データごと切り捨て、low〜high。
公式＋validate） /
V102 websocket_server message_buffering.max_events が小さい
（リプレイ残存わずか、low〜high。公式＋validate） /
V103 sample max_state_bytes が小さい（グループ状態追い出し、
low〜medium。公式＋validate） /
V104 gcp_stackdriver_logs severity_key（本文から削除、
low〜medium。公式） /
V105 aws_s3 sqs.max_number_of_messages=0（ポーリング対象ゼロ、
high。validate） /
V106 aws_s3 sqs.delete_failed_message（失敗メッセージ削除、
low。公式） /
V107 syslog max_length が小さい／TCP 未設定100KiB破棄（low〜high。公式＋validate） /
V108 aws_cloudwatch_logs retention が短い（新規グループへ適用、low〜high。公式） /
V109 gcp_stackdriver_logs severity_key 未設定（全件 DEFAULT、low。公式） /
V110 databricks_zerobus batch.max_bytes が大きい／未設定（Arrow 膨張で SDK 上限、low〜medium。公式） /
V111 aws_cloudwatch_logs create_missing_*=false＋テンプレート名（medium。公式） /
V112 databricks_zerobus stream_options タイムアウトが短い（low〜medium。公式） /
V113 datadog_events site 未設定で US 既定（low。公式） /
V114 datadog_traces site 未設定で US 既定（low。公式） /
V115 mezmo default_env/default_app 未設定で production/vector 誤表示（low。公式） /
V116 sematext region 未設定で us 既定（low。公式） /
V117 new_relic region 未設定（low。公式） /
V118 databend missing_field_as NULL 既定で欠落が NULL 化（low。公式） /
V119 honeycomb endpoint 未設定で US 既定（low。公式） /
V120 papertrail process 未設定で vector 誤表示（low。公式） /
V121 axiom region/url 未設定で既定エンドポイント（low。公式） /
V122 keep endpoint 未設定で localhost:8080/test 既定（medium。公式） /
V123 tls.verify_certificate/hostname=false で検証無効（medium。公式） /
V124 webhdfs endpoint 未設定で 127.0.0.1:9870 既定（medium。公式） /
V125 humio endpoint 未設定で cloud.humio.com US 既定（low。公式） /
V126 elasticsearch bulk.index 未設定で vector-%Y.%m.%d 既定（low。公式） /
V127 elasticsearch suppress_type_name 未設定で doc_type 送信形（medium。公式） /
V128 greptimedb_logs dbname 未設定で public 既定（low。公式） /
V129 pulsar 短縮 topic は public/default 解決（low。公式） /
V130 loki 展開ラベルキーの lowercase 化既定（low。公式） /
V131 greptimedb_logs pipeline_name 未設定で identity 既定（low。公式） /
V132 doris max_retries 未設定で無制限リトライ既定（low。公式） /
V133 prometheus_exporter address 未設定で 0.0.0.0:9598 既定（low。公式） /
V134 gcp_stackdriver_metrics default_namespace リテラル既定（low。公式） /
V135 clickhouse database 未設定でサーバ既定 DB（low。公式） /
V136 vector sink スキームなし address は https 既定（medium。公式） /
V137 datadog_logs site 未設定で US 既定（low。公式） /
V138 datadog_metrics site 未設定で US 既定（low。公式） /
V139 prometheus_remote_write スキームなし endpoint は https 既定（medium。公式） /
V140 greptimedb_metrics dbname 未設定で public 既定（low。公式） /
V141 socket mode: udp は配送確認なし（low。公式） /
V142 aws_cloudwatch_metrics region 未設定で AWS 既定チェーン依存（low。公式） /
V143 datadog_metrics default_namespace 未設定で裸の名前で送信・集約（low。公式） /
V144 mqtt source topic 未設定で既定 topic vector を購読（medium。公式） /
V145 amqp source queue 未設定で既定 queue vector を消費（medium。公式） /
V146 eventstoredb_metrics endpoint 未設定で localhost:2113 既定（medium。公式） /
V147 elasticsearch/opensearch data_stream dataset/namespace 未設定で generic/default 集約（low。公式） /
V148 opentelemetry codec json＋バッチ送信は OTLP ボディとして不正（medium。公式） /
V149 splunk_hec indexer acknowledgements 無効で HTTP 成功＝配送完了扱い（low。公式） /
V150 azure_blob append + blob_append_uuid 有効で flush ごとに別 blob（medium。公式＋実測） /
V151 aws_s3 key_prefix 未設定で既定 date=%F（末尾スラッシュなし、low。公式＋実測） /
V152 retry_strategy custom に 429/5xx が無い（一時失敗で破棄、medium〜low。公式＋実測） /
V153 GELF decoding validation strict 既定（緩い GELF は decode で落ちる、low。公式＋実測） /
V154 opentelemetry source signal_types 部分指定（列挙外は native 形式、low。公式＋実測） /
V155 console target 未設定で stdout 既定（low。公式＋実測） /
V156 sample exclude 対象にだけ sample_rate 注釈が付かない（low。公式＋実測） /
V157 aggregate interval_ms 未設定で10秒フラッシュ既定（low。公式＋実測） /
V158 gcp_cloud_storage api_key は認証に使われない（medium、credentials_path 併記で low。公式＋実測） /
V159 mqtt source client_id 未設定でランダムID生成・再起動でセッション孤立（medium。公式＋実測） /
V160 nats source JetStream なしで停止中分が消える（low。公式＋実測） /
V161 internal_metrics emit_incremental 無効＋datadog_metrics で初回値破棄（low。公式＋実測） /
V162 exec source streaming はコマンド終了後に再起動されず入力だけ止まる（low。公式＋実測） /
V163 aws_sqs delete_message=false で処理済みメッセージが再配信され続ける（medium。公式＋実測） /
V164 api 無認証の非ループバック公開（high。公式＋実測） /
V165 api.playground / api.graphql 削除済み項目で起動拒否（medium。公式＋実測） /
V166 visibility_timeout_secs 極小で処理中に再配信（medium/low。公式＋実測） /
V167 memory enrichment flush_interval が ttl 以上で参照不能（medium。公式＋実測） /
V168 datadog_agent multiple_outputs 未接続ポート破棄（medium。公式＋実測） /
V169 memory enrichment ttl=0 / max_byte_size=0 で保持不能（medium。公式＋実測） /
V170 lua hooks/timer の名前参照先が source に未定義で実起動失敗（medium。公式＋実測） /
V171 lua timer interval_seconds=0 で panic abort・極端に長い間隔は事実上発火なし（high/medium/low。公式＋実測） /
V172 tag_cardinality_limit max_tracked_keys=0 で追跡自体が無効化され保護が全く効かない（high。1〜2では最初に見たキーだけ追跡され残りは無言で素通り、medium。プレースホルダ info。公式＋実測） /
V173 sample ratio>1（パーセント表記）は validate を通って全量保持、rate=1 / ratio=1 もサンプリング無効（medium/low。公式＋実測） /
V174 aggregate interval_ms=0 は validate を通るが実起動失敗、15分以上はフラッシュ遅延、1秒未満は集約がほぼ効かない（medium/low。公式＋実測）
V175 sample key_field のテンプレート表記（{{ level }}）はキー別一貫性を失い、低カーディナリティ項目（level/service 等）はバケット単位の全滅／全通過になる（medium。公式＋実測）
V176 sample group_by の裸表記は定数レンダリングで全イベント1グループになる（low。公式＋実測） /
V177 sample ratio_field/rate_field のテンプレート表記はフィールドが見つからず全イベント静的フォールバックに落ちる（medium。公式＋実測） /
V178 下流 sample の ratio_field が上流 rate モード sample の sample_rate 注釈（"10" 等）と同名だと範囲外で常時フォールバックする（medium。公式＋実測） /
V179 reduce flush_period_ms=0 は validate 通過で実起動 panic・全体 abort、極大では期限切れフラッシュがその周期まで遅れ、expire_after_ms / end_every_period_ms=0 は即時フラッシュで畳み込みが効かない（high/medium/low。公式＋実測） /
V180 merge_strategies のキー近似ミス（mesage 等）は静かに無効化されmessage は先頭のみ残る（medium/low。公式＋実測）
V181 reduce の max_events / end_every_period_ms が極大だと上限が飾りになりホットグループが無期限滞留する（medium/low。公式＋実測） /
V182 aws_ec2_metadata fields の綴りミス（instance_id 等）は静かに無効化されメタデータが付かず、fields=[] は何もしない（high/medium/low。公式＋実測） /
V183 delay delay_ms 極大では滞留分が SIGTERM でもフラッシュされず失われる（medium/low。公式＋実測） /
V184 filter condition が同一フィールドへの排他的等値の && で矛盾していると全イベント破棄になる（high。公式＋実測） /
V185 route 分岐条件が矛盾していると決して一致せず全て _unmatched へ落ちる（reroute_unmatched=false では消える）（medium/high。公式＋実測） /
V186 log_to_metric increment_by_value の field が上流代入フィールドの近似綴りだとメトリクス系列が生成されない（medium。公式＋実測） /
V187 aws_ec2_metadata の下流参照がアンダースコア形（.instance_id）や fields 外の項目（.region）だと常に欠落する（medium/high。公式＋実測） /
V188 filter / route / window 条件が上流 remap 代入フィールドの近似綴り・del 済みフィールドを参照すると条件が成立しない（high/medium。公式＋実測） /
V189 reduce group_by が上流代入フィールドの近似綴りだと全グループが1つに潰れてマージされる（medium。公式＋実測） /
V190 dedupe fields.match が上流代入フィールドの近似綴り・del 済みフィールドだと別イベントが重複扱いで破棄される（high/medium。公式＋実測） /
V191 throttle key_field のテンプレート内フィールドが上流代入フィールドの近似綴り・del 済みだと空文字に描画され全イベント1バケットになる（medium/low。公式＋実測） /
V192 exclusive_route 分岐条件が上流代入フィールドの近似綴り・del 済みフィールドだと分岐に1件も流れず全て _unmatched に落ちる（_unmatched 未接続は high、接続済みは medium。公式＋実測） /
V193 remap del() の対象が代入フィールドの近似綴りだと削除が無言で不発になり、消すつもりのフィールドが配送に残る（medium。公式＋実測） /
V194 dedupe fields.ignore が代入フィールドの近似綴りだと除外が効かず、値違いだけのイベントが重複判定を素通りする（medium。公式＋実測） /
V195 sink encoding.only_fields が代入フィールドの近似綴りだとそのフィールドが配送から無言で落ちる（medium。公式＋実測） /
V196 sink encoding.except_fields が代入フィールドの近似綴りだと除外が効かずそのまま配送される（medium。公式＋実測） /
V197 log_to_metric tags のテンプレート参照が代入フィールドの近似綴りだとタグが丸ごと落ちて系列が合流する（medium。公式＋実測） /
V198 route 分岐条件が代入フィールドの近似綴りだと分岐に1件も流れず全て _unmatched に落ちる（_unmatched 未接続なら high、接続済みなら medium。公式＋実測） /
V199 filter 条件が代入フィールドの近似綴りだと全イベントが無言で破棄される（high。公式＋実測） /
V200 reduce group_by が代入フィールドの近似綴りだと分類が効かず全件1グループに畳まれる（medium。公式＋実測） /
V201 remap の分岐条件（if / while）が代入フィールドの近似綴りだと分岐が常に不成立で else 側へ流れる（medium。公式＋実測） /
V202 sink のテンプレート（path 等）が代入フィールドの近似綴りだとレンダリング失敗でイベントが破棄される（high。公式＋実測） /
V203 sample / throttle の exclude 条件が代入フィールドの近似綴りだと除外が効かず守るつもりのイベントも間引かれる（sample rate 10以上は high、それ以外 medium。公式＋実測） /
V204 remap の exists() が代入フィールドの近似綴りだと判定が常に固定され既定値補完が値を上書きしうる（medium。公式＋実測） /
V205 dedupe fields.match が代入フィールドの近似綴りだと欠落キーが全件同一になり別イベントが重複として潰れる（high。公式＋実測） /
V206 throttle key_field テンプレートが代入フィールドの近似綴りだとレンダリング失敗で全件1バケットを共有する（medium。公式＋実測） /
V207 lua transform の event.log 参照が代入フィールドの近似綴りだと常に nil で、emit ガードが全イベントを無言で消す（medium。公式＋実測） /
V208 remap 代入の右辺が代入フィールドの近似綴りだと常に null / 既定値になり実値が入らない（medium。公式＋実測）
V028 file / kubernetes_logs の max_line_bytes が小さい（超過行は
切り捨てではなく丸ごと破棄。0 は警告なし全損で high、1KiB以下
medium、8KiB以下 low。既定102400、=100 で209文字行破棄・=0 で
0件を0.64.0 実測、validate は通る）
V029 file の remove_after_secs（削除は EOF からの経過で決まり sink
配送確認ではない。0 は high、5分以下 medium、1時間以下 low。宛先
停止・リトライ中でも削除され acknowledgements 有効でも同じことを
0.64.0 実測、validate は通る）

Fluent Bit: F001 Retry_Limit 小さい（既定1） / F002 Mem_Buf_Limit 未設定 /
F003 storage.type=memory（既定。SERVICE の `storage.inherit on` で継承した実効値で判定） / F004 tail に DB なし（既定では再起動時に末尾から再開し停止中の行が消えるため high、Read_From_Head 有効なら重複で medium） / F005 4xx・Retry-After の扱い /
F006 storage.type=memrb（最古破棄。明示的破棄ポリシーとして medium、破棄メトリクス監視を促す） / F007 filesystem なのに storage.path なし /
F008 無制限リトライ＋filesystem で総量上限なし / F009 Skip_Long_Lines 有効 /
F010 null output（意図的破棄、info） /
F011 Tag に一致する OUTPUT がない（ルーティング時にデータ削除、high。
fluentbit_metrics 内部入力は info） /
F012 tail Refresh_Interval が長い（既定60秒、コンテナログでローテーション消失） /
F013 長行でファイル全体の監視が止まる（Skip_Long_Lines 無効＋Buffer_Max_Size 既定32k） /
F014 複数 tail が同じ DB ファイルを共有（再起動時に片側の停止中行が消える、high） /
F015 Mem_Buf_Limit の効かない付け方（filesystem 入力では pause せず low、OUTPUT 側は
入力専用設定で起動エラーになるため medium） /
F016 storage.total_limit_size は明示的破棄ポリシー（設定済みは info 提示、
極小は medium、S3 出力では効かず store_dir_limit_size が上限のため medium） /
F017 emitter だけメモリ（rewrite_tag / multiline の再発行経路。multiline Buffer 既定は未文書化だが5.2.2実測で on のため未設定も対象、明示 off のみ除外。
入力 filesystem 化済みなら medium、それ以外 low。Rule KEEP=true で原本が残る場合は複製のみ揮発として一段下げる） /
F018 Grace 極小（0〜1秒 medium、2秒＋ネットワーク出力 low。Flush が Grace より
長いだけでは終了時 flush が即時のため指摘しない、5.2.2 実測） /
F019 storage.backlog.flush_on_shutdown 無効（既定。info 提示。5.2.2 実測では
off / on とも同一 storage.path 再起動で全量配送され、破棄報告は再現せず。
storage.path が揮発する運用でのみ効く） /
F020 scheduler.cap が大きい（既定2000秒。無制限／9回以上の Retry_Limit では
復旧後も最大約33分再送が遅れ、滞留が上限破棄・pause を招きうるため low） /
F021 kubernetes Merge_Log On + Keep_Log Off の後段 grep が log を参照
（マージ成功分が消える。Regex は medium、Exclude は除外無効化で low。
5.2.2 実測: grep Regex は欠落で破棄、Exclude は通過） /
F022 Log_Level error / off（pause・破棄の warn 警告が見えなくなる。
off は low、error は info。FLB_LOG_LEVEL 上書きは静的監査では見えない） /
F023 Ignore_Older が短い（mtime 基準で未読ファイルを捨てうる。5分未満 medium、
1時間未満 low、ignore_active_older_files 併用で一段上げ。#11406 の
ローテーション時冒頭スキップ事例。閾値は目安と明記） /
F024 storage.pause_on_chunks_overlimit 有効（入力側設定。pause 中の
ローテーション損失とディスク有界化のトレードオフ提示、info） /
F025 kafka rdkafka.* の喪失設定（rdkafka.request.required.acks=0 は
配送確認なしで medium、公式推奨例の 1 は info、message.timeout.ms
30秒未満は low。--dry-run は通る、5.2.2 実測） /
F026 classic 形式の行内コメント（classic に行内コメントはなく値として
読まれる。Match に付けると全件削除・Retry_Limit に付けると警告のみで
既定1に戻るため high、storage.type は起動エラーで medium。5.2.2 実測。
YAML 形式の行内コメントは正常処理され、指摘しない） /
F027 否定条件付き破壊的 processor（condition の neq/not_in/not_regex は
フィールドが欠けたレコードで真になり、content_modifier delete/hash・sql・
grep exclude が全件に広がりうる。綴り間違いでも警告なく --dry-run 通過、
5.2.2 実測） /
F028 processor condition の field に $ がない（$field 形式でないと存在しない
フィールド扱いで、eq は決して一致せず neq は常に一致する。5.2.2 実測） /
F029 processor condition の operator:（公式外表記は読まれず既定 AND になり、
OR のつもりが AND 化する。5.2.2 実測） /
F030 processor condition の引用なし数値 value（value: 200 は eq/regex で
数値・文字列どちらのフィールドにも一致せず、neq/not_regex は常に一致する。
引用した "200" は両方に一致する。5.2.2/5.1.5 実測） /
F031 processor condition の閾値演算子 gt/lt/gte/lte（正の数値フィールドでは
gt/gte が閾値によらず常に真、lt/lte が常に偽。0・欠落・非数値は 0 として
振る舞う。5.2.2/5.1.5 実測） /
F032 filesystem＋複数宛先＋無制限リトライの up chunk pool 共有
（storage.max_chunks_up 既定128は全 filesystem 入力共有で宛先別予約なし。
片宛先の長期不達で正常宛先まで滞留しうる、#11370、info） /
F033 http_server.max_connections が下層 net.max_connections（既定64×
ワーカー）の実効上限を超えて到達不能（公式 5.2.2 注意喚起、--dry-run は
無言で通過、実測） /
F034 接続・リクエスト上限キーを SERVICE に書くと警告1行で無視される
（上げたつもりの上限が効かず既定64のまま、5.2.2 実測） /
F035 parser.max_json_tokens が実効上限16Mi超で効かない（2147483647 は
413 でなく 400 化、公式） /
F036 解凍後上限と buffer 上限の矛盾（opentelemetry は buffer 超分が
到達不能、他は解凍後上限≦buffer で圧縮経路の実効上限が下がる、info） /
F037 アイドルタイムアウト無効＋有限の接続上限（アイドル接続が全
スロットを占有しうる、公式警告、low） /
F038 ネットワーク入力でない入力への net.max_connections は異常終了
（tail / dummy / cpu で SIGABRT、--dry-run・実行時とも、5.2.2 実測） /
F039 net.max_connections の非整数値（abc / -1 / 1.5）が警告なしで
受理される（実効上限が意図と一致する保証なし、5.2.2 実測、low） /
F040 syslog / forward の unix_perm が8進解釈で書込ビット無しになる
（abc / 8 / rw-rw---- は 0000 で誰も送れず、送信側だけ権限エラー、
5.2.2 実測） /
F041 unix_perm が全ローカルユーザー書込可（0666 / -1→07777、偽装
ログ混入経路、info） /
F042 forward 出力の retain_metadata_in_forward_mode が有効（5.0.4 で既定
true に変更。拡張メタデータ形式は Fluentd が全レコード破棄するため
Fluentd 宛だと全損、公式明記＋5.2.2 ワイヤ形式実測。宛先不明前提で
medium） /
F043 forward 出力の require_ack_response 未有効（既定 false で配送確認
なし。true では ack 不達が flush 失敗として再試行される、5.2.2 実測、low） /
F044 s3 / gcs static_file_path 有効＋$UUID/$INDEX なし（自動 UUID 付加を
無効化するため、同じ時刻粒度バケット内の後続アップロードが同一キーを
上書きする。日粒度 high、分粒度 medium、秒粒度 low。公式明記＋
5.2.2 --dry-run 実測） /
F045 systemd 入力の systemd_filter_type and＋同一単一値キーの異値
（_SYSTEMD_UNIT 等は同時一致不可能で収集ゼロ。既定 or の複数ユニット
列挙は対象外。--dry-run 通過は 5.2.2 実測、high）
F046 parser フィルタで消えるフィールド（Reserve_Data 無効時の
kubernetes、Preserve_Key 無効時の Key_Name）を後段 grep Regex /
2段目 parser が参照（欠落で全件落ちる。来歴が証明できる場合のみ、
5.2.2 実測、medium）
F047 es / opensearch の drop_unrecoverable_records 有効（bulk 部分失敗の item
4xx レコードだけ恒久破棄され chunk は成功扱い。モック _bulk で
1回送信後に破棄・リトライなしを 5.2.2 実測、medium。opensearch
は未実測のため対象外）
F048 opentelemetry 入力の tag_key は無視される（タグは v1_logs 等に
なり、レコード値前提の Match は全件不一致で消える。上流 Issue
#13174、5.2.2 実測で属性値 app.foo でもタグは v1_logs、high）
F049 es index 名が255バイト超（could not format Index で _bulk 自体が
送られず chunk 全体がリトライなし破棄。300文字で5.2.2実測、high）
F050 es buffer_size が小さい（_bulk 応答を読むバッファ。8k＋
約27kB の errors:false 応答でも http_do=-1 で全体リトライ→
Retry_Limit 到達で破棄、512k では1回で成功を5.2.2実測。
4096未満 high、64KiB以下 medium、512KiB未満 low）
F051 throttle フィルタの許容レート極小（既定 Rate=1/Interval=1/
Window=5 で、付けるだけで対象全体が約1件/秒に制限され超過分が
破棄される。Rate 非数値も既定1に無言フォールバック。20件中5件
配送・警告なしを5.2.2実測。1件/分以下または Rate 未設定・非数値は
Match * で medium、Print_Status 有効で一段下げ） /
F052 routes に default ルートなし（4.2+ の Direct Routing。
条件未一致レコードは match="*" の OUTPUT があっても救済されず
破棄、condition 無しルートも何も配送しない。--dry-run 通過・
警告なしを5.2.2実測、medium。意図的選別なら抑制）
F053 多信号入力（opentelemetry 等）に routes.logs があると
metrics/traces が無言破棄（信号ルートが無い medium、logs と
同一出力宛に書いても救済されず high。別 OUTPUT インスタンス
必須を5.2.2実測） /
F054 routes の宛先 typo・存在しない出力参照（警告なく受理され
破棄。default 宛先 typo 等 high、alias あり出力へのプラグイン
名参照も無効。--dry-run 通過を5.2.2実測）
F055 opentelemetry 出力の logs_body_key 指定時に
logs_body_key_attributes 未設定／false（既定 false。body 以外の
level/service/request_id 等が属性として送られず落ちる。body
5/5到着・属性0/5を5.2.2実測、medium）
F056 sampling processor の sampling_percentage 整数解釈・既定値
（0.1／0.5 は0%に切り捨てられ全件破棄で high、1.0 は1%だけ残り
high、2.5 は2%で medium、省略は既定10%保持で medium、100超は
全件保持で low。1000件の trace で実測、--dry-run 通過）
F057 cloudwatch_logs の動的 log_group_template＋
auto_create_group 無効（既定 false。新しく現れた group は作成されず
stream 作成／PutLogEvents が失敗し続け、template 失敗分は
log_group_name へ混入する。未設定 medium・明示 false low、
IaC 事前作成なら抑制。--dry-run 通過を5.2.2実測）
F058 fts processor の error_mode 未明示（既定 drop。ポリシー
エラー時の対象レコードが破棄される。未設定／drop で3件中0件・
keep で3件配送を5.2.2実測、low。秘匿化では drop が安全側）
F059 expect フィルタ action exit（不一致1件でサービス停止、--dry-run
通過・終了コード255を5.2.2実測、medium） /
F060 record_modifier allowlist_key の後段 grep が除外済みフィールドを
参照（欠落 Regex で全件破棄、3件中0件を5.2.2実測、medium） /
F061 Lua フィルタ実行時エラーでレコード破棄（nil 参照で3件中0件を
5.2.2実測、low） /
F062 nest lift Add_prefix なしの同名上書き（namespace_name が nested
値に置換を5.2.2実測、low） /
F063 modify で削除したフィールドを後段 grep が参照（Remove／Rename
旧名／Remove_wildcard 前方一致で全件破棄を5.2.2実測、high。
Remove_wildcard は glob でなく前方一致で k_* は何も消さない） /
F064 kubernetes フィルタ Buffer_Size 既定32k（大きな Pod spec で
メタデータ欠落、後段 grep 参照時は破棄に転化。約40KB応答で実測、
low〜medium） /
F065 service の multiline_buffer_limit が小さい（既定2MB。32KiB以下
medium・256KiB以下 low。上限200で21行1件が19レコードに分割され、
切り捨てフラグはメタデータのみを5.2.2実測。0は無効化で対象外） /
F066 kafka 入力の group_id／offset 開始位置が既定値のまま
（group_id 未設定は既定 fluent-bit で無関係なデプロイと同一
コンシューマグループに入り medium、rdkafka.auto.offset.reset
未設定は librdkafka 既定 largest/latest で新規グループが既存分を
読み飛ばし low。公式ドキュメント／ソースに基づく） /
F067 multiline フィルタ Buffer 明示 off（chunk 境界で分割され継続行が
孤立、tail でも5.2.2実測、medium。未設定の既定は on で対象外） /
F068 rewrite_tag の新タグに一致する OUTPUT がない（KEEP=false は
high・KEEP=true は複製だけ消えて medium、動的タグは info。複数 Rule は
全て判定し、最初に一致した Rule だけが発火する。5.2.2実測で新タグ
受け口なしは配送ゼロ・警告なし） /
F069 record_modifier の whitelist カンマ区切り（単一キー名として
扱われ、他に有効な whitelist_key が無ければ全件破棄で high、あれば
不足フィールドだけ消えて medium。5.2.2実測。キーごとに分けるか
YAML リスト形式） /
F070 record_modifier の whitelist パターン表記（lev.*・.*・
level|message は正規表現／glob でなくリテラルキー名。5.2.2実測で
配送ゼロ・警告なし。他に残すものが無ければ high、完全一致キーや
同一フィルタの Record／UUID_key で救済されれば medium） /
F071 tail の truncate_long_lines 有効（長行は Buffer_Max_Size で切り詰めて
配送され後半が無言で消える。5.2.2実測で20k JSONが約15kに切れ末尾消失・
parse 失敗で生 log 化、警告なし。JSON parser 併用 medium、他 low。
truncate 有効時は F013／F009 は出さない＝truncate が優先される実測 /
F072 rate_gate 有効な udp/syslog 入力（5.1以降の入力共通 rate_gate は
上限超過で pause するが udp には送信者通知も再送もなく、5.2.2実測で
max_records 5・毎秒50件60件中18件しか配送されなかった。syslog は
pause callback が無く append 拒否で落ちる。udp 系 medium、syslog tcp
系 low。上限なし gate と tail/HTTP は対象外） /
F073 s3 retry_exhausted_action（5.0.7以降。既定 quarantine は隔離保存
だが delete は枯渇チャンクを恒久削除し削除専用ログも無い。5.2.2実測。
no_retries/0 併用 high、Retry_Limit 小 medium、他 low。leave 等の不正値
は --dry-run を通って実起動で初期化失敗し high。有限
quarantine_dir_limit_size は上限到達後、新規枯渇分が削除に切り替わり
low、上限1バイトで初回から削除を実測） /
F074 throttle フィルタの共有枠（制限はタグ単位でなくインスタンス単位で
Match 全タグが1枠を奪い合う。5.2.2実測で app.a/app.b 各40件が Match *
throttle Rate 5 で合計25件・警告なし、タグ別では50件。広域 Match low、
Print_Status 有効 info。極端レートは F051） /
F075 systemd Read_From_Tail 有効で DB なし（再起動のたびに journal
末尾へシークし停止中エントリが毎回消える、公式仕様＋--dry-run 通過を
5.2.2実測、medium。DB が /tmp・/run 配下 low） /
F076 Kube_Tag_Prefix と tail Tag/Path の不一致（展開タグ接頭部と
長さが違うと Pod 名が壊れメタデータが付かず Merge_Log も未適用、
5.2.2実測、medium。同長 info。静的 Tag も medium。Regex_Parser /
rewrite_tag 併用時は抑制） /
F077 nats 出力に届くタグが有効な subject でない（空白・*・>・
空セグメント等は chunk ごと破棄されリトライなし、5.2.2実測、
medium。invalid_subject_action encode で回避可、reject/encode
以外の値は起動時初期化失敗で high。tail の * 展開は対象外） /
F078 syslog 出力の切り捨て（syslog_maxsize 未指定・0は既定2048バイトで
末尾が切り捨てられる、low。512以下 medium。5.2.2実測） /
F079 es/opensearch の id_key が低カーディナリティ項目（$level 等は
同一 _id に潰れ、create の409受理・index の上書きで2件目以降が消える、
high。update/upsert 設計なら low。5.2.2実測） /
F080 modify 条件の正規表現が未バランス（--dry-run は通るが初回レコードで
プロセスが落ちる、high。5.2.2実測） /
F081 alter_size フィルタの残留（remove はチャンク末尾を決定的に消す
medium（Match を絞れば low）、add は合成レコード混入 low。5.2.2実測） /
F082 read_newly_discovered_files_from_head Off（実行中発見ファイルの
生成〜発見間の行が消える、medium。既定/On は先頭から読む。5.2.2実測） /
F083 Rotate_Wait が既定5秒未満（ローテーション後の遅延flushを
取りこぼす、1以下 medium・5未満 low。0は起動時エラー。5.2.2実測） /
F084 multiline フィルタ flush_ms 極大（末尾レコードが滞留し
クラッシュで永久欠落、60秒以上 low・300秒以上 medium。flush_ms 0 と
フィルタへの flush_timeout 誤配置は起動時エラー low。5.2.2実測） /
F085 Docker_Mode_Flush 極大（分割レコードが滞留し SIGKILL＋再起動で
永久欠落、60秒以上 low・300秒以上 medium。0/既定4秒は対象外。5.2.2実測） /
F086 multiline パーサ Flush_Timeout 極大（末尾グループが滞留し終了時
flush でも未配送、SIGKILL＋再起動で永久欠落、60秒以上 low・300秒以上
medium。classic [MULTILINE_PARSER]／YAML multiline_parsers／
Parsers_File 先まで監査。5.2.2実測） /
F087 パーサ Time_Key／Types が Regex のキャプチャに無い（Time_Key の
綴り違いは警告なく収集時刻になり全レコードの時刻がずれる medium、
Types の不在フィールドは無言の no-op low。5.2.2実測） /
F088 パーサ Types の integer/float 変換失敗（警告なしに 0 / 0.0 化し
本物の 0 と区別不能、low。bool 失敗は警告して文字列保持のため対象外。
5.2.2実測） /
F089 パーサ Skip_Empty_Values（既定 On で空キャプチャが消え「空」と
「欠落」が区別不能、未指定 info・明示 On low・Off 対象外。5.2.2実測） /
F090 パーサ Regex のアンカー欠落（検索であり全体一致でないため、
マッチ範囲外のテキストが警告なしに破棄される。両端欠落 medium・
片端 low。5.2.2実測） /
F091 パーサ Time_Format のタイムゾーン欠落（%z 等が無いとプロセス
の TZ によらず UTC として解釈され、JST ログは9時間ずれる、low。
Time_Offset 等の明示があれば対象外。5.2.2実測） /
F092 パーサ Logfmt_No_Bare_Keys On（bare key を含む行は全体が
パース失敗し構造化フィールドを全て失って原文のまま素通りする、
low。既定 Off では bare key は true として保持。5.2.2実測） /
F093 パーサ Time_Key のみで Time_Format なし（時刻抽出が丸ごと
スキップされ取り込み時刻になる、警告なし、low。5.2.2実測） /
F094 パーサ Time_Format のみで Time_Key なし（対象は既定の time
項目になり解釈できると項目が消える。意図した項目名が違うと
効かない、low。5.2.2実測） /
F095 パーサ Time_Strict Off（時刻解釈失敗レコードが encoder
error で丸ごと破棄される。既定と On は取り込み時刻で保持、
medium。5.2.2実測） /
F096 パーサ Time_Zone と Time_Offset／Time_System_Timezone
の併用（起動時拒否で全体が止まる、medium。5.2.2実測） /
F097 パーサ Time_Format の年欠落（当年で補完され、年跨ぎの
遅延・再送・バックフィルで日付が化ける、low。5.2.2実測） /
F098 パーサ Decode_Field json のトップレベル展開（内側キーが
外側の同名キーを警告なしに上書きする、low。5.2.2実測） /
F099 パーサ Format json＋Decode_Field_As escaped の二重
アンエスケープ（正当なバックスラッシュが制御文字化・欠落、
low。5.2.2実測） /
F100 パーサ Time_Offset の死んだ組み合わせ（Time_Format の
%z や Time_System_Timezone On が優先され無視される、low。
5.2.2実測） /
F101 SERVICE の storage.type filesystem が入力に継承されて
いない（storage.inherit on が無いと storage.type 未指定の入力は
メモリのまま、medium。5.2.2実測） /
F102 storage.delete_irrecoverable_chunks 有効（破損チャンクが
起動時に削除され復旧・調査の材料が消える、low。5.2.2実測） /
F103 storage.max_chunks_up の無効値（0・非数値は警告なく既定128に
フォールバックし上限が効かない。負数は上限が実質無効、low。5.2.2実測） /
F104 リトライ枯渇チャンクの DLQ が無い（filesystem＋有限
Retry_Limit で storage.keep.rejected 未有効だと枯渇分が無言削除、
info。5.2.2実測） /
F105 storage.backlog.mem_limit の 0・極小・非数値（0では前回実行の
未配送チャンクが一切配送されず medium、非数値は無制限化 low。5.2.2実測） /
F106 storage.checksum の無効値（typo が警告なく off 扱い、low。5.2.2実測） /
F107 SERVICE storage.type の無効値（warn のみで memory 扱い、
inherit on でも入力はメモリのまま、medium。5.2.2実測） /
F108 storage.rejected.limit の無効値・極小（keep.rejected on でも
DLQ コピーがスキップされ何も保存されない、medium/low。5.2.2実測） /
F109 record_modifier allowlist に本文キーが無い（本文が消えた
空同然のレコードが配送される、low。5.2.2実測） /
F110 splunk event_key で他フィールドが落ちる（low、event_field
併記で info。キー欠落時は全体フォールバック、5.2.2実測） /
F111 counter / flowcounter output（数えるだけで配送しない、info。
リトライ系指摘は出さない。5.2.2実測） /
F112 format template で参照外フィールドが落ちる（欠落キーは
{key} リテラルのまま出力、low。5.2.2実測） /
F113 kinesis log_key / data_keys で送信フィールドが絞られる
（low。公式明記） /
F114 loki tenant_id_key の失敗テナント分破棄
（tenant_id_key_error_handling 既定 partial_success、medium。
公式明記） /
F115 tail exclude_path が path を包含（対象ファイルが
収集されない、high。5.2.2実測） /
F116 syslog UDP の buffer_max_size はメッセージ上限を
上げない（buffer_chunk_size のみ、既定32,768、low。公式明記） /
F117 http body_key で他フィールドが落ちる
（headers_key 併記時、low。5.2.2実測） /
F118 grep Logical_Op and で同一フィールドの排他的な
Regex が矛盾（配送0件、medium/high。5.2.2実測） /
F119 forward 入力 buffer_max_size が小さい（既定
6,144,000、受信チャンク破棄、medium。5.2.2実測） /
F120 kafka message_key / message_key_field で送信
フィールドが絞られる（low。公式＋dry-run実測） /
F121 bigquery skip_invalid_rows（不正行破棄、medium）
/ ignore_unknown_values（未知フィールド破棄、low） /
F122 loki remove_keys で本文 log/message が消える
（medium。5.2.2実測） /
F123 exec 入力 buf_size が小さい（既定4,096、長い行が
分割される、low。5.2.2実測） /
F124 gelf gelf_short_message_key 未設定（全レコード破棄、
high。5.2.2実測） /
F125 gelf packet_size が小さい（128チャンク上限で大きい
レコード破棄、low/medium。5.2.2実測） /
F126 udp 入力の受信上限が小さい（既定32KB、大きい
データグラムが無言欠落、low/medium。5.2.2実測） /
F127 http 入力 tag_key＋Match * なし（201を返したまま
不一致タグが破棄、medium。5.2.2実測） /
F128 azure_blob / azure_kusto 複数インスタンスが同じ
バッファキー／ディレクトリを共有（medium。公式） /
F129 azure_blob / azure_kusto
delete_on_max_upload_error（バッファファイル削除、
medium。公式） /
F130 chronicle api legacy のまま（廃止予定、info。公式） /
F131 azure_kusto log_key（既定 log）/ chronicle
log_key で送信フィールドが絞られる（low。公式＋dry-run） /
F132 http 入力 buffer_max_size が小さい（413で拒否、
medium。5.2.2実測） /
F133 file format template（既定 {time} {message} で
他フィールド消失、low/medium。5.2.2実測） /
F134 file on_missing_field / on_limit_reached drop
（動的宛先の破棄、medium。公式＋dry-run） /
F135 file rotate 保持量が小さい（古いログ早期削除、
low/medium。公式） /
F136 tcp/udp raw_message_key（キー名の文字列だけ送信、
high。5.2.2実測） /
F137 stackdriver text_payload_key（本文に絞られ
構造化フィールド消失、low。公式＋dry-run） /
F138 http 入力 parser.max_records 等が小さい
（バッチ全体413、low/medium。5.2.2実測） /
F139 multiline partial_message 待機上限（断片が
未結合のまま流れる、low/medium。公式＋dry-run） /
F140 s3/gcs/azure upload_timeout が長い（未アップロード
滞留、low/medium。公式） /
F141 kubernetes フィルタ namespace_exclude（namespace
annotation で全 Pod 除外可能、medium。公式＋dry-run） /
F142 pgsql 接続先が確定できない（旧式キーは無言で無視、
未設定は libpq 環境依存、medium/high。5.2.2実測） /
F143 mqtt 入力 buffer_size が小さい・未設定（既定2,048バイト超
破棄、medium/high。公式＋dry-run） /
F144 splunk splunk_send_raw（未知キーでバッチ拒否、medium。
公式＋dry-run） /
F145 cloudwatch_logs log_key（他フィールド落下、low。公式） /
F146 rewrite_tag emitter_mem_buf_limit が小さい（再書き込み
停止で行き先喪失、low〜high。公式＋dry-run） /
F147 入力 routable=false（全レコード破棄、high。公式＋実測） /
F148 blob upload_failure_action=delete（失敗時に原本削除、high。
公式＋dry-run） /
F149 log_to_metrics discard_logs（全ログ破棄、medium。公式） /
F150 kmsg prio_level が低い（通常ログ破棄、low〜high。公式） /
F151 head buf_size が小さい（既定256バイト、low〜medium。公式） /
F152 forward tag 固定（下流 match 不一致で破棄、low。公式） /
F153 kubernetes_events kube_watch_timeout=0（ハング watch
無復帰、medium。公式＋dry-run） /
F154 kubernetes_events kube_retention_time が短い／
kube_request_limit が小さい（取りこぼし、low〜high。公式） /
F155 docker_events 再接続猶予が短い（諦めた後は無言で停止、
low〜medium。実測） /
F156 docker_events buffer_size が小さい（low〜medium。公式） /
F157 datadog dd_message_key 不在時は message 化されない
（low。実配送） /
F158 azure log_type 文字種／log_type_key フォールバック誤配送
（low〜medium。公式） /
F159 azure_logs_ingestion table_name _CL 欠落／ストリーム接頭辞（medium〜high。公式） /
F160 checklist record が既存フィールドを上書き（medium〜high。実測） /
F161 winevtlog db 未設定で欠落（high）／winlog db 未設定で重複（medium。公式） /
F162 azure log_type _CL 終端で _CL_CL 誤配送（medium。公式） /
F163 winevtlog ignore_missing_channels（medium。公式） /
F164 splunk splunk_send_raw＋time_key 無視（medium。公式） /
F165 oracle_log_analytics oci_config_in_record＋注入なしでチャンク破棄（high。公式） /
F166 nrlogs base_uri 未設定で US 既定（low。公式） /
F167 td Region 未設定で us 既定（medium。公式） /
F168 chronicle region 未設定で us 既定（low。公式） /
F169 collectd typesdb 未設定で既定 types.db（low。公式） /
F170 kafka-rest topic 未設定で fluent-bit 既定（medium。公式） /
F171 es/opensearch suppress_type_name 未設定で _type 拒否（medium。公式） /
F172 azure_kusto ingestion_mapping_reference 未設定（low。公式） /
F173 azure Data Collector API サポート終了（medium。Microsoft公式） /
F174 opentelemetry port 未設定80番／4317でgrpc未有効（low〜medium。公式） /
F175 azure_blob auto_create_container 既定 true（low。公式） /
F176 gcs google_service_credentials 未設定でメタデータサーバ ID（low。公式） /
F177 kafka topics 未設定で fluent-bit トピック既定（medium。公式） /
F178 loki labels 未設定で job=fluent-bit のみ（low。公式） /
F179 es index 未設定で fluent-bit 既定（low。公式） /
F180 tcp format 未設定で msgpack 既定（low。公式） /
F181 kinesis_streams time_key 未設定で時刻なし（low。公式） /
F182 s3 region 未設定で us-east-1 既定（low。公式） /
F183 kafka topic_key 一覧外で先頭トピックへ無言フォールバック（medium。公式） /
F184 s3 store_dir 既定 /tmp ＋上限無制限（medium。公式） /
F185 slack webhook 未設定で起動時初期化失敗（medium。実測） /
F186 logdna api_key 未設定で起動時初期化失敗（medium。実測） /
F187 influxdb database 未設定で fluentbit DB 既定（low。公式） /
F188 blob database_file 未設定で再起動ごとに再送（medium。実測） /
F189 logdna app 未設定で Fluent Bit 既定（low。公式） /
F190 gcs store_dir 既定 /tmp ＋上限無制限（medium。公式） /
F191 splunk splunk_token 未設定で起動時初期化失敗（medium。実測） /
F192 syslog syslog_message_key 未設定で本文空（medium。公式） /
F193 azure_blob tls 未設定で平文 HTTP 既定（medium。公式） /
F194 kinesis_firehose delivery_stream / region 未設定で起動時初期化失敗（medium。実測） /
F195 datadog tls 未設定で APIキー・本文が平文 HTTP（high。公式＋実測） /
F196 loki host 未設定で 127.0.0.1:3100 既定（medium。公式＋実測） /
F197 opentelemetry host 未設定で 127.0.0.1:80 既定（medium。公式＋実測） /
F198 http host 未設定で 127.0.0.1:80 既定（medium。実測） /
F199 bigquery dataset_id/table_id 未設定で宛先不定（medium。公式） /
F200 bigquery 認証未設定・ADC 未対応・環境変数名注意（low。公式） /
F201 stackdriver resource 未設定で global 集約（low。公式） /
F202 forward host 未設定で 127.0.0.1:24224 既定（medium。公式＋実測） /
F203 cloudwatch_logs region/log_group_name 未設定で宛先不定（medium。公式＋実測） /
F204 azure customer_id/shared_key 未設定で認証不可（medium。公式＋実測） /
F205 azure log_type 未設定で既定 fluentbit 種別（low。公式＋実測） /
F206 gelf host 未設定で 127.0.0.1:12201 既定（medium。公式＋実測） /
F207 gelf mode udp は到達確認なし（low。公式） /
F208 es/opensearch host 未設定で 127.0.0.1:9200 既定（medium。公式＋実測） /
F209 kafka brokers 未設定で接続先なし（medium。公式＋実測） /
F210 s3 bucket 未設定で保存先なし（medium。公式＋実測） /
F211 kinesis_streams stream/region 未設定で宛先不定（medium。公式＋実測） /
F212 datadog apikey 未設定で認証不可（medium。公式＋実測） /
F213 azure_blob account_name/container_name 未設定で宛先不定（medium。公式＋実測） /
F214 td api/database/table 未設定で宛先・認証不定（medium。公式＋実測） /
F215 datadog host 未設定で US intake 既定（low。公式＋実測） /
F216 syslog host 未設定で 127.0.0.1:514 既定（medium。公式＋実測） /
F217 splunk host 未設定で 127.0.0.1:8088 既定（medium。公式＋実測） /
F218 chronicle customer_id/log_type 未設定で宛先不定（medium。公式＋実測） /
F219 oracle_log_analytics 必須2キー未設定で宛先不定（medium。公式＋実測） /
F220 influxdb host 未設定で 127.0.0.1:8086 既定（medium。公式＋実測） /
F221 tcp host 未設定で 127.0.0.1:5170 既定（medium。公式＋実測） /
F222 nats host 未設定で 127.0.0.1:4222 既定（medium。公式＋実測） /
F223 websocket host 未設定で 127.0.0.1:80 既定（medium。公式＋実測） /
F224 arvancloud_cloudlogs apikey 未設定で認証不可（medium。公式＋実測） /
F225 prometheus_remote_write host 未設定で 127.0.0.1:80 既定（medium。公式＋実測） /
F226 kafka-rest host 未設定で 127.0.0.1:8082 既定（medium。公式＋実測） /
F227 udp host 未設定で 127.0.0.1:5170 既定・到達確認なし（medium。公式＋実測） /
F228 gcs bucket 未設定で保存先なし（medium。公式＋実測） /
F229 azure_kusto ingestion_endpoint/database_name/table_name 未設定で宛先不定（medium。公式＋実測） /
F230 kubernetes K8S-Logging.Exclude 有効で Pod アノテーション除外可（low。公式＋実測） /
F231 kubernetes K8S-Logging.Parser 有効で Pod 側パーサ選択可（low。公式＋実測） /
F232 file 出力 mkdir 無効で Path 不在時に書けない（low。公式＋実測） /
F233 s3 file_delivery_attempt_limit 未設定で配送試行1回（low。公式＋実測） /
F234 loki auto_kubernetes_labels 有効で全ラベルがストリーム化（low。公式＋実測） /
F235 file 出力 Path/File 未設定で作業ディレクトリのタグ名ファイルへ（low。公式＋実測） /
F236 vivo_exporter は揮発キューで閲覧者がいない間の分が消える（medium/low。公式＋実測） /
F237 prometheus_textfile path 未設定で収集ゼロが正常に見える（medium。公式＋実測） /
F238 health 入力 host/port 欠落で dry-run 通過後に初期化失敗（medium。公式＋実測） /
F239 elasticsearch 入力 hostname 未設定で sniffing 応答が localhost（low。公式＋実測） /
F240 skywalking 宛先／サービス名の既定値で誤配送・集約（low。公式＋実測） /
F241 collectd 入力 listen 未設定で全 IF 待ち受け（low。公式＋実測） /
F242 websocket 出力 format 未設定で実効フォーマット不明（low。公式＋実測） /
F243 prometheus_remote_write uri 未設定で POST 先が既定パス（low。公式＋実測） /
F244 statsd metrics 未有効のままメトリクス専用 OUTPUT だけに届く（medium。公式＋実測） /
F245 ログ入力の行き先がメトリクス専用 OUTPUT だけで全件消える（medium。公式＋実測） /
F246 record_modifier allowlist_key と remove_key 併用でレコード全体が消える（high。公式＋実測） /
F247 lua / wasm フィルタの必須項目欠落で起動失敗（medium。公式＋実測） /
F248 health_check 有効だが http_server 無効でヘルスエンドポイントが開かない（low。公式＋実測） /
F249 grep Logical_Op と Regex / Exclude 併用の実効条件が公式と食い違う（low。公式＋実測） /
F250 rewrite_tag の新タグが自フィルタの Match に再一致して再発行が拒否される（medium/low。公式＋実測） /
F251 content_modifier 未知 action / extract pattern 欠落 / context・converted_type 値ミス / convert の converted_type 欠落 / otel_scope context と key の食い違いで実起動失敗（medium。--dry-run は通る。convert は正規 action。公式＋実測） /
F252 hot_reload thread safety 無効化（low。公式＋実測） /
F253 processor 信号種別が入力と違い一切実行されない（medium。公式＋実測） /
F254 hot_reload.timeout が小さく reload でプロセス abort（medium/low。公式＋実測） /
F255 未知の classic セクション（[OUTPT] 等のタイプミス、メイン設定の [STREAM_TASK]）が警告のみで無視される（high。公式＋実測） /
F256 SERVICE Flush 極大（配送が最大その時間遅れ、滞留分は異常終了で消失。300秒以上 low、3600秒以上 medium、adaptive clamp 時は実効値で判定。公式＋実測） /
F257 stream 発行タグに一致する OUTPUT なし（タグ未指定はストリーム名が発行タグ。原本も行き先なしなら high、複製のみ消失なら medium。streams_file は追跡して消費タグの F011 誤検知を回避。公式＋実測）
F258 無制限リトライ＋memory 入力＋Mem_Buf_Limit で入力が障害中ずっと pause（medium。公式＋実測） /
F259 SERVICE 近似キー（flush_interval / grace_period 等）が未知プロパティとして無視される（low/medium。公式＋実測） /
F260 未知の YAML トップレベルセクション（servce: 等のタイプミス）が警告のみで無視される（近似名 medium、その他 low。リスト／スカラー／空／入れ子と pipeline 配下の未知コンポーネントは読み込み中止として G002。YAML stream_processor: のタスクも解析し F011 誤検知回避・F257 対象化。公式＋実測）
F261 defaults: のアンカーがどこからも参照されず適用されない（storage.type 等の耐久性キー含みは high、その他 medium。defaults: は自動適用されず、未参照なら中身のキー名ミスも素通り。include 跨ぎ参照は追跡。公式＋実測） /
F262 metrics_selector の action / context / operation_type 値ミス（includ、delete_label、regex_match 等）は --dry-run を通るが実起動で入力全体が死ぬ（high。正規値は include/exclude、metric_name/delete_label_value、prefix/substring。公式＋実測） /
F263 memrb 入力＋無制限リトライでリング上書き破棄が無言で進む（high。既定リング約9.8K、dropped_records 0 のまま・破棄メトリクスも API に出ず。F258 の裏返し。公式＋実測） /
F264 grep Logical_Op の値ミス（andd、xor 等）はエラーにならず legacy 意味論に無言フォールバックし、and のつもりでも落とすはずのレコードが素通りする（high。公式＋実測） /
F265 modify Condition の条件名ミス（Key_exist 等）は --dry-run を通るが実起動で Invalid config for condition と失敗する（medium。ルール名ミスは --dry-run で弾かれる。公式＋実測） /
F266 sql processor の query 欠落／セミコロン欠落は --dry-run を通るが実起動で parse 失敗する（medium。; 付きでも WHERE / SELECT のフィールド名ミスは警告なく全件破棄。公式＋実測） /
F267 sampling processor の type 欠落／値ミス（head、probabilistc 等。正規は probabilistic / tail のみで既定なし）は --dry-run を通るが実起動で失敗する（medium。公式＋実測） /
F268 sampling tail conditions の不正形（未知 type、status_codes の HTTP コード表記、latency の threshold_ms 表記、必須キー欠落、match_type 値ミス、範囲逆転）は --dry-run を通るが実起動で失敗し、空配列は決して一致しない（medium。公式＋実測）
F269 sampling_settings の中身（type 違いのキー、OTel の num_traces、空ブロック、真偽値ミス）は --dry-run を通るが実起動で失敗する（medium。公式＋実測）
F270 cumulative_to_delta の initial_value 値ミス（auto/keep/drop 以外）・真偽値ミス・負の max_series/max_staleness は --dry-run を通るが実起動で失敗し、initial_value と drop_first の併記は drop_first が無視される（medium/low。公式＋実測） /
F271 信号専用 processor（sampling=traces、cumulative_to_delta/metrics_selector/labels=metrics）を別信号配下に置くと警告なく無効化され全量素通しする（medium。公式＋実測） /
F272 labels processor の insert/update/upsert は"key value" 単一文字列のみで、リスト・マップ形式・キー単独は --dry-run を通るが実起動で初期化失敗する（medium。公式＋実測） /
F273 systemd lowercase / strip_underscores と journald_otel の併用でjournal フィールドが完全一致せず本文が空になる（high/medium。公式＋実測） /
F274 Python式名前付きグループ (?P<name>...) は grep / rewrite_tag / content_modifier extract で --dry-run を通るが実起動で正規表現コンパイルに失敗する（medium。公式＋実測） /
F275 systemd lowercase / strip_underscores 後に後段 grep / rewrite_tag が変換前の大文字 journal キー（_SYSTEMD_UNIT / MESSAGE 等）を参照すると全量 drop・素通し・不発になる（high/medium。公式＋実測） /
F276 content_modifier で "yes" 等を入れて直後に boolean 変換すると静かに false になる（真になるのは "true" のみ）（medium。公式＋実測） /
F277 opentelemetry_envelope より前に設定した otel_* 属性は envelope の初期化で消える（medium。公式＋実測） /
F278 modify の Condition が矛盾（Key_exists と Key_does_not_exist 等）していると全ルールが決して実行されない（medium。公式＋実測） /
F279 modify で宛先を作成済みの Rename / Copy / Add は静かに不発になる（medium。公式＋実測） /
F280 content_modifier で delete 後の hash / convert 等は対象が無く不発、二重 insert は先行値が残る（medium/low。公式＋実測） /
F281 lua フィルタが record を書き換えて return 0 すると編集が捨てられ、無条件 return -1 は全レコード破棄（medium/high。公式＋実測） /
F282 record_modifier Record の ${field} は環境変数展開で空になり、$field はリテラルのまま入る（medium。公式＋実測） /
F283 multiline key_content が前段 modify で rename/remove 済みのキーだと結合が効かず未結合で通る（medium。公式＋実測） /
F284 opentelemetry_envelope も opentelemetry 出力も無い otel_* 属性設定はどこにも届かない（low。公式＋実測） /
F285 modify Condition が前段 modify で rename/remove 済みのキーを参照すると条件が成立せずルールが全て不発になる（medium。公式＋実測） /
F286 grep Regex / Exclude のキーが前段 modify の設定キーの近似綴りだと Regex は全量破棄・Exclude は除外不発になる（high/medium。公式＋実測） /
F287 modify Condition のキーが前段 modify の設定キーの近似綴りだと条件が成立せずルールが全て不発になる（medium。公式＋実測） /
F288 record_modifier whitelist_key が前段 modify の設定キーの近似綴りだと残すつもりのキーが除去され、単独ではレコードごと破棄される（high/medium。公式＋実測） /
F289 modify Remove / Rename のキーが前段 modify の設定キーの近似綴りだと除去・rename が無言で不発になり元のキーが残る（medium。公式＋実測） /
F290 lua call の関数名がインライン code の定義に無いと --dry-run は成功するが実起動で初期化失敗し配送が全て止まる（high。公式＋実測） /
F291 record_modifier Remove_key が前段の設定キーの近似綴りだと除去が無言で不発になり元のキーが残る（medium。公式＋実測） /
F292 parser Key_Name が前段で rename 済みのキーや近似綴りだとパースが無言で不発になり未パースのまま配送される（medium。公式＋実測） /
F293 Match の Fluentd 式パターン（{a,b}・空白区切り）はリテラル扱いでどの Tag にも一致しない（OUTPUT は high、FILTER は medium。公式＋実測） /
F294 modify Add のキーが前段フィルタで設定済みだと Add が無言で不発になり前段の値のまま配送される（medium。公式＋実測） /
F295 nest Wildcard が前段の設定キーの近似綴りだとネストが無言で不発になり平坦なまま配送される（medium。公式＋実測） /
F296 modify Remove_wildcard のパターンが前段の設定キーの前方一致になっていない（近似綴りや * 付き）と削除が無言で効かない（medium。公式＋実測） /
F297 grep Exclude のキーが前段の設定キーの近似綴りだと除外が効かず対象レコードが素通りする（medium。公式＋実測） /
F298 record_modifier Record のキーが設定済みだと上書きされずキーが二重になって配送される（medium。公式＋実測） /
F299 modify Condition のキーが前段の設定キーの近似綴りだと Condition が常に不成立で modify 全体が不発になる（Key_value_does_not_equal / does_not_match も含む。medium。公式＋実測） /
F300 grep Regex のキーが前段の設定キーの近似綴りだと一致せず全レコードが破棄される（high。公式＋実測） /
F301 modify Condition Key_does_not_exist のキーが前段の設定キーの近似綴りだと常時成立し操作が条件なしで全件に適用される（medium。公式＋実測） /
F302 rewrite_tag Rule のキーが前段の設定キーの近似綴りだと再タグが不発で新タグ側に何も届かない（high。公式＋実測） /
F303 parser Key_Name が前段の設定キーの近似綴りだと解析が不発で文字列のまま配送される（medium。公式＋実測） /
F304 lua フィルタの record 参照が前段の設定キーの近似綴りだと常に nil で、ガード条件が対象レコードを無言で破棄する（medium。公式＋実測） /
F305 file 出力の動的パス（$field）が前段の設定キーの近似綴りだとアクセサ変換に失敗しファイルに書かれない（high。公式＋実測）
（F005 実測 2026-12-22、5.2.2/5.1.5: 4xx の扱いは出力で違う。http（400/403/413）と
opentelemetry（400/403）は Retry_Limit によらず1回で破棄するが、es / opensearch は
400/403/413 でも Retry_Limit の範囲で再試行し、bulk 応答の item 単位エラー
（HTTP 200 + errors:true）も失敗レコードだけ再試行する。Retry-After は両版とも
既定では無視され、5.2 以降でも出力ごとの `throttle On` 明示があって初めて尊重される
（http / es / opensearch / opentelemetry の4出力で実測）。指摘文は出力と
throttle の有無で変わる）

## 差別化

- `vector validate` / `fluent-bit --dry-run` は設定が読み込めること・
  形式が正しいことを見る第一の防衛線（Vector はトポロジや sink の
  ヘルスも見る）。妥当な設定が障害時にログを守れるかの判定は
  設計範囲外で、そこを補完するのが本ツール。既知のサイレントロス
  パターンの検出であり、「何も失わない」ことの証明ではない。
  行き先のない経路は Fluent Bit では警告すら出ず、Vector でも警告のみで
  終了コード0のため CI を通過する（2026-12-22 実測）。logpipe-audit は high として
  CI を落とす。
  logpipe-audit は「正しく動く設定が、障害時に無言でログを捨てるか」という運用意味論を見る。
  既定値の罠（未設定＝安全ではない）を明示的に拾うのが核。
- Cribl / Bindplane 等はパイプライン自体を置き換えるプラットフォーム。
  logpipe-audit は既存の Vector / Fluent Bit をそのまま使い、設定だけを監査する。
  導入コストと移行リスクが桁違いに小さい代わりに、実行時の制御はしない。
- 設定を外部送信しないローカルCLIなので、機密性の高い設定でも試せる。

## 既知の限界（正直に）

- コンポーネント単位で解析する（Vector TOML は tomllib、JSON は json、
  YAML と Fluent Bit classic は自前の軽量パーサ）。YAML アンカー／マージキー／
  エイリアスで継承された値は Vector・Fluent Bit とも展開して実効値で判定する
  （明示キーが優先、0.64.0 / 5.2.2 実測）。未解決のアンカー参照は両製品とも
  読み込み拒否のため G002（監査不完全）として出す。マージ列の中のインライン
  マッピング（`<<: [{...}]`）など展開できない形は実効値不明として info に
  格下げする。複雑なネスト、環境変数展開は追わない（プレースホルダの include 先は
  G002 として出す）。構造が全く取れない断片は全体スキャンにフォールバックする。
- F011 は Tag パターンと全 OUTPUT の Match が証明可能に互いに素な場合だけ
  high にする。部分的に重なる選択的ルーティングは指摘しない。
  rewrite_tag フィルタが Tag を変えうる入力は対象外（書き換え後の Tag の
  行き先は未評価）。行き先（sink / OUTPUT）が監査対象内に無い設定は
  V013 / F011 high として出す（完全な設定なら全イベントが行き先を失う。
  断片単体監査なら設定全体を一緒に渡すか、理由を記録して抑制する）。
- INPUT が監査対象内に無い Fluent Bit 設定では、storage.type が filesystem か
  確認できないため F003 を出す。
- フィールド名の近似綴り検査（V188/V199 等）は、監査対象内で上流が
  代入しているフィールドとの照合が前提。ペイロード由来のみで代入が
  見えないフィールドは指摘しない（上記「こんな症状を検査する」参照）。
- V006（ewma_alpha 値域外の panic・終了コード0）と V007（initial_concurrency=0 の
  デッドロック）は Vector 0.64.0 実バイナリで再現済み
  （2026-12-22 実測）。
  V005 のストール症状は同テストで再現しなかったため medium に格下げし、
  その旨を指摘文に明記する。F005 は Fluent Bit 5.2.2/5.1.5 実バイナリで再現済み
  （2026-12-22 実測。ES/OpenSearch/OTel 出力の
  throttle・4xx・bulk item エラーも 5.2.2 で実測済み）。V008/V009 も 0.64.0 実バイナリで実測済み（2026-12-22。V009 は従来の「上限なし」主張が不正確だったため訂正: 既定 expire_after_ms=30,000 でアイドルグループは吐き出され、無期限に滞留するのは更新が続くホットグループのみ。滞留分は SIGKILL で消え、SIGTERM ではフラッシュされる）。F004/F014/F015（OUTPUT 側）/V016 も 2026-12-22 に実バイナリで実測済み（F004 は従来の「先頭から読み直す」主張が既定では誤りだったため訂正: DB なし＋Read_From_Head 既定では停止中の行がスキップされる。V016 は drop_on_error 既定 false＝素通り、abort 既定＝破棄という非対称な既定を確認）。

## テスト

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## ライセンス

Apache License 2.0（[LICENSE](LICENSE)）。
