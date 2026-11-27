# windows-dump-analysis

**æ—¥æœ¬èªž** Â· [English](README.md) Â· [ç®€ä½“ä¸­æ–‡](README.zh-CN.md) Â· [í•œêµ­ì–´](README.ko.md)

[![hygiene](https://github.com/yanxijian/windows-dump-analysis/actions/workflows/hygiene.yml/badge.svg)](https://github.com/yanxijian/windows-dump-analysis/actions/workflows/hygiene.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078d4.svg)](#)
[![DSH skill](https://img.shields.io/badge/DeepSeek%20Harness-skill-6a5acd.svg)](#)

<!-- translated-from: README.md sha256:cf56fab9a9a3 -->

**ネイティブ C++ と Qt** アプリケーションの Windows ユーザーモードダンプを、`cdb.exe` だけで解析する [DeepSeek Harness](https://github.com/deepseek-ai) スキルです。

デバッガ GUI も、MCP ブリッジも、.NET/CLR/SOS も使いません。すべての手順は次のような有界なコマンドチェーンです。

```powershell
cdb.exe -z app.dmp -y "<pdbs>;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols" -lines -logo out.txt -c ".ecxr;kn 20;q"
```

## 対象シナリオ

| シナリオ | 典型的な問い | 主な入口 |
|---|---|---|
| **クラッシュ** | アクセス違反、ヒープ破損（`0xC0000374`）、別スレッドからの UI 操作、`QObject` のダングリング、`deleteLater` の順序 | `.ecxr`、`kn`/`kP`、`dv`、`!heap -x`、`!heap -p -a`、vftable → クラス名 |
| **ハング / デッドロック** | UI が応答しない、CPU が回り続ける、ロックの循環、`SendMessage` デッドロック | `!analyze -v -hang`、`~*k`、`!runaway`、`!cs -l -o`、`!locks`、スレッドのクラスタリング |
| **メモリ / ハンドルリーク** | ヒープの増加、20 万オブジェクトの常駐、ハンドル枯渇、Qt キャッシュの肥大化 | `!address -summary`、`!heap -s`、`!heap -stat`、`!heap -hl`、`s -q`、`!heap -l`、`!handle 0 f` |

実務で効く取り決め:

- **ソース確認は必須** — スタック上の行番号は手がかりであって結論ではありません。根本原因を述べる前に、ローカルソースの該当行の前後を読むことを義務づけています。
- **ミニダンプ分岐** — ヒープ構造を含まないダンプでは、`!address -summary` と全スレッドのスタッククラスタリングに切り替え、フルダンプ取得の具体例（`.dump /ma`、`procdump -ma`、WER `LocalDumps`）を示します。
- **出力はそもそも有界** — 数千行になり得るコマンドは必ず一時ログに落とし、絞り込んでから削除します。`scripts/cdb-chain.ps1` は `-MaxLines` と自動削除でこの規約を機械的に守ります。
- **証拠の階梯と結論の段階** — `!analyze -v` のバケット名や `MODULE_NAME` は候補を絞るためだけに使い、結論では破られた不変条件・証拠・段階（診断のみ / 修正候補 / 修正確認済み）を必ず示します。

## インストール

リポジトリのルートが**そのまま**スキルバンドルなので、skills ルートへ直接クローンするのが最短です。

```powershell
git clone <this-repo-url> "$env:USERPROFILE\.dsh\skills\windows-dump-analysis"
```

`SKILL.md` と `scripts\` を
`%USERPROFILE%\.dsh\skills\windows-dump-analysis\` にコピーするか、
`@deepseek-ai/dsh-skill-filesystem` の `customSkillDirs` にリポジトリのルートを追加する方法もあります。
スキルは再起動なしでカタログに現れます。

前提:

- Windows 10/11 と Windows SDK の **Debugging Tools for Windows**
  （`C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe`）。`dbghelp.dll` などしか無い
  `Debuggers\x64` は redist であり、デバッガではありません。
- PowerShell 5.1 以降（補助スクリプト用）。
- 自前バイナリの一致する PDB。Qt の公式インストーラはプライベートシンボルを含まないため、
  Qt の行番号付きスタックにはローカルビルドの Qt が必要です。

## 補助スクリプト

```powershell
$sc = "$env:USERPROFILE\.dsh\skills\windows-dump-analysis\scripts\cdb-chain.ps1"
$sym = 'C:\build\bin;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols'

powershell -NoProfile -File $sc -List
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain crash
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain cluster
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain heapstat -Heap 00000228cfc70000
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain instances -Symbol MyApp!Session -Range "00000228cfc70000 L?0x02100000"
```

チェーン: `info` `crash` `frames` `threads` `cluster` `heap` `heapstat` `leak` `handles` `sources` `instances` `custom`。

## 実ダンプでの検証

`tests/dumptest.cpp` はクラッシュ / デッドロック / リークの 3 モードを持つフィクスチャで、
`tests/run-tests.ps1` が実ダンプを再生成して全チェーンを回帰テストとして実行します。
以下は Windows 10 19045、cdb **10.0.28000.2957**、MSVC 18、Qt 6.8.4 での実測値です。

| 計測項目 | 結果 |
|---|---|
| 20 万オブジェクトのリーク（フルダンプ） | 37 MB。`!heap -l` が `200027 potential unreachable blocks` を 258〜346 秒で報告 |
| 33 MB のヒープ範囲に対する `s -q` vftable スキャン | 20 万インスタンスを約 4 秒 |
| `.dump /ma` に対する `!handle 0 f` | 使用可（`File` 306、`Thread` 40 がフィクスチャと一致） |
| `QObject` のレイアウト | `sizeof(QObject)==16`、`d_ptr` は +8、`QObjectData` の `q_ptr`/`parent`/`children` は +8/+0x10/+0x18 |

古い資料と異なる挙動（本スキルは実測に合わせて記述）:

| 項目 | cdb 10.0.28000 の実情 |
|---|---|
| `!heap -flt s <size>` | 廃止。`HEAPEXT: !heap invalid option flag` を出すだけ |
| フレーム番号 | `kn` のみ表示。`kP` は表示せず、`knP` は構文エラー |
| `!heap -l` の文言 | `N potential unreachable blocks were detected.`（`busy extra` でも "leaks detected" でもない） |
| `!heap -s` の列 | `Reserv/Commit/Virt/Free/...` で `Busy` 列は無い |
| `~*k` のスレッド見出し | 現在のスレッドは `#  3  Id: ...` と表示される |
| `!cs -l -o` | ダンプでも動作し、`OwningThread DbgId = ~2s` を直接出力する |

## 回帰実験場

[`windows-dump-lab`](https://github.com/yanxijian/windows-dump-lab) は対になるフォールトインジェクション用リポジトリです。30 個の選択可能な障害（null・未初期化ポインタ、UAF、ヒープとスタックの越え書き、Qt のライフタイム不具合、デッドロック、ハング、ヒープ/GDI/ハンドル/スレッドのリーク）を持つ C++17 + Qt の実験場で、一致する PDB とともに実ダンプを生成し、`expected_answers.json` を同梱します。したがって本スキルのチェーンをエンドツーエンドで回帰テストできます。兄弟ディレクトリ（`../windows-dump-lab`）にクローンすると、そのリポジトリの `scripts/verify_with_skill.ps1` が本リポジトリを自動的に見つけます。

## リポジトリ構成

```
SKILL.md                  スキル本体（DeepSeek Harness が読み込む）
scripts/cdb-chain.ps1     有界 CDB チェーン実行器（12 チェーン）
tests/dumptest.cpp        フィクスチャ: クラッシュ / デッドロック / リーク
tests/run-tests.ps1       フィクスチャをビルドし、ダンプを取得して全チェーンを実行
```

## 制限

設計上対象外: .NET/CLR のマネージドダンプ、カーネル bugcheck、WinUI/XAML の解析。
Page heap（`!heap -p -a`）、`!heap -triage`、32 ビット / ARM64 ダンプ、TTD 記録はテストで
網羅していません。スキル側に前提と、それぞれが示すべき証拠を記載しています。

## ライセンス

[MIT](LICENSE)
