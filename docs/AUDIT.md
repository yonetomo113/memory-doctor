# リリース検証の証跡（公開版 1.0.0）

公開版 1.0.0（内部開発版 v8.3）の検証記録です。数字はすべて実測または過去の監査記録に基づきます。

## 対象

- 対象ファイル：`memory_doctor.py`
- SHA-256：`f443bb6fb7d04d43757c25ff09ff348618e708ac6a4855b9788c156c8bc7bd5f`
- 実行環境：Python 3.12.3、Linux

## テスト実測

| 区分 | 件数 | 実行 | 結果 |
|---|---:|---|---|
| 本体テスト（`tests/test_memory_doctor.py`） | 116 | 2026-12-09 15:53 JST に再実行 | 全合格 |
| 安全回帰テスト（`fixkit-v83/tests/test_v83_security.py`） | 14 | 2026-12-09 15:56 JST に再実行（対象は本番の `memory_doctor.py`、`MEMORY_DOCTOR_MODULE` で指定） | 全合格（OK） |
| 修正生成器の自己検査（`fixkit-v83/tests/test_upgrade_v83.py`） | 6 | 2026-12-09 15:56 JST に再実行 | 全合格（OK） |
| 合計 | 136 | | 全合格 |

本体テストの実行方法：

```bash
python3 -m unittest discover -s tests -v
```

安全回帰テストの実行方法：

```bash
MEMORY_DOCTOR_MODULE=/path/to/memory_doctor.py \
  python3 -m unittest fixkit-v83.tests.test_v83_security -v
python3 -m unittest fixkit-v83.tests.test_upgrade_v83 -v
```

テストが確認している内容の一覧は [TESTING.md](TESTING.md) にあります。

## 往復（移出・復元）のバイト一致

2026-12-09 の独立監査で、実データの写しを使った移出・復元の往復を行い、復元後のファイルが元のファイルとバイト一致することを確認しました。これは過去の監査実績の記録であり、このファイルの作成時に再実行したものではありません。

## 監査の経緯

内部開発版 v8.3 は、作成者とは別のレビュー担当による独立監査を受けました。監査では、既存テストの再実行、実データの写しでの往復検証、故障注入（意図的に壊した状態での挙動確認）、生成物のハッシュ一致確認を行い、2026-12-09 14:10 JST に合格と報告されました。その後、本人の承認を得て本番へ適用し、適用後の実本体でもテスト136件の全合格を実測しました（2026-12-09 15:35〜15:37 JST）。
