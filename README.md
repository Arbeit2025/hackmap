# hackmap

公開フィードで観測されたサイバー攻撃元を、世界地図と統計で「ほぼリアルタイム」に可視化する防御側のツール（サイト）です。実際の攻撃・侵入は一切扱わず、公開データの可視化のみを行います。

## 画面

- 世界地図（Leaflet + CARTO ダークタイル / OpenStreetMap データ）に攻撃元IPのマーカー
- 統計カード：地図表示件数、観測総数（全フィード）
- 国別ランキング・種別内訳
- 直近イベント一覧テーブル
- 自動更新：ページ側は5分ごとに再取得、サーバー側はフィードを10分キャッシュ

## データ源（全てAPIキー不要の公開フィード、2026-12-18 取得確認済み）

| フィード | 内容 | 件数の目安 |
|---|---|---|
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | ボットネットC2サーバーのIP（マルウェア名・ポート・状態付きCSV） | 数件 |
| [blocklist.de](https://www.blocklist.de/en/index.html) | サービスへの攻撃が報告されたIPの一覧 | 約26,000件 |
| [Emerging Threats Compromised IPs](https://rules.emergingthreats.net/) | 侵害されたホストのIP一覧 | 約1,000件 |
| [CINS Army List](https://cinsscore.com/) | スコア評価された悪性IPの一覧 | 約15,000件 |

IPアドレスから国・緯度経度への変換には [ip-api.com](http://ip-api.com/) の無料 batch API を使います（概算であり、正確な位置ではありません）。

地図表示はジオ解決の上限（1回100件）に合わせて、件数の多いフィードを等間隔サンプリングしています。観測総数（全フィードの実件数）は統計カードに別途表示します。

なお、URLhaus / ThreatFox の従来ファイルエクスポートは abuse.ch の Auth-Key 必須化（2026年10月21日〜）により利用できなくなったため、採用していません。

## 免責

- 表示内容は公開フィードの集計であり、正確性・完全性はデータ源に依存します。
- フィード取得に失敗した場合は、その旨を表示します。サンプルデータを実データのように見せることはしません（全フィード失敗時はエラーバナー、前回取得データがある場合はその旨を明示して表示）。
- 本ツールは防御・学習目的の可視化専用です。掲載IPへの攻撃・侵入・嫌がらせ等に使わないでください。

## 起動方法

```bash
pip install -r requirements.txt
python app.py
# http://localhost:5000
```

本番（Render等）では gunicorn を使います。

```bash
gunicorn app:app
```

Render 用の設定ファイル `render.yaml` を同梱しています（サービス名 hackmap、ヘルスチェック `/healthz`）。

## テスト

```bash
python -m pytest tests/
```

テストは外部通信を行いません（パーサの単体テストと、フェイクフィード注入による統合テスト）。

## 構成

- `app.py` … 単一ファイル Flask アプリ（フィード取得・解析・ジオ解決・画面）
- `tests/test_app.py` … パーサとルートのテスト
- `requirements.txt` / `render.yaml` / `Procfile` … 実行・デプロイ設定

## ライセンス

MIT License
