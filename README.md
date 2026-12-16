# safe-ssh

AI コーディングアシスタント（Claude Code、Codex、Cursor など）に、**パスワードを見せずに** SSH でサーバーを操作させるための CLI 兼 MCP サーバーです。

AI に SSH を任せると、パスワードがコマンドの引数や環境変数、会話のログに残りがちです。safe-ssh では、人が一度だけパスワードを OS の資格情報ストアに登録します。AI が指定するのはホスト名とコマンドだけで、認証は safe-ssh が内部で行います。

```text
人  ── safe-ssh auth set ──▶ OS の資格情報ストア
                                   │（内部で読み出す）
AI ── run_command(host, cmd) ──▶ safe-ssh ── SSH ──▶ サーバー
   ◀── 出力（登録した値は [REDACTED]）──┘
```

## 特徴
- **パスワードを渡さずに実行**: パスワードと秘密鍵のパスフレーズは、Windows 資格情報マネージャー・macOS キーチェーン・Linux Secret Service に保存します。引数で受け取る口はありません。
- **出力のマスキング**: 出力やエラーに登録済みの値や秘密鍵のブロックが現れたら、`[REDACTED]` に置き換えます。
- **危険なコマンドの検査**: `rm -rf /etc`、`mkfs`、`reboot` など、代表的な破壊的コマンドを接続前に止めます。検査を外せるのは、人が許可したホストだけです。
- **止まらない**: 通常の実行では標準入力をすぐ閉じるので、`sudo` などの入力待ちで AI が固まりません。
- **知らないホストには接続しない**: `known_hosts` にないホストは拒否します。
- **ネットワーク機器に対応**: exec が使えない機器は対話シェルで操作し、管理者への昇格も AI にパスワードを見せずに行えます。
- **AI から使いやすい**: MCP サーバー、`--json` 出力、エージェント用のスキル（`skills/safe-ssh/SKILL.md`）が付いています。

## できないこと（使う前に読んでください）
safe-ssh は、うっかり漏らす・うっかり壊す事故を減らす道具で、悪意のある AI やプログラムを閉じ込めるサンドボックスではありません。

- **危険なコマンドの検査は、代表的な形だけです。** シェルを完全に解析しているわけではありません。Python などのスクリプト経由の削除、Base64 で隠したコマンド、個別のデータの削除（`rm -rf /var/lib/myapp` など）は止まりません。
- **手元で何でも実行できる AI は、検査の許可の設定も書き換えられます。** 許可の記録は、ふつうの設定ファイル（`~/.safe-ssh/config.json`）です。
- **マスキングは完全一致だけです。** 値が Base64 などに変換されて出力されると、置き換えられません。
- **同じ OS ユーザーで動くプログラムは、資格情報ストアを読める場合があります。** AI が手元で任意のコマンドを実行できるなら、safe-ssh を通さずに読み出すことも防げません。

接続先には権限を絞った専用ユーザーを用意し、AI ツール側の実行の承認も併用してください。

## 必要なもの
- Python 3.10 以上
- OS の資格情報ストア（上記のいずれか）
- 接続先のホスト鍵が `~/.ssh/known_hosts` にあること。先に普段の `ssh` で一度接続し、表示された指紋を確かめて登録してください。

開発と動作確認は Windows で行っています。

## インストール
```bash
git clone https://github.com/makiryk/safe-ssh.git
cd safe-ssh
pip install .
```

## 使い方

### 1. 資格情報を登録する（人が行う）
ホストと資格情報を一度だけ登録します。AI ではなく、人が自分のターミナルで実行してください。

> [!NOTE]
> コマンドライン引数でのパスワード指定はプロセス一覧や履歴からの情報露出（CWE-214）を防ぐため排除されています。パスワードやパスフレーズは非表示プロンプト（`getpass`）から入力します。

```bash
# パスワードまたは秘密鍵パスフレーズを安全に入力（-p は SSH ポート番号）
safe-ssh auth set myserver -u ubuntu -p 22

# 登録済みホスト一覧の確認（パスワード自体は表示されません）
safe-ssh auth list
```

### 2. 接続確認
ホストへの認証・SSH接続可否をテストします。

```bash
safe-ssh check myserver
# 接続成功
```

### 3. AIによるリモートコマンド実行（CLI）
AIコーディングアシスタントは、パスワードを指定することなくリモートコマンドを実行できます。

```bash
# 通常実行（リモートの stdout / stderr をそのまま透過。-- の後ろにコマンドを記述）
safe-ssh run myserver -- uname -a

# JSON出力（AIエージェント向けのパース容易な形式）
safe-ssh run myserver --json -- uptime
```

出力例（JSON）:
```json
{
  "exit_code": 0,
  "stdout": " 06:15:00 up 10 days,  2:30,  1 user,  load average: 0.05, 0.03, 0.00\n",
  "stderr": "",
  "error": null
}
```

#### 危険なコマンドをあえて実行するとき
検査で止まったコマンドは、`--danger-force`（MCP では `danger_force`）を付けても、既定では実行されません。必要なホストだけ、人が自分のターミナルで許可します。

```bash
safe-ssh auth allow-danger myserver        # 許可する（確認のためホスト名を入力）
safe-ssh auth allow-danger myserver --off  # 取り消す
```

### 4. AIアシスタントとの MCP 連携
Claude Code や Cursor 等の MCP クライアントから、ツールとして直接呼び出せます。

Claude Code では次のコマンドで登録します。
```bash
claude mcp add safe-ssh -s user -- safe-ssh mcp
```

ほかのクライアントでは、MCP の設定ファイルに書きます。
```json
{
  "mcpServers": {
    "safe-ssh": {
      "command": "safe-ssh",
      "args": ["mcp"]
    }
  }
}
```

### 5. エージェントスキル（Agent Skill）対応
Claude Code や Antigravity 等の AI コーディングアシスタントが safe-ssh の使い方に沿ってリモート操作を行えるよう、スキル定義（`SKILL.md`）を同梱しています。

- リポジトリ内定義: `skills/safe-ssh/SKILL.md`
- 読み込ませると、「サーバーのログを確認して」のような指示で、AI が `--json` などの決めた手順に沿って safe-ssh を使うようになります。

### 6. ネットワーク機器での管理者への昇格
Yamaha RTX などのネットワーク機器では、設定を変えるために `administrator` などで管理者に昇格し、そのときパスワードを求められます。昇格用のパスワードも人が登録しておけば、AI は値を見ずに昇格してから設定コマンドを実行できます。

```bash
# 人が登録する（ホストは先に auth set --shell で登録しておく。値は非表示プロンプトで入力）
safe-ssh auth set-elevate rtx830 --command administrator --prompt-pattern 'Password:'

# 登録の有無だけが出る（elevate=administrator）
safe-ssh auth list

# AI が使う: 昇格してから 1 行ずつ順に実行（改行で複数行）
safe-ssh run rtx830 --elevate --json -- "dhcp scope bind 1 192.0.2.20 ethernet 00:00:5e:00:53:01
save"

# 昇格用パスワードだけを消す
safe-ssh auth delete rtx830 --elevate
```

- 昇格に失敗したら（「パスワードが間違っています」などの応答、パスワードの再要求、昇格後のプロンプトが `#` にならない）、コマンドは実行せず終了コード `255` のエラーで返します。パスワードは再送しません。
- 昇格用パスワードが未登録なら、何も送らずに登録を案内するエラーで返します。
- MCP では `run_command` に `elevate: true` を渡します。`list_hosts` は `elevate_registered`（登録の有無）だけを返します。
- 昇格用パスワードはログイン用とは別のキーで OS セキュアストレージに保存され、引数・環境変数・ログ・出力には出ません（出力に現れても `[REDACTED]` に置き換えます）。
- 詳しい仕様とオプション（`--fail-pattern`・`--elevated-prompt-pattern`）は [docs/usage.md](docs/usage.md) を参照してください。

## 終了ステータスコード
| コード | 意味 |
|---|---|
| `0`〜`254` | リモートプロセス自身の終了ステータス |
| `2` | コマンド引数エラー、またはセーフガードによる危険コマンド拒否 |
| `124` | タイムアウト（指定時間内にリモートコマンドが終了しなかった） |
| `255` | SSH接続エラー / 認証失敗 / 昇格の失敗・未登録 |

## ドキュメント
詳細な設計およびコマンドリファレンスは以下を参照してください。
- [アーキテクチャ設計書 (docs/architecture.md)](docs/architecture.md): 脅威モデル、セーフガードポリシー、コンポーネント構成
- [詳細利用ガイド (docs/usage.md)](docs/usage.md): 全コマンド仕様、MCP ツールリファレンス、公開鍵認証設定

## 開発
```bash
pip install -e ".[dev]"
pytest
```
テストは、プロセス内に立てた模擬 SSH サーバーに対して動きます。実際のサーバーは要りません。

## ライセンス
[MIT License](LICENSE)
