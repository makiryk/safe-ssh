# safe-ssh

`safe-ssh` は、AIコーディングアシスタント（Claude Code、Antigravity、Codex等）がリモートサーバーでコマンドを実行する際、パスワードや秘密鍵パスフレーズをAIのコンテキスト（引数、環境変数、実行ログ、会話プロンプト）に露出させず、OSの暗号化ストレージを活用して安全かつ透過的にSSH実行を行うためのCLIセキュリティツールおよび Model Context Protocol (MCP) サーバーです。

## 主な特徴
- **資格情報の隔離（Zero-Exposure to AI Context）**:
  パスワードや秘密鍵パスフレーズは OS のセキュアストレージ（Windows Credential Manager / macOS Keychain / Linux SecretService）にのみ暗号化保存され、AIプロセスのCLI引数・環境変数・標準入出力ストリームには出現しません。
- **セーフガードポリシー（Destructive Command Prevention）**:
  AIによるプロンプトインジェクションや指示誤認からサーバーを保護するため、壊滅的なコマンド（`rm -rf /`、ディスク初期化、強制電源切断、Fork bomb等）を事前検知し、リモート接続前に安全に実行をブロックします（`--danger-force` で明示許可可能）。
- **非対話実行ガード（Non-Interactive by Default）**:
  SSHセッションは非対話モード（stdin即時クローズ）で実行され、リモート側での不意のパスワード対話プロンプト（`sudo` 等）によるプロセスハングや平文プロンプトの混入を即時遮断します。
- **自動マスキング（Output Sanitization）**:
  リモートコマンドの標準出力・標準エラー出力・例外メッセージに含まれる登録済みシークレットや秘密鍵ブロックを自動的に `[REDACTED]` へ置換します。
- **Model Context Protocol (MCP) 対応**:
  `safe-ssh mcp` により、Claude Code や Cursor などの AI エージェントから直接安全なリモートツール（`run_command`, `check_connection`, `list_hosts`）として統合利用できます。
- **構造化 JSON 出力**:
  CLIの `--json` オプションにより、終了ステータス・標準出力・標準エラー出力・エラーメッセージをJSON形式で返却し、AIエージェントの正確な実行制御を支援します。

## 前提条件
- **Python 3.10 以上**
- **ホスト鍵の事前登録 (`known_hosts`)**:
  中間者攻撃（MITM）を防ぐため、既定で `RejectPolicy` を採用しています。接続対象のホストは、事前に通常の `ssh` コマンドまたは `ssh-keyscan` で `~/.ssh/known_hosts` に登録されている必要があります。

## インストール
```bash
cd safe-ssh
pip install -e .
```

## クイックスタート

### 1. 人間ユーザーによる資格情報登録
人間ユーザーがセキュアなローカル環境からホストと資格情報を一度だけ登録します（AIではなく人間が実行します）。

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

### 4. AIアシスタントとの MCP 連携
Claude Code や Cursor 等の MCP クライアントから、直接安全なツールとして呼び出すことができます。

設定例（Claude Code / Claude Desktop の設定 JSON）:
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
Claude Code や Antigravity 等の AI コーディングアシスタントが自律的に safe-ssh の安全プロトコル（非対話・シークレット非露出・セーフガード対応）に従ってリモート操作を行えるよう、スキル定義（`SKILL.md`）を同梱しています。

- リポジトリ内定義: `skills/safe-ssh/SKILL.md`
- スキルを読み込ませることで、「サーバーで〜を実行して」「SSHでリモートに入ってログを確認して」等の指示に対して、自動的に `--json` や安全な手順で実行されます。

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
