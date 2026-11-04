# safe-ssh 利用ガイド

本ガイドでは、`safe-ssh` の全コマンド仕様、セーフガードポリシー、MCP (Model Context Protocol) サーバー仕様、鍵認証の設定手順、および AI コーディングアシスタントとの連携方法を解説します。

## コマンドリファレンス

### 1. `safe-ssh auth`
ホストメタデータおよびセキュアストレージの資格情報を管理します。

#### `safe-ssh auth set <host>`
指定ホストの接続メタデータおよび認証情報をOSセキュアストレージ（Windows Credential Manager / Keychain / SecretService）に保存します。

```bash
safe-ssh auth set <host> [-u USER] [-p PORT] [-k KEY_PATH]
```
- `-u, --user`: リモートユーザー名（省略時は既存設定値を維持）
- `-p, --port`: SSHポート番号（既定値: 22）
- `-k, --key`: 秘密鍵ファイルのパス（秘密鍵認証を利用する場合）
- ※パスワードまたは秘密鍵パスフレーズは対話型プロンプト（`getpass`）で安全に入力します（引数経由の漏洩を防止）。

#### `safe-ssh auth delete <host>`
指定ホストの資格情報および設定を削除します。

```bash
safe-ssh auth delete <host> [-u USER]
```

#### `safe-ssh auth list`
登録済みのホスト一覧（ユーザー名、ポート番号、秘密鍵パス）を表示します。シークレット本体は一切出力されません。

```bash
safe-ssh auth list
```

---

### 2. `safe-ssh check <host>`
指定ホストへの認証・SSH接続テストを行います。

```bash
safe-ssh check <host> [-u USER] [-p PORT] [-k KEY_PATH]
```
- 接続成功時: `接続成功` を出力し終了ステータス `0`
- 接続失敗時: 標準エラー出力にエラーメッセージを出力し終了ステータス `1`

---

### 3. `safe-ssh run <host> -- <command...>`
リモートホスト上でコマンドを非対話的に実行します。

```bash
safe-ssh run <host> [-u USER] [-p PORT] [-k KEY_PATH] [-t TIMEOUT] [--json] [--danger-force] [--] <command...>
```
- `-t, --timeout`: 実行タイムアウト秒数（既定値: 30秒）
- `--json`: 出力をJSON形式（終了コード、stdout、stderr、error）で返却
- `--danger-force`: 破壊的コマンド検出ポリシーをバイパスして強制実行
- `--`: リモートコマンドの開始を指定するデリミタ（必須）

#### セーフガードポリシー（危険コマンド検知）
AIの誤認やインジェクションによる事故を防ぐため、以下のコマンドパターンは事前ブロックされ、リモート接続を行わずに終了ステータス `2` で即時停止します:
- `rm` によるルートやワイルドカード全削除（`rm -rf /`, `rm -rf /*`, `rm -r ~` 等、`--no-preserve-root`）
- ディスク破壊・パーティション操作（`mkfs.*`, `fdisk`, `parted`, `dd of=/dev/...`, rawデバイスへの `>` 書き込み）
- システム停止・電源切断（`shutdown`, `reboot`, `poweroff`, `halt`, `init 0`）
- Fork bomb（`:\(\)\{ :\|:& \};:` 等）

※管理者自身が意図的に実行する場合は `--danger-force` を付与することで実行可能です。

#### 終了ステータスコード
| コード | 意味 |
|---|---|
| `0`〜`254` | リモートプロセス自身の終了ステータスコード |
| `2` | コマンド引数エラー、またはセーフガードによる危険コマンド拒否 |
| `124` | タイムアウト（指定時間内にリモートコマンドが終了しなかった） |
| `255` | SSH接続エラー / 認証失敗 |

---

### 4. `safe-ssh mcp`
Model Context Protocol (MCP) の stdio サーバーを起動します。

```bash
safe-ssh mcp
```
標準入出力（stdin/stdout）経由で JSON-RPC 2.0 メッセージを送受信し、AIアシスタントに以下のセキュアツール群を提供します。

#### MCP ツール仕様
1. **`run_command`**:
   - リモートホスト上でコマンドを実行します。認証情報はOSストレージから内部注入され、出力は自動マスキングされます。
   - 引数:
     - `host` (string, 必須): 登録済みホスト名
     - `command` (string, 必須): 実行コマンド
     - `timeout` (integer, 任意, 既定: 30): タイムアウト秒
     - `danger_force` (boolean, 任意, 既定: false): 危険コマンドの強制実行
2. **`check_connection`**:
   - 指定ホストへのSSH認証・接続可否をテストします。
   - 引数:
     - `host` (string, 必須): 登録済みホスト名
3. **`list_hosts`**:
   - 登録済みホスト一覧を取得します（パスワード本体は非公開）。
   - 引数: なし

---

## 認証方式の設定

### パスワード認証の場合
```bash
safe-ssh auth set srv01 -u deploy -p 22
# Enter password or passphrase: [パスワード入力]
```

### 秘密鍵認証（パスフレーズ保護あり）の場合
```bash
safe-ssh auth set srv01 -u deploy -p 22 -k ~/.ssh/id_ed25519
# Enter password or passphrase: [秘密鍵パスフレーズ入力]
```

---

## AIコーディングアシスタントとの連携

### 1. CLI 経由での利用例
AIエージェントにSSH作業を指示する際、以下のように `safe-ssh` の利用を指定します。

```
「myserver 上で Docker コンテナの状態を確認したいので、
safe-ssh run myserver -- docker ps -a
を実行して結果を教えてください。」
```

### 2. MCP 経由での利用例
MCP 設定ファイル（例: `claude_desktop_config.json` またはプロジェクトの `.mcp.json`）に以下を登録します:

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
登録後、AIアシスタントは `run_command` などのツールをネイティブに認識し、パスワードをプロンプトで要求することなく透過的かつ安全にリモート作業を実行できます。
