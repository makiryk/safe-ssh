# safe-ssh 利用ガイド

本ガイドでは、`safe-ssh` の全コマンド仕様、鍵認証の設定手順、および AI コーディングアシスタントとの連携方法を解説します。

## コマンドリファレンス

### 1. `safe-ssh auth`
ホストメタデータおよびセキュアストレージの資格情報を管理します。

#### `safe-ssh auth set <host>`
指定ホストの接続メタデータおよび認証情報をOSセキュアストレージ（Windows Credential Manager / Keychain / SecretService）に保存します。

```bash
safe-ssh auth set <host> [-u USER] [-p PORT] [-k KEY_PATH] [--password PASSWORD]
```
- `-u, --user`: リモートユーザー名（省略時は既存設定値を維持）
- `-p, --port`: SSHポート番号（既定値: 22）
- `-k, --key`: 秘密鍵ファイルのパス（秘密鍵認証を利用する場合）
- `--password`: パスワードまたは秘密鍵パスフレーズ（省略時は対話型プロンプトで安全に入力）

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
safe-ssh run <host> [-u USER] [-p PORT] [-k KEY_PATH] [-t TIMEOUT] [--json] [--] <command...>
```
- `-t, --timeout`: 実行タイムアウト秒数（既定値: 30秒）
- `--json`: 出力をJSON形式（終了コード、stdout、stderr、error）で返却
- `--`: リモートコマンドの開始を指定するデリミタ（必須）

#### 終了ステータスコード
| コード | 意味 |
|---|---|
| `0`〜`254` | リモートプロセス自身の終了ステータスコード |
| `2` | コマンド引数エラー（実行コマンド未指定等） |
| `124` | タイムアウト（指定時間内にリモートコマンドが終了しなかった） |
| `255` | SSH接続エラー / 認証失敗 |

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

### Antigravity / Claude Code / Codex での利用例
AIエージェントにSSH作業を指示する際、以下のように `safe-ssh` の利用を指定します。

```
「myserver 上で Docker コンテナの状態を確認したいので、
safe-ssh run myserver -- docker ps -a
を実行して結果を教えてください。」
```

AIエージェントはシェルツール（Bash / PowerShell）経由で引数にパスワードを含めることなくコマンドを実行し、安全にリモート状態を取得・操作できます。
