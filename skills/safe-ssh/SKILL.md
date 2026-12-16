---
name: safe-ssh
description: AIアシスタントがリモートサーバーに安全にSSH接続し、コマンド実行・サーバー状態確認・ログ調査などを行うためのスキル。パスワードや秘密鍵パスフレーズをAIのコンテキスト（プロンプト・履歴・引数・環境変数）に一切露出させず、OSの暗号化ストレージで保護して透過実行する。ユーザーから「サーバーで〜を実行して」「SSHでリモートに入って」「サーバーのログ/状態を確認して」「安全にリモートコマンドを実行して」と依頼されたときに必ず使う。
---

# safe-ssh: AIエージェント向けセキュアSSH実行スキル

`safe-ssh` は、AIコーディングアシスタント（Claude Code、Antigravity、Codex等）がリモートサーバーでコマンドを実行する際、パスワードや秘密鍵パスフレーズをコンテキストに露出させず、安全かつ透過的にSSH接続・実行を行うためのツールです。

## 主な特徴と保護機能

1. **資格情報を AI に渡さない**:
   - パスワード・秘密鍵パスフレーズは OS の暗号化ストレージ（Windows Credential Manager / macOS Keychain / Linux SecretService）に保存されます。
   - AIのCLI引数、環境変数、プロンプト、実行ログには一切出現しません。
2. **セーフガードポリシー（Destructive Command Prevention）**:
   - AIの誤認やインジェクションによるサーバー破壊（`rm -rf /`、ディスク初期化、電源切断、Fork bomb等）のうち、代表的な形を事前検知し、リモート接続前にブロックします。すべてを検知できるわけではないので、削除や停止を伴うコマンドは、止まらなくても実行前にユーザーに確かめます。
3. **非対話実行ガード（Non-Interactive by Default）**:
   - SSHセッションは標準入力を即時閉じる非対話モードで実行されます。`sudo` のパスワード要求などでセッションがハングしたり平文プロンプトが混入するのを防ぎます。
4. **自動マスキング（Output Sanitization）**:
   - 出力（stdout / stderr）に含まれるシークレットや秘密鍵ブロックを自動的に `[REDACTED]` に置換します。

---

## 前提条件

- `safe-ssh` CLI が環境にインストールされていること（`safe-ssh --help`）
- **ホスト鍵の事前登録 (`known_hosts`)**:
  - 中間者攻撃（MITM）防止のため `RejectPolicy` を採用しています。接続対象ホストは事前にローカルの `~/.ssh/known_hosts` に登録されている必要があります（未登録の場合は `ssh-keyscan -H <host> >> ~/.ssh/known_hosts` 等）。
- **認証情報の登録は人間ユーザーが行う**:
  - AI自身がパスワードやパスフレーズをユーザーから聞き取ったり引数で指定したりしてはいけません（CWE-214防止）。

---

## 基本操作手順

### 1. 登録済みホストの確認

実行前に登録されているホスト一覧を確認します。

```bash
safe-ssh auth list
```

未登録のホストを操作する必要がある場合は、**AIがパスワードを聞き出すのではなく、ユーザーに以下の登録コマンドを実行してもらうよう案内します**:
```bash
safe-ssh auth set <ホスト名> -u <ユーザー名> [-p <ポート番号>]
```

### 2. 接続テスト

対象ホストにSSH接続および認証が可能か確認します。

```bash
safe-ssh check <ホスト名>
```

---

### 3. リモートコマンドの実行（CLI）

AIエージェントがコマンドを実行する際は、パース容易で安全な `--json` オプションと、引数の境界を明示する `--` を使用します。

```bash
safe-ssh run <ホスト名> --json -- <コマンド...>
```

#### 実行例:

- システム情報の取得:
  ```bash
  safe-ssh run myserver --json -- uname -a
  ```
- 稼働状況・負荷確認:
  ```bash
  safe-ssh run myserver --json -- uptime
  ```
- ディスク使用量確認:
  ```bash
  safe-ssh run myserver --json -- df -h
  ```
- サービスの状態確認:
  ```bash
  safe-ssh run myserver --json -- systemctl status nginx
  ```
- パイプやリダイレクトを含むシェル構文を実行する場合:
  ```bash
  safe-ssh run myserver --json -- sh -c "docker ps --format 'table {{.Names}}\t{{.Status}}'"
  ```

#### JSON 出力仕様:

```json
{
  "exit_code": 0,
  "stdout": "Linux myserver 5.15.0-generic ...\n",
  "stderr": "",
  "error": null
}
```

- `exit_code`: リモートコマンドの終了コード（`0` は正常終了）。
- `stdout`: コマンドの標準出力（シークレットは自動マスキング済み）。
- `stderr`: コマンドの標準エラー出力。
- `error`: エラー発生時のメッセージ（正常時は `null`）。

---

## MCP (Model Context Protocol) 経由での利用

MCPクライアント（Claude Code や Cursor 等）に `safe-ssh` MCPサーバーが設定されている場合、以下のツールが直接利用可能です。

- `run_command(host, command, timeout?, shell_mode?, elevate?, danger_force?)`: リモートコマンドを実行
- `check_connection(host)`: 接続疎通・認証チェック
- `list_hosts()`: 登録済みホスト一覧を取得（`elevate_registered` は昇格用パスワードの登録の有無）

MCP設定（Claude Code は `claude mcp add safe-ssh -s user -- safe-ssh mcp` で登録する。ほかのクライアントは、それぞれの MCP 設定ファイルに次のように書く）:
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

---

## ネットワーク機器で管理者に昇格して設定を変える

Yamaha RTX などは、設定を変えるときに `administrator` で管理者に昇格し、パスワードを求められます。ユーザーが昇格用パスワードを登録していれば、AI は値を見ずに昇格してから実行できます。

1. `safe-ssh auth list` で `elevate=<コマンド>` が出るか（MCP なら `list_hosts` の `elevate_registered`）を見る。
2. 未登録なら、**AI はパスワードを聞かず**、ユーザーに次を実行してもらう:
   ```bash
   safe-ssh auth set-elevate <ホスト名> --command administrator --prompt-pattern 'Password:'
   ```
3. 昇格して実行する。複数のコマンドは改行で区切ると 1 行ずつ順に送られ、機器がエラーを返したらそこで止まる:
   ```bash
   safe-ssh run <ホスト名> --elevate --json -- "<設定コマンド>
   save"
   ```
   MCP では `run_command` に `elevate: true` を渡す。
4. 昇格に失敗したとき（パスワード誤り・昇格後のプロンプトが `#` にならない）と未登録のときは、コマンドを実行せずに `exit_code: 255` と `error` を返す。AI は再試行を繰り返さず、ユーザーに登録のやり直し（`auth set-elevate`）を依頼する。

- 設定を変えるコマンドは、実行前に内容をユーザーに確かめる。設定の保存（Yamaha の `save`）は自動では行わないので、必要なら最後の行に入れる。
- 参照だけなら `--elevate` を付けない（管理者に昇格しない）。

---

## トラブルシューティングとエラーハンドリング

| 状況 / 終了コード | 原因 | 対処方法 |
|---|---|---|
| `exit_code: 2`<br>`[SECURITY BLOCKED]` | 破壊的コマンド（`rm -rf /`、初期化、電源操作など）を検知 | 安全ポリシーによるブロック。AIは自己判断で `--danger-force` を使わず、ユーザーに意図した操作か確認し、安全な代替コマンドを提案する。検査の解除はホストごとの許可制で、許可（`safe-ssh auth allow-danger <host>`）はユーザーが自分のターミナルで行う。AI は許可の操作も設定ファイルの編集もしない。 |
| `exit_code: 255` | 接続不可、認証失敗、またはホスト鍵未検証 | 1. `safe-ssh check <host>` で確認<br>2. `~/.ssh/known_hosts` にホスト鍵が登録されているか確認<br>3. ユーザーに `safe-ssh auth set` での再登録を依頼 |
| `exit_code: 255`<br>`管理者への昇格に失敗しました` / `昇格用パスワードが登録されていません` | `--elevate` の昇格に失敗、または未登録（コマンドは実行されていない） | ユーザーに `safe-ssh auth set-elevate <host>` での登録・登録し直しを依頼する。AI はパスワードを聞かない |
| `exit_code: 124` | タイムアウト（既定 30 秒） | 長時間実行ジョブの場合は `--timeout <秒数>` を指定する |
| `sudo` で失敗する | `sudo: a password is required` 等で即時終了 | `safe-ssh` は非対話モード（stdinクローズ）で動作するため、リモート側でパスワードなし `sudo`（NOPASSWD）が許可されている必要があります |
