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

#### `safe-ssh auth set-elevate <host>`
ネットワーク機器（Yamaha RTX の `administrator`、Cisco の `enable` など）で管理者に昇格するときのパスワードを登録します。値は `getpass` で読み、ログイン用とは別のキー（`elevate:<host>`）で OS セキュアストレージに保存します。設定 JSON には昇格の手順（コマンドと正規表現）だけを書きます。先に `auth set` でホストを登録しておく必要があります。

```bash
safe-ssh auth set-elevate <host> [--command administrator] [--prompt-pattern 'Password:'] [--fail-pattern REGEX] [--elevated-prompt-pattern REGEX]
```
- `--command`: 昇格コマンド（既定: `administrator`）
- `--prompt-pattern`: パスワードのプロンプトの正規表現（既定: `[Pp]assword:\s*$`）
- `--fail-pattern`: 昇格の失敗を表す応答の正規表現。大文字小文字は区別しない（既定は「パスワードが間違っています」「incorrect」「bad secrets」「access denied」など）
- `--elevated-prompt-pattern`: 昇格後のプロンプトの正規表現（既定: `#\s*$`）。昇格後のプロンプトがこれに合わなければ失敗とみなす

#### `safe-ssh auth allow-danger <host>`
危険コマンドの検査を `--danger-force` / `danger_force` で外すことを、ホストごとに許可します（既定は不可）。人が端末で実行し、確認のためホスト名を入力します。非対話のシェルからは許可できません。`--off` で取り消します。

```bash
safe-ssh auth allow-danger <host> [--off]
```

#### `safe-ssh auth delete <host>`
指定ホストの資格情報（昇格用パスワードを含む）および設定を削除します。`--elevate` を付けると昇格用パスワードと昇格の設定だけを消します。

```bash
safe-ssh auth delete <host> [-u USER] [--elevate]
```

#### `safe-ssh auth list`
登録済みのホスト一覧（ユーザー名、ポート番号、秘密鍵パス、shell モード、昇格の登録の有無 `elevate=<コマンド>`、検査の解除の許可 `danger-allowed`）を表示します。シークレット本体は一切出力されません。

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
safe-ssh run <host> [-u USER] [-p PORT] [-k KEY_PATH] [-t TIMEOUT] [--json] [--shell] [--elevate] [--danger-force] [--] <command...>
```
- `-t, --timeout`: 実行タイムアウト秒数（既定値: 30秒）
- `--shell`: 対話 shell (PTY) モードで実行（exec 非対応のネットワーク機器向け。`auth set --shell` で登録したホストは常にこのモード）
- `--elevate`: 登録済みの昇格用パスワードで管理者に昇格してから実行（shell モードで動く）。手順は「管理者への昇格」を参照
- `--json`: 出力をJSON形式（終了コード、stdout、stderr、error）で返却
- `--danger-force`: 危険コマンドの検査を外す。`auth allow-danger` で許可したホストでだけ効く
- `--`: リモートコマンドの開始を指定するデリミタ（必須）

#### セーフガードポリシー（危険コマンド検知）
AIの誤認やインジェクションによる事故を防ぐため、以下のコマンドパターンは事前ブロックされ、リモート接続を行わずに終了ステータス `2` で即時停止します:
- `rm` による重要ディレクトリの再帰削除（`/`、`~`、`..`、`/etc`・`/home`・`/usr`・`/var/lib` などのシステムディレクトリ、`--no-preserve-root`）と、絞り込みのない `find` による同様の削除
- ディスク破壊・パーティション操作（`mkfs.*`, `fdisk`, `parted`, `dd of=/dev/...`, rawデバイスへの `>` 書き込み）
- システム停止・電源切断（`shutdown`, `reboot`, `poweroff`, `halt`, `init 0` / `init 6`, `systemctl reboot` など）
- 上のコマンドを `sudo`・`timeout`・`xargs`・`bash -c`・`eval`・`$(...)`・サブシェルなどで包んだもの
- Fork bomb（`:\(\)\{ :\|:& \};:` 等）

※意図して実行する場合は、人が `safe-ssh auth allow-danger <host>` でそのホストを許可したうえで `--danger-force` を付けます。許可のないホストでは、付けても実行されません。

※この検査は代表的な形を見つけるもので、シェルの完全な解析ではありません。スクリプト経由の削除や、エンコードして隠したコマンドは検出できません。

#### 終了ステータスコード
| コード | 意味 |
|---|---|
| `0`〜`254` | リモートプロセス自身の終了ステータスコード |
| `2` | コマンド引数エラー、またはセーフガードによる危険コマンド拒否 |
| `124` | タイムアウト（指定時間内にリモートコマンドが終了しなかった） |
| `255` | SSH接続エラー / 認証失敗 / 昇格の失敗・未登録 |

#### 管理者への昇格（`--elevate` / MCP の `elevate`）
shell モードで次の順に動きます。
1. PTY で昇格コマンド（既定 `administrator`）を送る。
2. パスワードのプロンプトを待ち、保存済みの値を送る（プロンプトが出ずに管理者プロンプトになった場合は送らない）。
3. 拒否の応答・パスワードの再要求・管理者プロンプトにならない、のどれかなら失敗。コマンドは実行せず、エラー（終了コード 255）で返す。パスワードは再送しない（ロックアウト防止）。
4. 成功したら、コマンドを 1 行ずつ順に実行する（コマンドに改行があれば複数行として扱う）。機器がエラーを返したらそこで止め、残りの行は実行しない。

- 昇格用パスワードが未登録なら、接続後に PTY を開く前に止まり、`auth set-elevate` での登録を案内するエラーを返します。
- 昇格用パスワードは引数・環境変数・ログ・出力に出ません。出力とエラーメッセージのマスキングの対象にも入ります。
- 設定の保存（Yamaha RTX の `save` など）は自動では行いません。必要ならコマンドに含めてください。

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
     - `shell_mode` (boolean, 任意, 既定: false): 対話 shell (PTY) モードで実行
     - `elevate` (boolean, 任意, 既定: false): 管理者に昇格してから実行（上の「管理者への昇格」）
     - `danger_force` (boolean, 任意, 既定: false): 危険コマンドの検査を外す（許可したホストでだけ効く）
2. **`check_connection`**:
   - 指定ホストへのSSH認証・接続可否をテストします。
   - 引数:
     - `host` (string, 必須): 登録済みホスト名
3. **`list_hosts`**:
   - 登録済みホスト一覧を取得します（パスワード本体は非公開）。`elevate_registered` は昇格用パスワードの登録の有無です。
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
登録後、AIアシスタントは `run_command` などのツールをネイティブに認識し、パスワードを尋ねずにリモート作業を実行できます。
