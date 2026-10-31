# safe-ssh

`safe-ssh` は、AIコーディングアシスタント（Claude Code、Antigravity、Codex等）がリモートサーバーでコマンドを実行する際、パスワードや秘密鍵パスフレーズをAIのコンテキスト（プロンプト、引数、環境変数、実行ログ）に一切渡さず、安全かつ透過的にSSH接続・実行を行うためのCLIセキュリティツールです。

## 主な特徴
- **Zero-Exposure to AI（資格情報の完全隔離）**:
  パスワードや秘密鍵パスフレーズは OS のセキュアストレージ（Windows Credential Manager / macOS Keychain / Linux SecretService）にのみ暗号化保存され、AIプロセスの引数・環境変数・標準入出力には一切露出しません。
- **Non-Interactive Execution（非対話実行ガード）**:
  SSHセッションは非対話モード（stdin即時クローズ）で実行され、リモート側での不意のパスワード入力待ちによるプロセスハングや平文プロンプトの混入を遮断します。
- **Automatic Masking（出力サニタイズ）**:
  リモートコマンドの標準出力・標準エラー出力・エラーメッセージに含まれる登録済みシークレットや秘密鍵ブロックを自動的に `[REDACTED]` へ置換します。
- **Structured JSON Support**:
  `--json` オプションにより、終了ステータス・標準出力・標準エラー出力・エラーメッセージを構造化データとして出力し、AIエージェントの正確な実行制御を支援します。

## インストール
Python 3.10 以上が必要です。

```bash
git clone https://github.com/your-org/safe-ssh.git
cd safe-ssh
pip install -e .
```

## クイックスタート

### 1. 人間ユーザーによる資格情報登録
人間ユーザーがセキュアなローカル環境からホストと資格情報を一度だけ登録します（AIではなく人間が実行します）。

```bash
# パスワードまたはパスフレーズを安全に入力（プロンプトは非表示）
safe-ssh auth set myserver -u ubuntu -p 22

# 登録済みホスト一覧の確認（パスワード自体は表示されません）
safe-ssh auth list
```

### 2. 接続確認
ホストへのSSH接続可否をテストします。

```bash
safe-ssh check myserver
# 接続成功
```

### 3. AIによるリモートコマンド実行
AIコーディングアシスタントは、パスワードを指定することなくコマンドを実行できます。

```bash
# 通常実行（リモートの stdout / stderr をそのまま透過）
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

## ドキュメント
詳細な設計およびコマンドリファレンスは以下を参照してください。
- [アーキテクチャ設計書 (docs/architecture.md)](docs/architecture.md): 脅威モデル、多層防御、コンポーネント構成
- [詳細利用ガイド (docs/usage.md)](docs/usage.md): 全コマンド仕様、公開鍵認証の設定、AIアシスタントとの連携方法
