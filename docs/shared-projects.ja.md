[English](shared-projects.md) | [日本語](shared-projects.ja.md) · [README](../README.ja.md)

# 共有プロジェクト（Ghidra Server）

プロジェクトがGhidra Serverにつながっていれば、AIが付けた名前・型・コメントを、Ghidra GUIで解析を続ける人に引き継げます。AIはプログラムをチェックアウトし、編集して保存し、新しい版としてチェックインします。

この機能に切り替えのオプションや専用のツールはありません。共有プロジェクトに対して下記のログイン設定でサーバーを起動すると、`db.shared` が使えるようになり、APIの要約と `search` に現れます。設定がなければどこにも現れず、`db.shared` は未設定である旨を返します。

## 準備

1. 共有プロジェクトをGhidra GUIで一度作成します（File > New Project > Shared Project）。既存のものでも構いません。サーバーはローカルのプロジェクトを開きます。リポジトリへの接続はプロジェクトに含まれています。
2. アカウント名と、そのパスワードを入れた環境変数の名前を指定してサーバーを起動します。

   ```bash
   export GHIDRA_SERVER_PASSWORD='...'
   uv run mecha_ghidra --project-location /path/to/team.gpr \
     --ghidra-server-user analyst-bot --ghidra-server-password-env GHIDRA_SERVER_PASSWORD
   ```

パスワードは一度だけ読み、Ghidraの起動前に環境から消して、Ghidraのクライアント認証器に設定します。コマンドラインで直接渡すオプションはありません。個人のアカウントではなく、必要最小限の権限を持つAI用のアカウントを使ってください。[セキュリティ](configuration.ja.md#security)を参照してください。

Ghidra 12.2は、自己署名証明書のサーバーを拒否します。信頼ストアはJVMのプロパティで渡します（`JAVA_TOOL_OPTIONS="-Dghidra.cacerts=/path/to/cacerts"`）。

`list_programs` は、接続の状態（`shared_project`：サーバー、リポジトリ、接続できているか）と、各ファイルが版管理下にあるか、チェックアウトされているかを返します。

## 版の操作

```python
db.shared.status()                       # versioned、checked_out、version、latest_version、can_checkout など
db.shared.checkout()                     # 編集を保存するにはチェックアウトが必要
db.function("FUN_00401040").rename("create_main_window")
db.save()
db.shared.checkin("name the window setup")   # 新しい版になる。チェックアウトは維持する
```

| メソッド | 効果 |
| --- | --- |
| `status()` | 開いているプログラムの版管理の状態 |
| `add(comment)` | 個人のプログラムを版1として版管理に追加する |
| `checkout(exclusive=False)` | チェックアウトする。`exclusive=True` にすると、ほかの人はチェックアウトできない |
| `checkin(comment, keep_checked_out=True)` | 保存済みのプログラムを新しい版として登録する |
| `update()` | サーバー上の最新の版に追従する |
| `undo_checkout(keep=False)` | チェックアウトとその変更を破棄する。`keep=True` なら変更を `<名前>.keep` として残す |

注意点は次のとおりです。

- **チェックインの前に保存する。** `checkin` は未保存の変更があると拒否し、`db.save()` を案内します。
- **マージはできない。** 自分がチェックアウトした後にほかの人がチェックインしていると、チェックインと更新は `MERGE_REQUIRED` を返します。マージは人がGhidra GUIで行います。排他チェックアウトなら、この状況を避けられます。
- **プログラムのオブジェクトが変わる。** `add`、`checkout`、`undo_checkout` と一部の更新は、プログラムを開き直します。`program`、`currentProgram`、`flat` は新しいものに差し替わります。それ以前に取得したモデルやGhidraのオブジェクトは、取得し直してください。
- **チェックアウトしていないプログラムは読み取り専用の表示である。** そこで行った編集は保存できず、チェックアウトにも引き継げません。
- **サーバーに接続できなくなった場合**、呼び出しは `NOT_CONNECTED` を返します。入力を求めたり、止まったままになったりはしません。

[GUIのバックエンド](gui-live.ja.md)では、版の操作はGUIの前にいる人が行うので、`db.shared` は提供しません。

## 検証した範囲

ループバックで起動した実際のGhidra Server 12.2で、次を確認しました。追加、チェックアウト、編集と保存、チェックイン（版と履歴）、ほかのクライアントのチェックイン後の更新、マージが必要な場合の拒否、排他チェックアウト、変更を残す場合と残さない場合のチェックアウト取り消し、実行中のサーバー停止です。別プロセスの2つ目のクライアント、非常に大きなプログラム、版操作の取り消しは未検証です。
