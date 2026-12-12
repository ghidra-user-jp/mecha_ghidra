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
- `add`、`checkout`、`checkin`、`update` の完了後に中止や再オープンの失敗があっても、確定した操作は `changes` と操作履歴に残ります。再試行する前に履歴と `db.shared.status()` を確認してください。
- Ghidra 側でほかの処理がプログラムを保持していると、`add` や `checkin(..., keep_checked_out=False)` の後もチェックアウトが残ることがあります。戻り値の `checked_out` を確認してください。チェックインの履歴には、作成した版とチェックアウトの維持指定、実際の状態を記録します。`undo_checkout()` が `FILE_IN_USE` で失敗したときも、未保存の編集が残っている場合があります。
- `undo_checkout()` でプログラムの解放が始まる前に取り消すと、チェックアウトとローカルの編集が残ります。解放開始後は取り消しても変更が失われることがあります。`changes` の `undo_checkout` や `discard`、`db.shared.status()` を確認してください。
- `undo_checkout(keep=True)` の `kept` には、今回作成された退避先を特定できた場合にパスが入ります。同名の退避先があると、Ghidra は `.keep.1` などの連番を付けます。退避先を特定できない場合は `note` を返します。
- 読み取り専用のコピーは取得した版に固定されます。最新の版が進んだ場合は `can_update` を確認してください。再取得に失敗して `REOPEN_FAILED` が返った場合は `open_program` で開き直してください。
- 再取得の途中で同じパスが別のファイルに切り替わると、`PROGRAM_CHANGED` で処理を止め、元のセッションを閉じます。`changes` と共有プロジェクトの履歴で、既に確定した操作を確認してください。対象を確認してから `open_program` で開き直してください。
- **マージはできない。** 自分がチェックアウトした後にほかの人がチェックインしていると、チェックインと更新は `MERGE_REQUIRED` を返します。マージは人がGhidra GUIで行います。排他チェックアウトなら、この状況を避けられます。
- **プログラムのオブジェクトが変わる。** `add`、`checkout`、`undo_checkout` と一部の更新は、プログラムを開き直します。`program`、`currentProgram`、`flat` は新しいものに差し替わります。それ以前に取得したモデルやGhidraのオブジェクトは、取得し直してください。
- **チェックアウトしていないプログラムは読み取り専用の表示である。** そこで行った編集は保存できず、チェックアウトにも引き継げません。
- **サーバーに接続できなくなった場合**、呼び出しは `NOT_CONNECTED` を返します。入力を求めたり、止まったままになったりはしません。

[GUIのバックエンド](gui-live.ja.md)では、版の操作はGUIの前にいる人が行うので、`db.shared` は提供しません。

## 検証した範囲

ループバックで起動した Ghidra Server 12.2 で、追加、チェックアウト、編集と保存、チェックイン（版と履歴）、ほかのクライアントのチェックイン後の更新、マージが必要な場合の拒否、排他チェックアウト、実行中のサーバー停止を確認しました。`undo_checkout()` は変更を残す場合と残さない場合に加え、プログラムの解放前と解放後に中止した場合も確認しました。別プロセスの2つ目のクライアントと、非常に大きなプログラムは未検証です。
