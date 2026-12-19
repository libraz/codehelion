# レポートの読み方

## 1 つのグループ

![テキストレポートの 1 グループ](../images/report-anatomy-ja.svg)

見出しの先頭に来るのは順位づけの値です。一覧はこの値の順に並んでいるので、並び順をそのまま縦に読めます。`◆` はそのグループの基準になっている出現箇所、つまり最初に開くべき 1 件を指します。見出しの末尾にある識別子は `codehelion explain` が受け付ける最短の prefix なので、一覧からそのままグループを開けます。表示される prefix は、そのレポートの中で一意になるまで長くなります。

見出しには `cabfd679 [narrower cut of baf4e127]` のように、別のグループを名指しする注記が付くことがあります。これは、より長い重複の短い切り口にあたる重複です。何も隠さないために報告しますが、順序の中に自分の位置は持ちません。

最大のメンバーが最小のメンバーの 3 倍を超える大きさのとき、見出しに `[uneven sizes: 49-495 tokens]` が付きます。見出しの `tokens` の値は各メンバーの全体の大きさから数えるので、このエントリでは、長い表のように 1 つのメンバーだけが持つコードもその値に含まれます。JSON レポートも同じように読みます。メンバーが共有しているのは最大でも `priority.inputs.smallest_member_tokens` までで、`members[].tokens` の合計は重複の量ではありません。

## 合計欄が述べること

```text
1,539 groups (type-1 78, type-2 199, type-3 1262) · 352 suppressed · sorted by priority
supplemental: 493 siblings (--show-siblings; 60 dropped by search ceilings), 1,000 near misses (--show-near-misses; 5,624 dropped by the retention cap)
552 files, 199,199 lines, 1,040,264 tokens · run 6 (209 file(s) changed; replay: codehelion report --run 6)
```

1 行目はレポートそのものです。グループが何件で、どの型が何件で、抑制ルールで何件隠したかを示します。2 行目は、実行が見つけたものの一覧には昇格させなかったもの、つまり sibling と near miss です。どの上限が何件落としたかを別々に数えるので、どの上限を動かすべきかが読み取れます。3 行目は何を読んだかと、それを再現する run id です。

## seam

[seam](seam-tracking.md) とは、同じ意味論が複数の場所に実装されているパスの集合です。計測済みの seam があるとき、レポートはそれが何を要したかを述べます。

```text
seams: frontend-c-cpp 12 asymmetric changes, 7 breaches (last 6e014d86), 1,553 findings
       readme-en-ja 1 asymmetric change, 1 breach (last 634aa5c9)
       artifact-fixture-scripts 3 asymmetric changes, 1 breach (last 6f5d63c3)
since seam run 2: frontend-c-cpp +1,553 findings
```

非対称変更と breach は `codehelion seam` が計測した値であり、ここで測り直したものではなく読み戻したものです。レポートはコミットを 1 件も開きません。`findings` はもう一方の側の値で、seam の内側に位置する重複の finding の件数です。数える対象は、その seam run を記録した時点で同じツリーについて最も新しく完了していたスキャンです。件数はそのスキャンのすべての partition にわたって数えます。背後にスキャンの無い seam は finding の件数を持ちません。レポートが示す seam のブロックは、その実行に対応づけられたものなので、過去の実行を再生しても、それより後に取った計測が現れることはありません。非対称変更が 0 件の seam でも finding の件数は表示されます。

`since` の行は動いたものだけを名指しします。2 回の評価が同じ値であれば `since` の行そのものが出ません。差分を出すのは、同じ設定ダイジェストの下にある前回の実行が同じ seam を持っていた場合だけです。その後に台帳へ書き加えられた seam には前の世代が無く、何も無いものから引けば、台帳が伸びたことをコードが動いたこととして報告してしまいます。また、どちらかの世代のスキャンがもう分からない場合や、2 つのスキャンでモード・build variant・`min-clone-tokens` のいずれかが異なる場合、finding の差分は出しません。差分には、同じ設定ダイジェストに加えて同じ最初のコミットも要ります。スキャンが変わったことを動きとして報告してしまうためです。その間にメンバーが変わった seam も別の seam として扱い、新しく書き加えた seam と同じ理由で差分を出しません。

件数 0 は、その不在こそが答えである箇所にだけ `no breaches`、`no asymmetric changes` と語で書きます。何度も跨がれながら一度も breach していない seam は、跨ぐたびに修正を要する seam と区別するために台帳がある、まさにその事例だからです。

この区画が出るのは、そのツリーについて `codehelion seam` の実行が記録されているときだけです。区画の無いレポートは、seam に費用が掛かっていない台帳ではなく、誰も評価していない台帳です。`codehelion scan` の全モードと `codehelion report` の text と JSON に入り、どちらの場合も SARIF には入りません。SARIF は finding のための形式であり、seam の要約は finding ではないからです。

## 注記と警告

実行を限定する情報はレポートではなく標準エラー出力に回ります。これにより標準出力はパイプに流せる状態を保ちます。

```text
⚠ warning: candidate search was truncated by crowded bucket, overshared postings, overshared values; duplication the tree contains may be missing from this report
```

探索の上限に達した実行はその旨を述べ、どの上限が発火したかを名指しします。部分的な答えを完全な答えとして提示することはありません。

## より詳しく: `-v`

`-v` は各グループの順位づけの根拠を追加します。実行中のモードでは測れなかった類似度の次元も含みます。

```text
 #1  0.56  type-1 ×2      109 tokens  64f5bc34
     within one directory, identifiers 1.00
     confidence 0.73, maintenance risk 0.37, refactoring difficulty 0.12 (2 instances, 109-109 tokens, 109 repeated, 1.00 similarity, 2 file(s))
     similarity: composite 1.00 (lexical 1.00, structural 1.00, control-flow 1.00, type n/a, api 1.00); cohesion 1.00; confidence high [structural-verify-v1]
     content entropy: 4.82 bits
     body evidence: loop yes, recognised allocation no, at least 4 call site(s)
     ├─ ◆ corpus/synthetic/rust/seed.rs:30-49   values_equal  [finding 091306f3]
     └─   corpus/synthetic/rust/type1.rs:35-54  values_equal  [finding 3ba37a4c]
```

- **similarity** は lexical / structural / control-flow / type / API の次元ごとに報告し、そこから導いた composite を添えます。そのモードで測れなかった次元は `n/a` であり、代わりの数値を置くことはありません。
- **confidence・maintenance risk・refactoring difficulty** は独立した 3 つの指標で、そのあとに導出の根拠となった事実が続きます。設定できるのは 3 つをどう重み付けするかだけで、重複が何を要求するかはコード側の性質です。
- **content entropy** は、本物のルーチンと、同じ数トークンの退化した繰り返しとを分けます。
- **body evidence** は本体に何が観測されたかで、boilerplate の分類はここから議論されます。
- **`[finding <id>]`** は各出現箇所自身の安定 ID で、グループの ID とは別のものです。

## 実行そのものの記録: `-vv`

`-vv` は候補パイプラインを段階ごとに、各段階が何をなぜ落としたかとともに追加します。

```text
candidate pipeline:
  structural files        396
  units                   10764
  indexed fragments       52997  (dropped: overshared values 8, overshared postings 4421)
  exact seed pairs        389113
  near-match pairs        5286  (dropped: too few shingles 6883, crowded bucket 1, length ratio 11473, estimated jaccard 114710)
  near-match near misses  1000  (dropped: retention cap 5199)
  sibling entries         518  (dropped: sibling candidate budget 7165, sibling per group cap 167)
  control-flow pairs      14481  (dropped: skeleton too small 9132, length ratio 2770)
  unit pairs              144581  (dropped: nested 1217, divergent shapes 54171, below min clone tokens 33)
  verified pairs          4881  (dropped: no group holds both 599, a group says it already 28)
  components              653
  grouped units           10635  (dropped: left alone 129)
```

スキャンの報告が期待より少ないときに見るのがこの表です。件数が崩れる段階が、引き上げるべき上限を名指しします。`-vv` は識別子も prefix ではなく完全な形で表示します。

## 並べ替え

レポートは既定で合成された priority 順に並びます。priority は複数の指標を重み付けして束ねた値なので、目の前の作業がそのうちのひとつの指標そのものである場合は、その軸で直接並べ替えられます。

```sh
codehelion scan --sort duplicated-tokens    # 繰り返されているトークン量が多い順
codehelion scan --sort instances            # 複製された箇所が多い順
codehelion scan --mode structural --sort identifier-jaccard # 識別子の一致度が高い順
```

保守性を目的とする場合は、`--sort identifier-jaccard` に下限を付けるのが当たりを引きやすい方法です。識別子がまだ一致している複製は、まだ誰も分岐させていない複製であり、共通関数ひとつで置き換えられる余地が残っています。

```sh
codehelion scan --mode structural --sort identifier-jaccard --min-identifier-jaccard 0.7
```

この下限は同じ検出結果に対する見え方の指定です。テキスト表示の対象を決めるだけで、集計値・エクスポート・記録内容のいずれも変えません。識別子の一致度はユニット全体に対して測るため、fragment を報告する実行では比較する値がなく、その分を「表示しなかった件数」として明示します。

## 記録済みの実行を再生する

`codehelion report` は、保存された内容から記録済みの実行を再描画します。抑制は、現在のポリシーではなく、その実行が適用したとおりに表示されます。元のスキャンの baseline の状態は再生されません。再生では、baseline が隠したグループは記録されたとおり隠れたままですが、baseline の状態は再現せず、新規や拡大の印も付けません。その旨は注記で述べます。

## どれだけ表示するか

省略した場合、text レポートはグループ 10 件と各グループの出現箇所 5 件までを列挙し、いくつ省いたかを述べます。`--limit <n>` が変えるのはグループ数だけで、両方の上限を外すのは `--limit 0` です。`--quiet` は見出し・seam の区画・要約・実行の注記を省き、グループだけを出力します。別のスキーマバージョンが書いたデータベースを知らせる注記は運用上必要なため、`--quiet` でも stderr に残ります。

`--show-suppressed`、`--show-siblings`、`--show-near-misses` は text の一覧を展開します。変えるのはテキストの可視性だけで、JSON と SARIF にはフラグに関係なくこれらのデータが含まれます。

## グリフと色

`--decoration ascii` は同じ一覧を ASCII の範囲だけで描き、`--decoration none` はツリーそのものを落とします。後者は人ではなく別のプログラムが読む場合のための形です。色と違って出力先には従いません。ファイルに書き出したレポートも端末と同じツリーを保ちます。エスケープシーケンスと違い、罫線素片はファイルの中でも読めるからです。`auto` は Windows を除いて罫線素片を使います。Windows のコンソールはアクティブなコードページ次第で描画が変わるためです。

`--color <auto|always|never>` は端末判定を上書きし、`NO_COLOR` にも従います。

## 他の形式

```sh
codehelion scan --format json --output report.json
codehelion scan --format sarif --output report.sarif   # SARIF 2.1.0 ログ
```

JSON はバージョン付きスキーマを持ち、SARIF は静的解析結果の受け手向けです。どちらも記録済みの実行からのエクスポートで、`codehelion report` が描くのも同じものです。そのため、あとからスキャンし直さずに別形式のレポートを作れます。
