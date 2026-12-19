//! Tests that read the shipped documents and assert the wording they carry.
//!
//! They are kept together because they share one failure mode: an assertion
//! looks for a fixed substring, so re-wrapping an English paragraph in
//! `docs/` splits that substring across a line break and the test fails on a
//! sentence nobody meant to change. When that happens, this file is the one
//! place to look.
//!
//! The `include_str!` paths are relative to this file, so they carry one more
//! `..` than a document reference written in a top-level test would.

#[test]
fn command_line_documents_state_the_operations_flags_and_exit_statuses() {
    for document in [
        include_str!("../../../../docs/en/cli.md"),
        include_str!("../../../../docs/ja/cli.md"),
    ] {
        for snippet in [
            "codehelion report --run 1",
            "codehelion explain <ID> --format json",
            "codehelion baseline create",
            "codehelion config show",
            "codehelion artifact report --analysis 1",
            "codehelion artifact calibration --source-run 1",
            "--debug-file companion",
            "--jobs <n>",
            "--db <path>",
            "--baseline <file>",
            "--config <file>",
            "--no-ignore",
            "--show-suppressed",
            "--include-trivial",
            "--fail-on-findings",
            "--compare-build-variants",
            "--compare-languages",
            "`3`:",
        ] {
            assert!(
                document.contains(snippet),
                "the command-line document is missing {snippet}"
            );
        }
    }
}

/// How the artifact document names one format in prose, in English and
/// Japanese.
///
/// Matched exhaustively: a format added to the enum stops this compiling until
/// it says how a reader is told about it, which is what stops a format
/// shipping that the documents never mention.
const fn document_names(format: codehelion_artifact::ArtifactFormat) -> [&'static str; 2] {
    use codehelion_artifact::ArtifactFormat;
    match format {
        ArtifactFormat::Wasm => ["WASM", "WASM"],
        ArtifactFormat::Elf => ["ELF", "ELF"],
        ArtifactFormat::MachO => ["Mach-O", "Mach-O"],
        ArtifactFormat::PeCoff => ["PE/COFF", "PE/COFF"],
        ArtifactFormat::Archive => ["static archives", "静的アーカイブ"],
    }
}

/// The formats a capability holds for, as each artifact document lists them.
fn named_formats(
    holds: impl Fn(&codehelion_artifact::ArtifactCapabilities) -> bool,
) -> [String; 2] {
    let mut listed: [Vec<&str>; 2] = [Vec::new(), Vec::new()];
    for row in &codehelion_artifact::FORMAT_SUPPORT {
        if !holds(&row.capabilities) {
            continue;
        }
        for (language, name) in document_names(row.format).into_iter().enumerate() {
            listed[language].push(name);
        }
    }
    [english_list(&listed[0]), listed[1].join("、")]
}

/// Names joined the way English prose joins them.
fn english_list(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [only] => (*only).to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Both artifact documents name every format this build reads, and name the
/// right ones as supplying each derived quantity.
///
/// The lists are written out of the support definitions rather than copied
/// from them: a format added there, or a capability moved between formats,
/// fails here until the documents say the same thing. What stays prose is the
/// sentence around the lists.
#[test]
fn artifact_documents_name_every_format_and_what_each_one_supplies() {
    let documents = [
        include_str!("../../../../docs/en/artifact-analysis.md"),
        include_str!("../../../../docs/ja/artifact-analysis.md"),
    ];
    let languages = ["English", "Japanese"];
    for row in &codehelion_artifact::FORMAT_SUPPORT {
        for (language, name) in document_names(row.format).into_iter().enumerate() {
            assert!(
                documents[language].contains(name),
                "the {} artifact document does not name {name}",
                languages[language]
            );
        }
    }
    for (what, listed) in [
        (
            "a call graph",
            named_formats(|capabilities| capabilities.call_graph),
        ),
        (
            "independently sized data regions",
            named_formats(|capabilities| capabilities.independent_data_segments),
        ),
    ] {
        for (language, list) in listed.into_iter().enumerate() {
            assert!(
                documents[language].contains(&list),
                "the {} artifact document does not name {list:?} as the formats supplying {what}",
                languages[language]
            );
        }
    }
}

#[test]
fn artifact_documents_state_canonical_build_variant_json_identities() {
    for document in [
        include_str!("../../../../docs/en/artifact-analysis.md"),
        include_str!("../../../../docs/ja/artifact-analysis.md"),
    ] {
        assert!(document.contains("--build-variant manifest.json"));
    }
    assert!(
        include_str!("../../../../docs/en/artifact-analysis.md")
            .contains("whitespace and object-member ordering")
    );
    assert!(
        include_str!("../../../../docs/ja/artifact-analysis.md")
            .contains("空白や object member の順序")
    );
}

/// Compression is explained as a mechanism, never as a measured ratio.
///
/// The size a compressor charges for a second copy of a byte sequence is
/// nearly nothing, which is exactly the redundancy deduplication removes. A
/// figure written by hand would be right for one build and wrong for the next,
/// and nothing here re-derives it, so both limitation documents say why rather
/// than how much.
#[test]
fn limitation_documents_explain_compressed_size_without_quoting_a_measured_ratio() {
    let english = include_str!("../../../../docs/en/limitations.md");
    for snippet in [
        "Compressed size moves less than uncompressed size does",
        "repeated byte sequence is the first thing a compressor folds away",
        "If your size budget is a compressed number, deduplication",
        "Measure both before and after your own refactor",
    ] {
        assert!(
            english.contains(snippet),
            "English limitation document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/limitations.md");
    for snippet in [
        "圧縮後のサイズは、非圧縮のサイズほどには動きません",
        "圧縮器が真っ先に畳むもの",
        "サイズの上限が圧縮後の値であるプロジェクトにとって、重複の解消はそのための手段ではありません",
        "自分のリファクタの前後で両方を測ってください",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese limitation document is missing {snippet}"
        );
    }
}

/// The compressed-size and name-stem surfaces are documented where they are used.
#[test]
fn documents_state_the_compressed_size_and_name_stem_surfaces() {
    for (language, artifact, cli, limitations, not_divided) in [
        (
            "English",
            include_str!("../../../../docs/en/artifact-analysis.md"),
            include_str!("../../../../docs/en/cli.md"),
            include_str!("../../../../docs/en/limitations.md"),
            "Compressed size is not divided among symbols, stems, owners or duplicate groups",
        ),
        (
            "Japanese",
            include_str!("../../../../docs/ja/artifact-analysis.md"),
            include_str!("../../../../docs/ja/cli.md"),
            include_str!("../../../../docs/ja/limitations.md"),
            "圧縮後サイズはシンボル・stem・owner・重複グループには割り付けない",
        ),
    ] {
        for snippet in ["--compressed gzip", "name stems emitted as several bodies"] {
            assert!(
                artifact.contains(snippet),
                "{language} artifact document is missing {snippet}"
            );
        }
        assert!(
            cli.contains("--compressed"),
            "{language} command-line document does not name --compressed"
        );
        assert!(
            limitations.contains(not_divided),
            "{language} limitation document does not say compressed size is not divided"
        );
    }
}

/// The name columns, the replaced line and the short-name rule are documented with the report.
#[test]
fn documents_state_report_names_replaced_lines_and_short_names() {
    for (language, document, written, in_full) in [
        (
            "English",
            include_str!("../../../../docs/en/artifact-analysis.md"),
            "is written `<…>`",
            "prints names in full",
        ),
        (
            "Japanese",
            include_str!("../../../../docs/ja/artifact-analysis.md"),
            "は `<…>` と書きます",
            "名前を省略せずに出力し",
        ),
    ] {
        for snippet in [
            "replaced <name> <before> -> <after> <net> bytes",
            "counterpart_fingerprint",
            "duplicate group changes:",
            "<unnamed>",
            "--verbose",
            written,
            in_full,
        ] {
            assert!(
                document.contains(snippet),
                "{language} artifact document is missing {snippet}"
            );
        }
    }
}

/// A baseline is for CI; following your own progress needs no baseline.
#[test]
fn baseline_documents_tell_the_two_uses_apart() {
    let english = include_str!("../../../../docs/en/baselines.md");
    for snippet in [
        "A baseline is for freezing a threshold and defending it in CI",
        "own progress through a refactor does not need one",
        "nothing has to be created, kept in step, or committed",
    ] {
        assert!(
            english.contains(snippet),
            "English baseline document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/baselines.md");
    for snippet in [
        "baseline は閾値を凍結して CI で守るためのもの",
        "リファクタの進み具合を自分で追うだけなら baseline は要りません",
        "コミットするものもありません",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese baseline document is missing {snippet}"
        );
    }
}

/// How to read a similarity breakdown, stated as a reading and not a rule.
///
/// The tool reports what the occurrences have in common; deciding that two of
/// them collapse into one function is outside what it claims to know, so the
/// paragraph has to say so in as many words.
#[test]
fn workflow_documents_read_a_similarity_breakdown_without_claiming_to_decide_it() {
    let english = include_str!("../../../../docs/en/refactoring-workflow.md");
    for snippet in [
        "A group whose structure and control flow agree exactly",
        "function taking an argument for whatever differs",
        "of reading the numbers, not a rule the tool applies",
    ] {
        assert!(
            english.contains(snippet),
            "English workflow document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/refactoring-workflow.md");
    for snippet in [
        "構造と制御フローが完全に一致していて識別子だけが一致しない",
        "違う部分を引数に取る 1 つの関数に畳めます",
        "数値の読み方であって、ツールが適用する規則ではありません",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese workflow document is missing {snippet}"
        );
    }
}

/// A build-variant manifest is written, not found.
///
/// The word names two things — the file describing how an artifact was built,
/// and the digest qualifying how sources were read — and a reader who takes
/// them for one thing goes looking for a source digest to copy into the file.
/// There is none, so both artifact documents say so and show the file being
/// written.
#[test]
fn artifact_documents_say_a_build_variant_manifest_is_written_rather_than_found() {
    let english = include_str!("../../../../docs/en/artifact-analysis.md");
    for snippet in [
        "takes a file you write, not one to go looking for",
        "echo '{\"profile\":\"release\",\"target\":\"wasm32\",\"toolchain\":\"emcc-5.0.2\"}' > build-variant.json",
        "no source digest to find and copy into the manifest",
    ] {
        assert!(
            english.contains(snippet),
            "English artifact document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/artifact-analysis.md");
    for snippet in [
        "自分で書くファイルで、どこかにある既存のファイルを探すものではありません",
        "echo '{\"profile\":\"release\",\"target\":\"wasm32\",\"toolchain\":\"emcc-5.0.2\"}' > build-variant.json",
        "manifest に書き写すべき source 側の digest は存在しません",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese artifact document is missing {snippet}"
        );
    }
}

#[test]
fn command_line_documents_limit_jobs_to_frontend_parallelism() {
    assert!(
        include_str!("../../../../docs/en/cli.md")
            .contains("clone grouping and report rendering remain serial")
    );
    assert!(
        include_str!("../../../../docs/ja/cli.md")
            .contains("clone grouping と report rendering は serial")
    );
}

#[test]
fn japanese_mode_document_explains_the_fast_mode_comment_and_whitespace_normalization() {
    assert!(
        include_str!("../../../../docs/ja/analysis-modes.md").contains("コメントと空白を除く"),
        "the Japanese analysis-mode document must retain Fast-mode normalization semantics"
    );
}

#[test]
fn workflow_documents_state_the_rescan_after_refactor_loop() {
    let english = include_str!("../../../../docs/en/refactoring-workflow.md");
    for snippet in [
        "Rescanning after a refactor",
        "replacement you missed",
        "finishes in seconds",
        "codehelion artifact analyze path/to/binary",
    ] {
        assert!(
            english.contains(snippet),
            "English workflow document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/refactoring-workflow.md");
    for snippet in [
        "リファクタ直後の再スキャン",
        "その呼び出し元は置換漏れです",
        "数秒で終わる",
        "codehelion artifact analyze path/to/binary",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese workflow document is missing {snippet}"
        );
    }
}

/// The relationship between exact and normalized duplication is stated as an
/// order of magnitude, never as a measured byte count: nothing re-derives a
/// figure written by hand, so one would drift the moment a build changed.
#[test]
fn limitation_documents_scale_identical_code_folding_without_a_measured_byte_count() {
    let english = include_str!("../../../../docs/en/limitations.md");
    assert!(english.contains("thousands of times larger"));
    assert!(english.contains("exact and the normalized figure"));

    let japanese = include_str!("../../../../docs/ja/limitations.md");
    assert!(japanese.contains("その数千倍あります"));
    assert!(japanese.contains("exact と normalized の値"));
}

#[test]
fn limitation_documents_explain_artifact_folding_and_size_relevance() {
    let english = include_str!("../../../../docs/en/limitations.md");
    let japanese = include_str!("../../../../docs/ja/limitations.md");
    assert!(english.contains("Identical code folding"));
    assert!(english.contains("Type-1 copies"));
    assert!(english.contains("Type-2 and Type-3 copies"));
    assert!(japanese.contains("identical code folding"));
    assert!(japanese.contains("Type-1"));
    assert!(japanese.contains("Type-2 / Type-3"));
}

/// The channel's own blind spot is documented, and the counts it produces are
/// left to the run that produces them: a figure written here has nothing that
/// re-derives it, and the summary now names both numbers per run.
#[test]
fn limitation_documents_name_the_shape_of_code_signature_siblings_cannot_help() {
    let english = include_str!("../../../../docs/en/limitations.md");
    for snippet in [
        "A layer built on one signature gets nothing from that channel",
        "dispatch or callback table",
        "limits.signature-sibling-max-units-per-signature",
        "how far the widest one reached",
    ] {
        assert!(
            english.contains(snippet),
            "English limitation document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/limitations.md");
    for snippet in [
        "1 つのシグネチャで駆動する層に、このチャネルは何も与えません",
        "callback table",
        "limits.signature-sibling-max-units-per-signature",
        "いちばん広く共有されていたもの",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese limitation document is missing {snippet}"
        );
    }
}

#[test]
fn limitation_documents_describe_opt_in_sibling_evidence_limits() {
    let english = include_str!("../../../../docs/en/limitations.md");
    for snippet in [
        "--siblings-by-signature",
        "off by default",
        "low-confidence sibling",
        "normalized signature",
        "same directory",
        "sibling-search ceiling",
        "mirror-consistency checker",
    ] {
        assert!(
            english.contains(snippet),
            "English limitation document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/limitations.md");
    for snippet in [
        "--siblings-by-signature",
        "既定では無効",
        "正規化済みシグネチャ",
        "低信頼度の sibling",
        "別ディレクトリ",
        "探索の上限",
        "ミラー整合性検査ツールではありません",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese limitation document is missing {snippet}"
        );
    }
}

/// The documents that carry a default or a lifecycle rule each state it.
///
/// Split by subject rather than gathered into one document, because that is
/// where a reader looking for the rule arrives: the configuration document owns
/// the suppression defaults and the database's lifecycle, the trust document
/// owns what enforces the execution ban, and the architecture document owns the
/// conformance cases. The README keeps only the registry badge.
#[test]
fn documents_state_current_defaults_and_database_lifecycle() {
    for configuration in [
        include_str!("../../../../docs/en/configuration.md"),
        include_str!("../../../../docs/ja/configuration.md"),
    ] {
        for snippet in ["auto-generated", "autogenerated", ".codehelion/"] {
            assert!(
                configuration.contains(snippet),
                "a configuration document is missing {snippet}"
            );
        }
    }
    for trust in [
        include_str!("../../../../docs/en/security.md"),
        include_str!("../../../../docs/ja/security.md"),
    ] {
        assert!(
            trust.contains("clippy.toml"),
            "a trust document is missing clippy.toml"
        );
    }
    for architecture in [
        include_str!("../../../../docs/en/architecture.md"),
        include_str!("../../../../docs/ja/architecture.md"),
    ] {
        assert!(
            architecture.contains("codehelion-helper-conformance/"),
            "an architecture document is missing the conformance cases"
        );
    }
    for readme in [
        include_str!("../../../../README.md"),
        include_str!("../../../../README_ja.md"),
    ] {
        assert!(
            readme.contains("codehelion.svg"),
            "a README is missing the registry badge"
        );
    }
    assert!(
        include_str!("../../../../docs/en/configuration.md").contains("at least 8 characters"),
        "the English configuration document must state the clone-id prefix minimum"
    );
    assert!(
        include_str!("../../../../docs/ja/configuration.md").contains("8 文字以上"),
        "the Japanese configuration document must state the clone-id prefix minimum"
    );
}

#[test]
fn documents_state_the_toolchain_requirement_the_manifest_declares() {
    // Read from the manifest rather than written out again, so raising the
    // requirement cannot leave a document quoting the old one.
    let version = env!("CARGO_PKG_RUST_VERSION");

    for english in [
        include_str!("../../../../README.md"),
        include_str!("../../../../docs/en/getting-started.md"),
    ] {
        assert!(
            english.contains(&format!("Rust {version} or newer")),
            "an English document must state Rust {version} as the requirement"
        );
    }
    assert!(
        include_str!("../../../../README.md").contains(&format!("Rust-{version}%2B")),
        "English README badge must state Rust {version}"
    );

    for japanese in [
        include_str!("../../../../README_ja.md"),
        include_str!("../../../../docs/ja/getting-started.md"),
    ] {
        assert!(
            japanese.contains(&format!("Rust {version} 以降")),
            "a Japanese document must state Rust {version} as the requirement"
        );
    }
    assert!(
        include_str!("../../../../README_ja.md").contains(&format!("Rust-{version}%2B")),
        "Japanese README badge must state Rust {version}"
    );
}

/// The seam feature's four limitations are stated, in both languages, in the
/// words the implementation actually holds to.
///
/// Pinned rather than left to prose because the limitations are the part of
/// this feature nobody discovers by using it: an asymmetric change that was
/// the right change looks exactly like one that was not, and a reader who has
/// not been told that will read the first report as a defect list. If the
/// implementation stops being able to make one of these statements, this fails
/// until the document says so too.
#[test]
fn limitation_documents_state_what_seam_tracking_cannot_tell_apart() {
    let english = include_str!("../../../../docs/en/limitations.md");
    for snippet in [
        "A correct one-sided change cannot be told from a broken one.",
        "History does not survive a rename.",
        "Duplication inside a single file carries no time axis, because co-change is",
        "A repository without Conventional Commits prefixes reports no breaches, while",
    ] {
        assert!(
            english.contains(snippet),
            "English limitation document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/limitations.md");
    for snippet in [
        "片側だけを直した正しい変更と、壊れた変更とを区別できません。",
        "履歴はリネームをまたぎません。",
        "共変更はパス単位で測るため、同一ファイル内の重複には時間軸が付きません。",
        "Conventional Commits の prefix を持たないリポジトリでは breach が 1 件も出ませんが、非対称変更は変わらず検出できます。",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese limitation document is missing {snippet}"
        );
    }
}

/// Both seam-tracking pages state the ledger's shape, the three commands, and
/// why a candidate is promoted by hand.
#[test]
fn seam_tracking_documents_state_the_ledger_the_commands_and_manual_promotion() {
    for document in [
        include_str!("../../../../docs/en/seam-tracking.md"),
        include_str!("../../../../docs/ja/seam-tracking.md"),
    ] {
        for snippet in [
            "[[seam]]",
            "[seam-tracking]",
            "codehelion history",
            "codehelion seam --suggest",
            "codehelion guard --paths",
            "--deny-asymmetric",
            "fetch-depth: 0",
            "coupling(a, b)    = min(confidence(a\u{2192}b), confidence(b\u{2192}a))",
        ] {
            assert!(
                document.contains(snippet),
                "a seam-tracking document is missing {snippet}"
            );
        }
    }
}

/// The command-line documents name every seam-tracking subcommand and the
/// flags that change what one of them does.
#[test]
fn command_line_documents_state_the_history_seam_and_guard_surfaces() {
    for document in [
        include_str!("../../../../docs/en/cli.md"),
        include_str!("../../../../docs/ja/cli.md"),
    ] {
        for snippet in [
            "codehelion history",
            "codehelion seam",
            "codehelion guard",
            "--suggest",
            "--until <rev>",
            "--since <rev>",
            "--paths <p>",
            "--deny-asymmetric",
        ] {
            assert!(
                document.contains(snippet),
                "the command-line document is missing {snippet}"
            );
        }
    }
}

/// Both configuration documents state every `[seam-tracking]` key with the
/// default this build applies.
///
/// Read out of the built-in settings rather than copied from them: a default
/// changed in the code fails here until the document says the same number.
#[test]
fn configuration_documents_state_every_seam_setting_and_its_default() {
    let defaults = codehelion_seam::Settings::default();
    let documents = [
        include_str!("../../../../docs/en/configuration.md"),
        include_str!("../../../../docs/ja/configuration.md"),
    ];
    let expected = [
        ("breach-window", defaults.breach_window.to_string()),
        ("history-limit", defaults.history_limit.to_string()),
        ("max-commit-size", defaults.max_commit_size.to_string()),
        ("min-coupling", format!("{:.2}", defaults.min_coupling)),
        ("min-support", defaults.min_support.to_string()),
        ("suggest-depth", defaults.suggest_depth.to_string()),
    ];
    for document in documents {
        for (key, default) in &expected {
            assert!(
                document.contains(key),
                "a configuration document does not name {key}"
            );
            assert!(
                document.contains(&format!("{key} = {default}")),
                "a configuration document does not give {key} its default of {default}"
            );
        }
    }
}

/// Both report documents say when the seam block is absent, and what the
/// finding count beside a seam was counted from.
///
/// Pinned because both are read wrongly by default. An absent block looks like
/// a ledger that costs nothing rather than one nobody has evaluated, and a
/// finding count printed beside two history-derived numbers looks like a third
/// one, when it comes from a scan of the tree taken at the moment the seam run
/// was recorded.
#[test]
fn report_documents_state_when_the_seam_block_is_absent_and_what_it_counts() {
    let english = include_str!("../../../../docs/en/reading-a-report.md");
    for snippet in [
        "The block appears only when a `codehelion seam` run has been recorded for this",
        "A report with no block is a ledger nobody has evaluated, not a ledger whose",
        "taken from the newest completed scan of the same tree at the moment the seam run",
        "A seam with no scan behind it carries no finding counts.",
    ] {
        assert!(
            english.contains(snippet),
            "English report document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/reading-a-report.md");
    for snippet in [
        "この区画が出るのは、そのツリーについて `codehelion seam` の実行が記録されているときだけです。",
        "誰も評価していない台帳です",
        "その seam run を記録した時点で同じツリーについて最も新しく完了していたスキャンです",
        "背後にスキャンの無い seam は finding の件数を持ちません。",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese report document is missing {snippet}"
        );
    }
}

/// Both seam-tracking documents say which invocations become a recorded
/// generation and which do not, with the reason `--until` is among them.
///
/// The three exclusions have nothing in common on the surface, so a reader who
/// is told only that `seam` records will read a missing generation as a bug.
/// `--until` is the one nobody would guess: it is the flag the same page
/// recommends for comparing two generations, and it is excluded precisely
/// because a shortened range kept as the newest one would be read as movement
/// in the code.
#[test]
fn seam_tracking_documents_state_which_invocations_record_and_which_do_not() {
    let english = include_str!("../../../../docs/en/seam-tracking.md");
    for snippet in [
        "Three invocations record nothing, each for its own reason:",
        "`--until <rev>` reads a range somebody deliberately cut short. Kept as the",
        "newest generation, it would make the next comparison read the shorter question",
        "`--no-record` is the explicit opt-out.",
        "`history` and `guard` open no database at all.",
    ] {
        assert!(
            english.contains(snippet),
            "English seam-tracking document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/seam-tracking.md");
    for snippet in [
        "記録しない実行が 3 つあり、理由はそれぞれ別です。",
        "`--until <rev>` が読むのは、誰かが意図的に短く切った範囲です。",
        "「問いが短くなった」ことを「コードが動いた」こととして読んでしまいます",
        "`--no-record` は明示的な opt-out です。",
        "`history` と `guard` はデータベースを一切開きません。",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese seam-tracking document is missing {snippet}"
        );
    }
}

/// Both configuration documents say that a database an earlier build wrote is
/// not migrated, and what a run does instead.
///
/// The reader meets this as a second file appearing beside the first with no
/// history in it, which reads as data loss unless the document has already
/// said that the database holds derived state and that the old file was left
/// alone deliberately.
#[test]
fn configuration_documents_state_that_an_earlier_schema_database_is_not_migrated() {
    let english = include_str!("../../../../docs/en/configuration.md");
    for snippet in [
        "A database written under a different schema is never migrated.",
        "`audit-v<schema>.db` beside it, and says which file it used",
        "Nothing is lost that a fresh scan does not recreate.",
    ] {
        assert!(
            english.contains(snippet),
            "English configuration document is missing {snippet}"
        );
    }

    let japanese = include_str!("../../../../docs/ja/configuration.md");
    for snippet in [
        "別のスキーマで書かれたデータベースが移行されることはありません。",
        "隣の `audit-v<スキーマ>.db` へ記録して",
        "それで失われるものは、スキャンをやり直せば復元できないものではありません。",
    ] {
        assert!(
            japanese.contains(snippet),
            "Japanese configuration document is missing {snippet}"
        );
    }
}

/// One `path:start-end  symbol` line out of the README's sample report.
///
/// The symbol names the unit the occurrence sits in, which for a duplicated
/// statement run is not the code between `start` and `end`: the run is a
/// stretch inside a function, and the function is declared above it. So the
/// identifier is looked for in the file rather than in the range.
struct SampleOccurrence<'a> {
    path: &'a str,
    start: usize,
    end: usize,
    symbol: &'a str,
}

impl SampleOccurrence<'_> {
    const fn lines(&self) -> usize {
        self.end + 1 - self.start
    }
}

/// One group of the sample report: its heading and the occurrences under it.
struct SampleGroup<'a> {
    id: &'a str,
    clone_type: &'a str,
    occurrences: Vec<SampleOccurrence<'a>>,
}

/// The sample report a README shows, as the text between its fences.
///
/// Found by the header line the report itself prints rather than by the
/// section heading above it, so the English and Japanese READMEs are read the
/// same way even though only one of them has an English heading.
fn sample_report(readme: &str) -> &str {
    const FENCE: &str = "```text\ncodehelion scan";
    let opened = readme
        .find(FENCE)
        .expect("a README must show a sample scan report");
    let body = &readme[opened + "```text\n".len()..];
    let closed = body
        .find("\n```")
        .expect("the sample report must be fenced");
    &body[..closed]
}

/// The occurrence a line names, when it names one.
///
/// A line does when a whitespace-separated field spells `path:start-end`. The
/// summary and legend lines carry no such field, so they are skipped without
/// being named here — a legend that gets reworded stays out of this test's
/// way.
fn sample_occurrence(line: &str) -> Option<SampleOccurrence<'_>> {
    let mut fields = line.split_whitespace();
    loop {
        let field = fields.next()?;
        let Some((path, span)) = field.rsplit_once(':') else {
            continue;
        };
        let Some((start, end)) = span.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (start.parse(), end.parse()) else {
            continue;
        };
        return Some(SampleOccurrence {
            path,
            start,
            end,
            symbol: fields.next().unwrap_or_default(),
        });
    }
}

/// The groups a sample report shows, with the occurrences listed under each.
///
/// A heading opens a group and the occurrence lines beneath it belong to it,
/// which is the same nesting the report draws with its tree characters.
fn sample_groups(report: &str) -> Vec<SampleGroup<'_>> {
    let mut groups: Vec<SampleGroup<'_>> = Vec::new();
    for line in report.lines() {
        if line.trim_start().starts_with('#') {
            let fields: Vec<&str> = line.split_whitespace().collect();
            groups.push(SampleGroup {
                id: fields.last().copied().unwrap_or_default(),
                clone_type: fields.get(2).copied().unwrap_or_default(),
                occurrences: Vec::new(),
            });
        } else if let Some(occurrence) = sample_occurrence(line)
            && let Some(group) = groups.last_mut()
        {
            group.occurrences.push(occurrence);
        }
    }
    groups
}

/// One occurrence's lines, with whitespace collapsed.
///
/// Collapsed rather than compared byte for byte because that is the equality a
/// Type-1 clone claims: the same tokens, indented however each site indents
/// them.
fn occurrence_text(root: &std::path::Path, occurrence: &SampleOccurrence<'_>) -> Vec<String> {
    let file = root.join(occurrence.path);
    let source = std::fs::read_to_string(&file).unwrap_or_else(|error| {
        panic!(
            "a sample report names {}, which cannot be read: {error}. \
             Regenerate the block with `make readme-sample`",
            occurrence.path
        )
    });
    let lines: Vec<&str> = source.lines().collect();
    assert!(
        occurrence.start >= 1 && occurrence.end <= lines.len(),
        "a sample report names {}:{}-{}, but that file has {} lines. \
         Regenerate the block with `make readme-sample`",
        occurrence.path,
        occurrence.start,
        occurrence.end,
        lines.len()
    );
    assert!(
        occurrence.symbol.is_empty() || source.contains(occurrence.symbol),
        "a sample report names {} in {}, and that identifier is not written \
         anywhere in the file. Regenerate the block with `make readme-sample`",
        occurrence.symbol,
        occurrence.path
    );
    lines[occurrence.start - 1..occurrence.end]
        .iter()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// One sample report, checked against the tree it was produced from.
///
/// A Type-1 group carries the check that means something. Its occurrences are
/// the same tokens by definition, so reading both ranges out of the tree and
/// comparing them re-derives the finding without running a scan — a stale
/// range lands on unrelated code and the texts stop matching. Type-2 and
/// Type-3 groups are only checked for shape, because what they claim is a
/// similarity this test has no business recomputing.
fn check_sample(root: &std::path::Path, document: &str, named: &str) -> Vec<String> {
    let groups = sample_groups(sample_report(document));
    assert!(!groups.is_empty(), "the sample in {named} shows no group");

    for group in &groups {
        assert!(
            group.id.len() == 8 && group.id.chars().all(|it| it.is_ascii_hexdigit()),
            "the sample in {named} heads a group with {}, which is not a clone id",
            group.id
        );
        assert!(
            group.occurrences.len() >= 2,
            "the sample in {named} shows group {} with fewer than two occurrences, \
             which is not a clone group",
            group.id
        );

        let texts: Vec<Vec<String>> = group
            .occurrences
            .iter()
            .map(|occurrence| occurrence_text(root, occurrence))
            .collect();

        if group.clone_type != "type-1" {
            continue;
        }
        for (occurrence, text) in group.occurrences.iter().zip(&texts) {
            assert_eq!(
                text,
                &texts[0],
                "the sample in {named} calls group {} type-1, but {}:{}-{} does not \
                 hold the same code as {}:{}-{}. Regenerate the block with \
                 `make readme-sample`",
                group.id,
                occurrence.path,
                occurrence.start,
                occurrence.end,
                group.occurrences[0].path,
                group.occurrences[0].start,
                group.occurrences[0].end
            );
            assert_eq!(
                occurrence.lines(),
                group.occurrences[0].lines(),
                "the sample in {named} gives the occurrences of group {} different \
                 line counts",
                group.id
            );
        }
    }

    // The footer offers one of the groups above it to open, so a reader who
    // copies that line lands on a group the report actually showed.
    let opened = sample_report(document)
        .lines()
        .find_map(|line| line.split("codehelion explain ").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("the sample in {named} must offer a group to open"));
    assert!(
        groups.iter().any(|group| group.id == opened),
        "the sample in {named} offers {opened}, which is not one of the groups it shows"
    );

    groups.iter().map(|group| group.id.to_owned()).collect()
}

/// Every document showing a sample report still describes this tree.
///
/// Checked mechanically because the samples are self-scans, and a self-scan's
/// line references are invalidated by any edit above the lines they name —
/// including a refactor that changes no output at all. Refreshing them by hand
/// goes stale the same day, so this is what the reader is actually promised:
/// the groups shown are groups, and the occurrences named still hold the code
/// the sample claims they share.
///
/// Each English page is paired with its Japanese mirror, which has to show the
/// same run: a sample refreshed in one language and not the other is the
/// failure this catches that reading either page alone would not.
///
/// The summary counts are deliberately left unpinned: they move with every
/// commit, and asserting them would fail the suite on an axis that has nothing
/// to do with detection. `make readme-sample` regenerates the block when the
/// numbers are worth refreshing.
#[test]
fn sample_reports_describe_the_tree_they_were_run_against() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    for [(english, english_name), (japanese, japanese_name)] in [
        [
            (include_str!("../../../../README.md"), "README.md"),
            (include_str!("../../../../README_ja.md"), "README_ja.md"),
        ],
        [
            (
                include_str!("../../../../docs/en/getting-started.md"),
                "docs/en/getting-started.md",
            ),
            (
                include_str!("../../../../docs/ja/getting-started.md"),
                "docs/ja/getting-started.md",
            ),
        ],
    ] {
        assert_eq!(
            check_sample(&root, english, english_name),
            check_sample(&root, japanese, japanese_name),
            "{english_name} and {japanese_name} show one sample run, \
             so they must name the same groups"
        );
    }
}

/// The release archives the CLI build produces, as `<name>.<archive>` pairs.
///
/// Read out of the workflow rather than written here, because the point of the
/// check is that the install tables and the matrix cannot drift apart: adding a
/// target without offering it, or offering one the release never builds, both
/// fail until the documents say what is actually attached.
fn released_cli_archives() -> Vec<String> {
    let workflow = include_str!("../../../../.github/workflows/release.yml");
    let cli_job = workflow
        .split_once("\n  build-cli:")
        .expect("the release workflow must build the CLI")
        .1;
    let matrix = cli_job
        .split_once("\n    steps:")
        .expect("the CLI build job must have steps")
        .0;

    let mut archives = Vec::new();
    let mut target = None;
    for line in matrix.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix("- name: ") {
            target = Some(name.to_owned());
        } else if let Some(archive) = line.strip_prefix("archive: ")
            && let Some(name) = target.take()
        {
            archives.push(format!("codehelion-<version>-{name}.{archive}"));
        }
    }
    assert!(
        !archives.is_empty(),
        "no CLI release archive was read out of the workflow"
    );
    archives
}

/// The archives an install table names, in the order it lists them.
///
/// Read from the code spans, which is where an archive name is written; the
/// helper archives are named `codehelion-helpers-<version>-...` and so do not
/// answer to this.
fn offered_cli_archives(document: &str) -> Vec<String> {
    document
        .split('`')
        .filter(|span| span.starts_with("codehelion-<version>-"))
        .map(str::to_owned)
        .collect()
}

/// The documents that tell a reader how to install name exactly the archives
/// the release attaches.
///
/// A prebuilt binary is the route that needs no toolchain, so it is the one a
/// first-time reader should meet first. Both directions are checked against the
/// workflow: a target added without being offered leaves a reader building from
/// source for no reason, and a target dropped from the matrix leaves the table
/// pointing at a download that is not there. The second is the one that goes
/// unnoticed, because nothing else fails.
#[test]
fn install_documents_offer_exactly_the_released_binaries() {
    let released = released_cli_archives();
    for (named, document) in [
        ("README.md", include_str!("../../../../README.md")),
        ("README_ja.md", include_str!("../../../../README_ja.md")),
        (
            "docs/en/getting-started.md",
            include_str!("../../../../docs/en/getting-started.md"),
        ),
        (
            "docs/ja/getting-started.md",
            include_str!("../../../../docs/ja/getting-started.md"),
        ),
    ] {
        let offered = offered_cli_archives(document);
        for archive in &released {
            assert!(
                offered.contains(archive),
                "{named} does not offer {archive}, which the release attaches"
            );
        }
        for archive in &offered {
            assert!(
                released.contains(archive),
                "{named} offers {archive}, which the release does not build"
            );
        }
        assert!(
            document.contains("SHA256SUMS"),
            "{named} offers the archives without saying how to verify one"
        );
        assert!(
            document.find("releases").is_some_and(|prebuilt| document
                .find("cargo install codehelion")
                .is_some_and(|from_source| prebuilt < from_source)),
            "{named} must offer the prebuilt binaries before building from source"
        );
    }
}

/// The ordering figures reach the README, and the accuracy documents put them
/// before the aggregate.
///
/// Both halves are about the order a reader meets the numbers in, which is the
/// one thing about this measurement that is a decision rather than a result.
/// The aggregate is the figure for reading the whole report end to end, and a
/// reader who meets it first has been told the tool is half wrong before being
/// told that nothing false reaches the first ten findings. Neither number
/// moves; which one is read first does.
#[test]
fn accuracy_is_presented_ranking_first() {
    // Taken from the document the accuracy tests pin, so the README cannot
    // quote a figure that measurement has since moved.
    let english = include_str!("../../../../docs/en/accuracy.md");
    let priority = english
        .lines()
        .find(|line| line.starts_with("| priority |"))
        .expect("the English accuracy document must carry the ordering table");
    let cells: Vec<&str> = priority.split('|').map(str::trim).collect();
    let (at_ten, mean_average) = (cells[2], cells[4]);

    for (named, document) in [
        ("README.md", include_str!("../../../../README.md")),
        ("README_ja.md", include_str!("../../../../README_ja.md")),
    ] {
        for figure in [format!("p@10 {at_ten}"), format!("MAP {mean_average}")] {
            assert!(
                document.contains(&figure),
                "{named} must state {figure} rather than send a reader to the \
                 aggregate alone"
            );
        }
        assert!(
            document.contains("0.6154"),
            "{named} states the ranking figures, so it must state the aggregate too"
        );
    }

    for (named, document, ranking, aggregate) in [
        (
            "docs/en/accuracy.md",
            english,
            "## What the ordering is worth",
            "## Precision",
        ),
        (
            "docs/ja/accuracy.md",
            include_str!("../../../../docs/ja/accuracy.md"),
            "## 並べ方に何の価値があるか",
            "## 適合率",
        ),
    ] {
        let ranking = document
            .find(ranking)
            .unwrap_or_else(|| panic!("{named} is missing {ranking}"));
        let aggregate = document
            .find(aggregate)
            .unwrap_or_else(|| panic!("{named} is missing {aggregate}"));
        assert!(
            ranking < aggregate,
            "{named} must reach what the ordering is worth before the aggregate"
        );
    }
}

/// The continuous-integration pages state all three entry points, and state
/// the baseline gate as a gate on what a change added.
///
/// The distinction is the reason the page exists. A gate on a duplication
/// percentage is answered by raising the percentage, and it drifts on its own
/// as a tree grows; a baseline names the groups, so what fails is an addition.
/// A page that documented the flag without that would be documenting a
/// threshold gate with extra steps.
#[test]
fn continuous_integration_documents_state_all_three_gates() {
    for (named, document, ratio) in [
        (
            "docs/en/continuous-integration.md",
            include_str!("../../../../docs/en/continuous-integration.md"),
            "It is deliberately not a ratio.",
        ),
        (
            "docs/ja/continuous-integration.md",
            include_str!("../../../../docs/ja/continuous-integration.md"),
            "これは意図して比率ではありません。",
        ),
    ] {
        for snippet in [
            "--fail-on-findings",
            "--deny-asymmetric",
            "--format sarif",
            "github/codeql-action/upload-sarif",
            "partialFingerprints",
            "`3`",
            ratio,
        ] {
            assert!(document.contains(snippet), "{named} is missing {snippet}");
        }
    }

    for (named, document, page) in [
        (
            "README.md",
            include_str!("../../../../README.md"),
            "docs/en/continuous-integration.md",
        ),
        (
            "README_ja.md",
            include_str!("../../../../README_ja.md"),
            "docs/ja/continuous-integration.md",
        ),
        (
            "docs/en/cli.md",
            include_str!("../../../../docs/en/cli.md"),
            "continuous-integration.md",
        ),
        (
            "docs/ja/cli.md",
            include_str!("../../../../docs/ja/cli.md"),
            "continuous-integration.md",
        ),
    ] {
        assert!(document.contains(page), "{named} does not link to {page}");
    }
}

/// The pre-1.0 note a page carries when it documents an unsettled surface.
const PRE_1_0: [&str; 2] = ["> **Pre-1.0 surface.**", "> **1.0 前の面です。**"];

/// The pages documenting a surface the READMEs call unsettled, in both
/// languages.
fn unsettled_surface_documents() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            include_str!("../../../../docs/en/baselines.md"),
            include_str!("../../../../docs/ja/baselines.md"),
            "baselines",
        ),
        (
            include_str!("../../../../docs/en/seam-tracking.md"),
            include_str!("../../../../docs/ja/seam-tracking.md"),
            "seam tracking",
        ),
        (
            include_str!("../../../../docs/en/calibration.md"),
            include_str!("../../../../docs/ja/calibration.md"),
            "calibration",
        ),
        (
            include_str!("../../../../docs/en/continuous-integration.md"),
            include_str!("../../../../docs/ja/continuous-integration.md"),
            "continuous integration",
        ),
        (
            include_str!("../../../../docs/en/suppression.md"),
            include_str!("../../../../docs/ja/suppression.md"),
            "suppression",
        ),
        (
            include_str!("../../../../docs/en/analysis-modes.md"),
            include_str!("../../../../docs/ja/analysis-modes.md"),
            "semantic mode",
        ),
        (
            include_str!("../../../../docs/en/artifact-analysis.md"),
            include_str!("../../../../docs/ja/artifact-analysis.md"),
            "comparing two builds",
        ),
        (
            include_str!("../../../../docs/en/cli.md"),
            include_str!("../../../../docs/ja/cli.md"),
            "the history command",
        ),
    ]
}

/// The pages documenting what the READMEs call settled, in both languages.
fn settled_surface_documents() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            include_str!("../../../../docs/en/reading-a-report.md"),
            include_str!("../../../../docs/ja/reading-a-report.md"),
            "reading a report",
        ),
        (
            include_str!("../../../../docs/en/clone-types.md"),
            include_str!("../../../../docs/ja/clone-types.md"),
            "clone types",
        ),
        (
            include_str!("../../../../docs/en/grouping.md"),
            include_str!("../../../../docs/ja/grouping.md"),
            "grouping",
        ),
        (
            include_str!("../../../../docs/en/stable-ids.md"),
            include_str!("../../../../docs/ja/stable-ids.md"),
            "stable identifiers",
        ),
    ]
}

/// Every page documenting an unsettled surface says so itself, and no page
/// documenting a settled one does.
///
/// The note is what a reader arriving from a search engine sees; the README
/// paragraph is what a reader arriving at the repository sees. Neither is worth
/// much without the other, and the one that rots is the note, because a page
/// gets rewritten without anyone rereading the promise it sits under.
///
/// The settled half is checked for the same reason in reverse. A surface that
/// quietly picks up the note has been demoted without the README saying so,
/// which reads to anyone depending on it as a promise withdrawn in silence.
#[test]
fn pages_say_which_side_of_the_pre_1_0_line_they_document() {
    for (english, japanese, subject) in unsettled_surface_documents() {
        for (document, note) in [(english, PRE_1_0[0]), (japanese, PRE_1_0[1])] {
            assert!(
                document.contains(note),
                "the page documenting {subject} does not say it is a pre-1.0 surface"
            );
        }
    }
    for (english, japanese, subject) in settled_surface_documents() {
        for (document, note) in [(english, PRE_1_0[0]), (japanese, PRE_1_0[1])] {
            assert!(
                !document.contains(note),
                "the page documenting {subject} carries the pre-1.0 note, but the \
                 READMEs call it settled"
            );
        }
    }
}

/// Both introductions draw the line, in the same place, settled side first.
///
/// Read in order because that is the promise being made: what a reader can
/// build on comes before what they should not yet, and a paragraph that opens
/// with the caveats says something different from the one that opens with the
/// commitment.
#[test]
fn introductions_draw_the_line_between_settled_and_unsettled_surfaces() {
    // The paragraph itself, not the whole file. Every one of these names also
    // appears elsewhere on the page, so a search over the whole document would
    // pass on a surface that had been dropped from the promise.
    let mut listed = Vec::new();
    for (named, document, settled, unsettled) in [
        (
            "docs/en/introduction.md",
            include_str!("../../../../docs/en/introduction.md"),
            "**Settled**",
            "**Still finding its shape**",
        ),
        (
            "docs/ja/introduction.md",
            include_str!("../../../../docs/ja/introduction.md"),
            "**固まっている面**",
            "**まだ形が定まっていない面**",
        ),
    ] {
        let settled = document
            .find(settled)
            .unwrap_or_else(|| panic!("{named} does not name the settled surface"));
        let unsettled = document
            .find(unsettled)
            .unwrap_or_else(|| panic!("{named} does not name the unsettled surface"));
        assert!(
            settled < unsettled,
            "{named} must say what is settled before what is not"
        );
        let paragraph = document[unsettled..]
            .split_once("\n\n")
            .map_or(&document[unsettled..], |(first, _)| first);
        listed.push((named, paragraph));
    }

    // Each unsettled surface is named in both paragraphs, so a reader meets
    // the same list whichever language they arrive in.
    for surfaces in [
        ["Semantic mode", "Semantic モード"],
        ["baselines", "baseline"],
        ["SARIF", "SARIF"],
        ["seam tracking", "seam の追跡"],
        ["`artifact compare`", "`artifact compare`"],
        ["calibration", "calibration"],
        ["`history`", "`history`"],
        ["suppression", "抑制"],
        ["name stems", "name stem"],
        ["compressed sizes", "圧縮後サイズ"],
    ] {
        for ((named, paragraph), surface) in listed.iter().zip(surfaces) {
            assert!(
                paragraph.contains(surface),
                "{named} does not name {surface} among the unsettled surfaces"
            );
        }
    }
}

#[test]
fn documents_capped_symbol_changes_and_caller_lines() {
    for (language, document, capped, callers) in [
        (
            "English",
            include_str!("../../../../docs/en/artifact-analysis.md"),
            "lists the twenty largest symbol changes",
            "call it directly, one per line",
        ),
        (
            "Japanese",
            include_str!("../../../../docs/ja/artifact-analysis.md"),
            "大きい上位 20 件のシンボル変更",
            "直接呼ぶ関数を 1 行に 1 つずつ続けます",
        ),
    ] {
        for snippet in [
            capped,
            callers,
            "      caller _initialize 4feb66b59715a8dcbf2af30ae02ec5d6 (toolchain)",
        ] {
            assert!(
                document.contains(snippet),
                "{language} artifact document is missing {snippet}"
            );
        }
        assert!(
            !document.contains("called by"),
            "{language} artifact document still shows the one-line caller list"
        );
    }
}

/// The comparison the size-first workflow runs, as one line of its code block.
const SIZE_FIRST_COMPARISON: &str = "codehelion artifact compare before.wasm after.wasm --compressed brotli --compressed-without-debug --timeout-seconds 300";

#[test]
fn the_refactoring_loop_says_how_to_start_from_the_artifact() {
    for (document, heading) in [
        (
            include_str!("../../../../docs/en/refactoring-workflow.md"),
            "## Starting from the artifact when size is the goal",
        ),
        (
            include_str!("../../../../docs/ja/refactoring-workflow.md"),
            "## サイズが目的なら成果物から始める",
        ),
    ] {
        assert!(
            document.lines().any(|line| line == heading),
            "the refactoring loop is missing the heading {heading}"
        );
        assert!(
            document.lines().any(|line| line == SIZE_FIRST_COMPARISON),
            "the refactoring loop is missing the comparison command on a line of its own"
        );
        assert!(
            document.contains("stem delta, body count changed"),
            "the refactoring loop does not name the stems whose body count changed"
        );
    }
}

#[test]
fn artifact_documents_state_the_debug_section_flag_and_the_stem_sections() {
    for document in [
        include_str!("../../../../docs/en/cli.md"),
        include_str!("../../../../docs/ja/cli.md"),
        include_str!("../../../../docs/en/artifact-analysis.md"),
        include_str!("../../../../docs/ja/artifact-analysis.md"),
    ] {
        assert!(
            document.contains("--compressed-without-debug"),
            "an artifact document is missing --compressed-without-debug"
        );
    }
    for document in [
        include_str!("../../../../docs/en/artifact-analysis.md"),
        include_str!("../../../../docs/ja/artifact-analysis.md"),
    ] {
        assert!(
            document.contains("stem delta, body count changed"),
            "the artifact document does not name the stems whose body count changed"
        );
    }
}

#[test]
fn reading_a_report_explains_the_uneven_sizes_mark() {
    for document in [
        include_str!("../../../../docs/en/reading-a-report.md"),
        include_str!("../../../../docs/ja/reading-a-report.md"),
    ] {
        assert!(
            document.contains("uneven sizes"),
            "reading a report does not explain the uneven sizes mark"
        );
    }
}
