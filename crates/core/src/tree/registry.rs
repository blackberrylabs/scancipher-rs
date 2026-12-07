//! Parser registry: the twelve grammar crates of the arbitration
//! (docs/arbitration-syntax-tree.md, section 2) behind one
//! tree-sitter core. Ten language buckets need twelve grammars:
//! js and ts are two grammars, c and cpp are two, resolved by
//! file extension. Languages are created from the pinned crates'
//! language functions, queries are embedded data compiled once
//! per process - the same shape as the rule files.

use std::sync::OnceLock;

use tree_sitter::{Language, Query};

/// One of the twelve grammars behind the `tree` feature. The
/// variants are the grammar crates, not the language buckets: a
/// bucket whose extensions span two grammars (js/ts, c/cpp)
/// resolves to one variant per extension through [`super::grammar_for`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grammar {
    Python,
    Javascript,
    Typescript,
    Java,
    Kotlin,
    Go,
    Rust,
    CSharp,
    C,
    Cpp,
    Php,
    Ruby,
}

impl Grammar {
    /// The grammar's language handle, created from the pinned
    /// crate's language function. The handle wraps a static
    /// pointer; the parser tables are static data in the grammar
    /// crate, so creation is free and the handle can be made per
    /// call.
    pub fn language(self) -> Language {
        match self {
            Grammar::Python => Language::new(tree_sitter_python::LANGUAGE),
            Grammar::Javascript => Language::new(tree_sitter_javascript::LANGUAGE),
            Grammar::Typescript => Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
            Grammar::Java => Language::new(tree_sitter_java::LANGUAGE),
            Grammar::Kotlin => Language::new(tree_sitter_kotlin_ng::LANGUAGE),
            Grammar::Go => Language::new(tree_sitter_go::LANGUAGE),
            Grammar::Rust => Language::new(tree_sitter_rust::LANGUAGE),
            Grammar::CSharp => Language::new(tree_sitter_c_sharp::LANGUAGE),
            Grammar::C => Language::new(tree_sitter_c::LANGUAGE),
            Grammar::Cpp => Language::new(tree_sitter_cpp::LANGUAGE),
            Grammar::Php => Language::new(tree_sitter_php::LANGUAGE_PHP_ONLY),
            Grammar::Ruby => Language::new(tree_sitter_ruby::LANGUAGE),
        }
    }

    /// The embedded query source of the grammar, data like a rule
    /// file: versioned with the code, pinned to the grammar version.
    fn query_source(self) -> &'static str {
        match self {
            Grammar::Python => include_str!("../../queries/python/context.scm"),
            Grammar::Javascript => include_str!("../../queries/javascript/context.scm"),
            Grammar::Typescript => include_str!("../../queries/typescript/context.scm"),
            Grammar::Java => include_str!("../../queries/java/context.scm"),
            Grammar::Kotlin => include_str!("../../queries/kotlin/context.scm"),
            Grammar::Go => include_str!("../../queries/go/context.scm"),
            Grammar::Rust => include_str!("../../queries/rust/context.scm"),
            Grammar::CSharp => include_str!("../../queries/c_sharp/context.scm"),
            Grammar::C => include_str!("../../queries/c/context.scm"),
            Grammar::Cpp => include_str!("../../queries/cpp/context.scm"),
            Grammar::Php => include_str!("../../queries/php/context.scm"),
            Grammar::Ruby => include_str!("../../queries/ruby/context.scm"),
        }
    }

    /// The grammar's compiled query, built once per process and
    /// shared by the walker threads. The query source is embedded
    /// and its node kinds are pinned by tests, so compilation cannot
    /// fail at scan time; the panic names the invariant for the
    /// reader, exactly like the rule patterns.
    pub fn query(self) -> &'static Query {
        static PYTHON: OnceLock<Query> = OnceLock::new();
        static JAVASCRIPT: OnceLock<Query> = OnceLock::new();
        static TYPESCRIPT: OnceLock<Query> = OnceLock::new();
        static JAVA: OnceLock<Query> = OnceLock::new();
        static KOTLIN: OnceLock<Query> = OnceLock::new();
        static GO: OnceLock<Query> = OnceLock::new();
        static RUST: OnceLock<Query> = OnceLock::new();
        static CSHARP: OnceLock<Query> = OnceLock::new();
        static C: OnceLock<Query> = OnceLock::new();
        static CPP: OnceLock<Query> = OnceLock::new();
        static PHP: OnceLock<Query> = OnceLock::new();
        static RUBY: OnceLock<Query> = OnceLock::new();
        let lock = match self {
            Grammar::Python => &PYTHON,
            Grammar::Javascript => &JAVASCRIPT,
            Grammar::Typescript => &TYPESCRIPT,
            Grammar::Java => &JAVA,
            Grammar::Kotlin => &KOTLIN,
            Grammar::Go => &GO,
            Grammar::Rust => &RUST,
            Grammar::CSharp => &CSHARP,
            Grammar::C => &C,
            Grammar::Cpp => &CPP,
            Grammar::Php => &PHP,
            Grammar::Ruby => &RUBY,
        };
        lock.get_or_init(|| {
            Query::new(&self.language(), self.query_source())
                .expect("the embedded query was validated by the grammar tests")
        })
    }
}
