;; Minimal phase 1 query (docs/arbitration-syntax-tree.md,
;; section 5): capture the string and comment nodes the
;; discrimination analysis (a) will classify findings into. The
;; node kinds are frozen by the pinned grammar version; renaming
;; one fails the query tests, not a scan.

(string_literal) @string
(multiline_string_literal) @string
(line_comment) @comment
(block_comment) @comment
