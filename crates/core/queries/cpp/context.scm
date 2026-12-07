;; Context query of the tree pass
;; (docs/arbitration-syntax-tree.md, sections 5a and 6). Phase 2
;; adds the discrimination captures: the string and comment nodes a
;; finding is classified into, the argument lists of calls whose
;; names mark them as logging, printing or formatting (their
;; string arguments are prose), standalone string statements, and
;; the receiver and declaration shapes the receiver-attribution
;; collapse reads. The node kinds are frozen by the pinned grammar
;; version; renaming one fails the query tests, not a scan. The
;; prose-call allowlist lives here, as data: a call name that does
;; not match it keeps its string arguments, whatever the API is -
;; the crypto calls (EVP_rc4, MD5_Init...) are kept without ever
;; being enumerated. A C++ stream write (std::cout << "...")
;; is a binary expression, not a call: it stays a kept string.

(string_literal) @string
(raw_string_literal) @string
(comment) @comment

;; A string statement on its own is a bare message: prose.
(expression_statement (string_literal) @standalone)

;; Every call's argument container, prose or not: a string inside a
;; call nested in a prose call belongs to the inner call, and the
;; minimal containing argument list decides which call a string
;; argument belongs to.
(call_expression arguments: (argument_list) @call.args)

;; printf(...), std::printf(...): the printing and logging calls
;; of the language, plain or namespace-qualified.
(call_expression
  function: (identifier) @prose.fn
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(printf|fprintf|sprintf|snprintf|vprintf|vfprintf|vsprintf|vsnprintf|dprintf|puts|putchar|perror|err|errx|warn|warnx|syslog|log|logf|print|println|info|debug|trace)$"))
(call_expression
  function: (qualified_identifier name: (identifier) @prose.fn)
  arguments: (argument_list) @prose.args
  (#match? @prose.fn "^(?i)(printf|cout|cerr|clog|println|print|log|logf|info|debug|trace)$"))

;; Receiver attribution: obj->method(...), and Type name =
;; initializer declarations.
(call_expression
  function: (field_expression argument: (identifier) @receiver))
(init_declarator declarator: (identifier) @decl.name value: (_)) @decl
