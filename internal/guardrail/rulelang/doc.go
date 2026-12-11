// Package rulelang compiles and runs LiteLLM "custom code" guardrails (custom_code): Python-looking
// source that defines apply_guardrail(inputs, request_data, input_type) and returns allow(), block(reason),
// flag(reason) or modify(texts=[...]). LiteLLM executes such code with RestrictedPython; this package does
// not embed an interpreter. It implements a small, deterministic, strict subset of Python 3 with its own
// tree-walking evaluator. A construct is either implemented with Python's semantics or refused: outside
// the subset at compile time (*CompileError with line:col), data-dependent cases at run time
// (*RuntimeError). testdata/pyexpect.json holds results recorded from CPython 3.14 running LiteLLM's
// primitives.py; TestPythonParity replays them.
//
// # Language
//
// Module level: comments, docstrings, `pass`, `NAME = expression` (evaluated at the start of every run;
// no state survives a run; helper functions cannot be called here) and function definitions: exactly one
// `def apply_guardrail(a, b, c)` plus optional helpers `def name(params)` (`async def` accepted;
// annotations ignored; no defaults, *args, decorators, nesting or recursion, direct or indirect).
//
// Statements: `x = e`, tuple unpacking (`a, (b, c) = e`), `x[k] = e` on lists and dicts the program
// created, augmented assignment (+= -= *= /= //= %= **=, in place for lists), if/elif/else,
// `for target in e` (lists are iterated live, a dict that changes size raises), break, continue, return,
// pass, expression statements, `;` and one-line suites.
//
// Expressions: None, True, False; int (64-bit; decimal, 0x, 0o, 0b, underscores); float; strings
// ('...', "...", triple-quoted, r/u prefixes, Python escapes, adjacent literals); f-strings ({expr},
// !r, !s, {{ }}; no format spec, no `=`, no nested quotes of the same kind); list, tuple, dict literals;
// list and dict comprehensions; generator expressions as the sole argument of any, all, sum, min, max,
// list, tuple, sorted, dict, str.join, list.extend (lazy); and/or/not with Python's value semantics;
// == != < <= > >= (chained), in, not in, `is` / `is not` against None/True/False; + - * / // % ** and
// unary + -; `a if c else b`; subscripts and slices with steps on str (code points), list, tuple;
// dict and range subscripts; calls with positional and keyword arguments.
//
// Builtins: len str repr int float bool abs min max sum any all sorted(reverse=) range enumerate(start=)
// list tuple dict round. Methods: str lower upper strip lstrip rstrip startswith endswith split join
// replace find count isdigit; list append extend; dict get keys values items (live views).
//
// Primitives (LiteLLM names and behaviour): allow block flag modify; regex_match regex_match_all
// regex_replace regex_find_all; json_parse json_stringify json_schema_valid; extract_urls is_valid_url
// all_urls_valid get_url_domain; detect_code detect_code_languages contains_code_language; contains
// contains_any contains_all word_count char_count lower upper trim.
//
// Refused at compile time, by name: while, import, class, lambda, try, with, global, nonlocal, del,
// raise, assert, yield, await, decorators, nested defs, for-else, chained and annotated assignment, :=,
// star-args and unpacking, attribute access other than whitelisted method calls, any name or attribute
// starting with "_" (except `_`), bitwise operators, sets, bytes, complex, % formatting, str.format,
// functions as values, unknown names/functions/methods (getattr, eval, exec, open, isinstance, print,
// ...), wrong arity or keywords of builtins, and http_request/http_get/http_post ("stllm custom code has
// no network access").
//
// # Regular expressions
//
// Patterns are Python `re` syntax translated to Go regexp (RE2), not passed through: \d \w \s and their
// complements keep Python's Unicode meaning, {,n}, \Z, \uXXXX, `[[`, octal escapes and (?P<n>...) are
// translated, IGNORECASE also equates i/I/U+0130/U+0131 as Python does. Flags: 0, 2 (I), 8 (M), 16 (S),
// 32, or inline (?ims). A literal pattern (a string literal, or a name assigned exactly once to one) is
// compiled by Compile; other patterns are compiled at run time (per-run cache of 64; string literals found
// in list/tuple/dict literals are pre-compiled). Not supported (compile error for literals, RuntimeError
// otherwise): backreferences, lookahead/lookbehind, atomic groups, possessive quantifiers, conditionals,
// (?x), (?a), \N{...}, repetition counts above 1000, patterns above MaxRegexSize bytes or 5000 RE2
// instructions, a negated class containing \W or \S with other members, `$` followed by more pattern,
// and for regex_replace/regex_find_all a pattern that can match the empty string or that repeats an
// empty-matching capturing group. A pattern Python itself rejects yields LiteLLM's fallback (False, the
// text, []) when dynamic and a compile error when literal.
//
// # Limits (Limits; defaults)
//
// MaxSteps 200000 (statements, expression nodes, loop iterations; one per KiB scanned, regex per 256
// bytes times 1+instructions/128), Timeout 100ms (checked every 1024 steps and before each regex call;
// ctx is honoured at the same points; a single regex call is not interruptible), MaxAlloc 4 MiB
// (cumulative bytes of new strings/lists/dicts, charged before allocating), MaxSourceSize 64 KiB,
// MaxInputBytes 1 MiB, MaxRegexSize 1024, MaxDepth 64 (source nesting, value nesting, call depth).
// Substring search is linear-time (KMP above 64-byte needles). No I/O, goroutines, reflection, unsafe
// or shared mutable state; a Program is immutable.
//
// # Deliberate differences from LiteLLM's RestrictedPython sandbox
//
//   - The language is the subset above; everything else is a compile error instead of running.
//   - Integers are int64: overflow is a RuntimeError (Python has big integers).
//   - No network primitives.
//   - inputs / request_data and everything inside them are read-only; mutation is a RuntimeError (copy
//     with list()/dict()). All keys of inputs are always present; request_data also has key_alias and
//     team_alias.
//   - modify() can only replace texts, with exactly as many strings as there are input texts.
//   - \b and \B are ASCII word boundaries (RE2): next to a non-ASCII letter or digit Python sees no
//     boundary where stllm does (detect_code is affected the same way).
//   - A non-multiline `$` in regex_replace/regex_find_all that matches just before a newline ending the
//     text is a RuntimeError (use \Z or (?m)); regex_match handles it exactly.
//   - json_parse: a lone surrogate escape becomes U+FFFD; integers beyond int64 and nesting beyond
//     MaxDepth are RuntimeErrors. json_schema_valid implements type, required, properties, items,
//     additionalProperties, enum (jsonschema Draft 2020-12 semantics); other keywords are a RuntimeError.
//   - Refused rather than approximated: tuple and NaN dict keys, NaN inside container comparisons and
//     sorted(), == on dict views, non-ASCII digits in int()/float(), fractional exponents other than 0.5,
//     complex results, enumerate() outside an iteration, range slicing, round() with negative ndigits.
//   - Extensions: min max sum any all enumerate round repr are available (LiteLLM's sandbox exposes fewer
//     builtins); sum() follows CPython 3.14 (compensated float summation).
//   - Case mapping and character classes follow the Unicode tables of the Go toolchain plus tables
//     generated from CPython 3.14 (tables.go); code points added by a newer Unicode version can differ.
package rulelang
