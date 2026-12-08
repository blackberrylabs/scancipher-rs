//! Runtime writes into buffers, and what kind of generator a receiver
//! is. A buffer a random fill (or a read, or a copy of runtime data)
//! writes before its use never ships the value its declaration shows,
//! so it is not a constant IV. Shared by the engine's weak-IV rules,
//! the token layer and the sink layer.
//!
//! The recognition is by API name, per the documented signatures of
//! each platform's fill calls: which argument is the destination.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::analyze::is_clock;
use super::walk::{AssignFact, FileFacts, line_index, line_starts, tokenize};

/// What a receiver of a seeding or filling call is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Generator {
    /// A cryptographic or system generator.
    Secure,
    /// A non-cryptographic generator.
    Weak,
    /// Anything else.
    Unknown,
}

/// Most declarations or writes of one name a file is followed for:
/// beyond it (generated or minified code) nothing is neutralized, so
/// the cost stays linear and the findings stand.
const MAX_PER_NAME: usize = 64;

/// One declaration or assignment of a name, with the start of the
/// innermost function holding it.
struct Declared {
    span: Range<usize>,
    scope: Option<usize>,
    /// Empty where the code does not say what the name receives.
    value: String,
    /// True for a write other functions see: a member, or an
    /// assignment to a name no enclosing function declares.
    shared: bool,
}

/// One call writing into a buffer.
struct Write {
    /// The span of the writing call.
    span: Range<usize>,
    /// Where the straight-line code after the write ends: the end of
    /// the innermost branch, loop or function holding it.
    until: usize,
    /// True for a write outside every function (a static or
    /// initializer block, module code) on every path: it runs before
    /// any function reads the buffer.
    initializer: bool,
    /// The declaration the write sees.
    declared: Option<Range<usize>>,
}

/// One call as its own invocation: the last argument list of the
/// node's text, so a chain (`new SecureRandom().nextBytes(buf)`) reads
/// as its final method with the whole chain before it as receiver.
pub(crate) struct Invocation<'a> {
    pub(crate) callee: &'a str,
    pub(crate) args: &'a str,
    offset: usize,
}

/// What a name used at some offset is bound to.
pub(crate) enum Binding<'a> {
    /// The declaration the use sees.
    Value(&'a str),
    /// A parameter of an enclosing function.
    Parameter,
    /// No declaration the use is known to see.
    Unseen,
}

/// The writes of one file.
pub(crate) struct Fills {
    /// The calls writing runtime bytes into each buffer name, in file
    /// order.
    sites: HashMap<String, Vec<Write>>,
    /// The calls writing bytes fixed in the code (zeros, a constant
    /// copy), in file order: each one ends what an earlier fill did.
    blanks: HashMap<String, Vec<Write>>,
    declared: HashMap<String, Vec<Declared>>,
    scopes: Vec<(Range<usize>, Vec<String>)>,
    branches: Vec<Range<usize>>,
    /// Where each declared buffer name is read or passed on, the
    /// destination of a write aside: a use no fill dominates still
    /// ships the initializer.
    uses: HashMap<String, Vec<usize>>,
    /// Where each receiver produces output, in file order.
    outputs: HashMap<String, Vec<usize>>,
    /// The declarations a write neutralizes: (line, name).
    neutralized: HashSet<(usize, String)>,
    /// Names typed `SecureRandom` (or another system generator), and
    /// never a non-cryptographic one.
    secure_typed: HashSet<String>,
    /// Where each name is a `SHA1PRNG` given a fixed seed.
    fixed_seeds: HashMap<String, usize>,
    /// The names `math/rand` is imported under.
    math_rand: HashSet<String>,
}

impl Fills {
    pub(crate) fn new(facts: &FileFacts, text: &str) -> Self {
        let mut fills = Fills {
            sites: HashMap::new(),
            blanks: HashMap::new(),
            declared: HashMap::new(),
            scopes: facts
                .functions
                .iter()
                .map(|f| (f.span.clone(), f.params.clone()))
                .chain(facts.closures.iter().map(|span| (span.clone(), Vec::new())))
                .collect(),
            branches: facts.branches.clone(),
            uses: HashMap::new(),
            fixed_seeds: HashMap::new(),
            outputs: HashMap::new(),
            neutralized: HashSet::new(),
            secure_typed: secure_typed(text),
            math_rand: math_rand_names(text),
        };
        // The assignments to names declared elsewhere, judged once
        // every declaration is known.
        let mut rebinding: Vec<(String, usize)> = Vec::new();
        for assign in &facts.assigns {
            let Some((left, right)) = split_declaration(&assign.text) else {
                continue;
            };
            let member = [
                "this.", "self.", "@", "$this->", "this->", "self::", "static::",
            ]
            .iter()
            .any(|prefix| left.trim_start().starts_with(prefix));
            let right = right.trim().trim_end_matches(';');
            let bound: Vec<(&str, &str)> = match &assign.bound {
                Some(bound) => bound
                    .iter()
                    .map(|b| (b.name.as_str(), b.value.as_deref().unwrap_or("")))
                    .collect(),
                None => vec![(declared_name(left), right)],
            };
            for (name, value) in bound {
                if name.is_empty() {
                    continue;
                }
                let entry = Declared {
                    span: assign.span.clone(),
                    scope: fills.scope_of(assign.span.start),
                    value: value.to_string(),
                    shared: member,
                };
                let list = fills.declared.entry(name.to_string()).or_default();
                if assign.rebinds && !member {
                    rebinding.push((name.to_string(), list.len()));
                }
                list.push(entry);
            }
        }
        fills.share(&rebinding);
        fills.uses = fills.uses_of(facts, text);
        for call in &facts.calls {
            let Some(raw) = text.get(call.span.clone()) else {
                continue;
            };
            let Some(invocation) = invocation(raw, call.span.start) else {
                continue;
            };
            let method = last_segment(invocation.callee);
            if method.starts_with("next") || method == "generateseed" {
                let receiver = last_word(receiver_of(invocation.callee));
                if !receiver.is_empty() {
                    fills
                        .outputs
                        .entry(receiver.to_string())
                        .or_default()
                        .push(invocation.offset);
                }
            }
            if fills.fixes_a_sha1prng(raw, call.span.start) {
                let receiver = last_word(receiver_of(invocation.callee));
                fills
                    .fixed_seeds
                    .entry(receiver.to_string())
                    .or_insert(invocation.offset);
            }
            let args = top_level_args(invocation.args);
            if args.iter().all(|arg| buffer_name(arg).is_none()) {
                continue;
            }
            if let Some((position, constant)) = fills.written(&invocation, &args)
                && let Some(name) = args.get(position).and_then(|arg| buffer_name(arg))
            {
                let all = if constant {
                    &fills.blanks
                } else {
                    &fills.sites
                };
                // One past the bound says the name is not followed:
                // no more is worth recording.
                if all.get(name).is_some_and(|l| l.len() > MAX_PER_NAME) {
                    continue;
                }
                let write = fills.write_of(name, call.span.clone());
                let all = if constant {
                    &mut fills.blanks
                } else {
                    &mut fills.sites
                };
                // Kept in file order: a copy below sees the fills
                // above it.
                let list = all.entry(name.to_string()).or_default();
                let at = list.partition_point(|w| w.span.start <= write.span.start);
                list.insert(at, write);
            }
        }
        fills.drop_destinations();
        let starts = line_starts(text);
        let mut neutralized = HashSet::new();
        for name in fills.sites.keys() {
            for d in fills.declarations(name) {
                if fills.neutralized_declaration(name, d) {
                    neutralized.insert((line_index(&starts, d.span.start), name.clone()));
                }
            }
        }
        fills.neutralized = neutralized;
        fills
    }

    /// Mark the assignments reaching a name no enclosing function
    /// declares: a field or a package variable.
    fn share(&mut self, rebinding: &[(String, usize)]) {
        let rebound: HashSet<(&str, usize)> = rebinding
            .iter()
            .map(|(name, at)| (name.as_str(), *at))
            .collect();
        // The functions declaring each name.
        let mut local: HashMap<&str, HashSet<usize>> = HashMap::new();
        for (name, list) in &self.declared {
            for (index, d) in list.iter().enumerate() {
                if let Some(scope) = d.scope
                    && !rebound.contains(&(name.as_str(), index))
                {
                    local.entry(name).or_default().insert(scope);
                }
            }
        }
        let shared: Vec<(&str, usize)> = rebinding
            .iter()
            .filter(|(name, index)| {
                let at = self.declared[name][*index].span.start;
                !local.get(name.as_str()).is_some_and(|scopes| {
                    self.scopes
                        .iter()
                        .any(|(span, _)| span.contains(&at) && scopes.contains(&span.start))
                })
            })
            .map(|(name, index)| (name.as_str(), *index))
            .collect();
        for (name, index) in shared {
            if let Some(d) = self.declared.get_mut(name).and_then(|l| l.get_mut(index)) {
                d.shared = true;
            }
        }
    }

    /// The value the name `name` holds for a use at `offset`: what
    /// the use sees in scope, or a member or package-level write. A
    /// parameter and another function's local are no value of it.
    pub(crate) fn resolve(&self, name: &str, offset: usize) -> Option<&str> {
        match self.binding(name, offset) {
            Binding::Value(value) => Some(value),
            Binding::Parameter => None,
            Binding::Unseen => {
                let list = self.declared.get(name)?;
                // Past the per-name bound, only the nearest earlier
                // one is read, so the cost stays linear.
                if list.len() > MAX_PER_NAME {
                    let before = list.partition_point(|d| d.span.start <= offset);
                    let d = list[..before].last()?;
                    let seen = d.shared || d.scope.is_none() || d.scope == self.scope_of(offset);
                    return seen.then_some(d.value.as_str());
                }
                list.iter()
                    .rfind(|d| d.shared)
                    .map(|d| d.value.as_str())
            }
        }
    }

    /// Where the declared names some call receives are used. A length
    /// read, a constant overwrite and a member of another object are
    /// no use of the buffer's content.
    fn uses_of(&self, facts: &FileFacts, text: &str) -> HashMap<String, Vec<usize>> {
        let mut uses: HashMap<String, Vec<usize>> = HashMap::new();
        for call in &facts.calls {
            // The final invocation of a chain, not the chain's text.
            let Some(invoked) = text
                .get(call.span.clone())
                .and_then(|raw| invocation(raw, call.span.start))
            else {
                continue;
            };
            for arg in top_level_args(invoked.args) {
                if let Some(name) = buffer_name(arg)
                    && self.declared.contains_key(name)
                {
                    uses.entry(name.to_string()).or_default();
                }
            }
        }
        if uses.is_empty() {
            return uses;
        }
        for token in facts.tokens.iter().filter(|token| !token.is_string) {
            let Some(list) = text
                .get(token.span.clone())
                .and_then(|name| uses.get_mut(name))
            else {
                continue;
            };
            if reads_content(&text[..token.span.start], &text[token.span.end..]) {
                list.push(token.span.start);
            }
        }
        uses
    }

    /// True when the name at `offset` has no use before it other than
    /// its declaration, the destinations of the recognized writes
    /// aside: those count only through [`Self::filled_before`].
    pub(crate) fn untouched_before(&self, name: &str, offset: usize) -> bool {
        let Some(d) = self.declaration_at(name, offset) else {
            return false;
        };
        self.uses.get(name).is_some_and(|uses| {
            let from = uses.partition_point(|&at| at < d.span.end);
            uses.get(from).is_none_or(|&at| at >= offset)
        })
    }

    /// A write of `name` by the call spanning `span`.
    fn write_of(&self, name: &str, span: Range<usize>) -> Write {
        let at = span.start;
        let scope = self.scope_of(at);
        let branch = self
            .branches
            .iter()
            .filter(|b| b.contains(&at))
            .map(|b| b.end)
            .min()
            .unwrap_or(usize::MAX);
        let function = self
            .scopes
            .iter()
            .filter(|(span, _)| span.contains(&at))
            .map(|(span, _)| span.end)
            .min()
            .unwrap_or(usize::MAX);
        Write {
            until: branch.min(function),
            initializer: scope.is_none() && branch == usize::MAX,
            declared: self.declaration_at(name, at).map(|d| d.span.clone()),
            span,
        }
    }

    /// Remove from the uses the destination argument of every write.
    fn drop_destinations(&mut self) {
        for (name, uses) in &mut self.uses {
            let mut calls: Vec<Range<usize>> = [&self.sites, &self.blanks]
                .iter()
                .filter_map(|writes| writes.get(name))
                .flatten()
                .map(|write| write.span.clone())
                .collect();
            if calls.is_empty() {
                continue;
            }
            calls.sort_by_key(|span| span.start);
            let (mut next, mut end) = (0, 0);
            // Both in file order.
            uses.retain(|&at| {
                while calls.get(next).is_some_and(|span| span.start <= at) {
                    end = end.max(calls[next].end);
                    next += 1;
                }
                at >= end
            });
        }
    }

    /// True when, for a use at `offset` of the buffer declared at
    /// `declared`, a fill is on every path to it with no constant
    /// write in between: a fill earlier in the straight-line code of
    /// the same function, or one outside every function.
    fn covered(&self, name: &str, declared: Option<&Range<usize>>, offset: usize) -> bool {
        // A declaration statement and its declarator are two facts of
        // one binding: any overlap is the same one.
        let sees = |write: &&Write| match (&write.declared, declared) {
            (Some(a), Some(b)) => a.start < b.end && b.start < a.end,
            (None, None) => true,
            _ => false,
        };
        let sites = self.writes(&self.sites, name);
        let blanks = self.writes(&self.blanks, name);
        if self
            .blanks
            .get(name)
            .is_some_and(|all| all.len() > MAX_PER_NAME)
        {
            return false;
        }
        // The first constant write after `from` ends a fill's reach.
        let blanked = |from: usize, to: usize| {
            blanks
                .iter()
                .filter(&sees)
                .any(|b| b.span.start > from && b.span.start < to)
        };
        sites.iter().filter(&sees).any(|fill| {
            let at = fill.span.start;
            if at < offset && offset < fill.until && !blanked(at, offset) {
                return true;
            }
            let Some(start) = fill.initializer.then(|| self.scope_of(offset)).flatten() else {
                return false;
            };
            // Nothing outside the functions undoes or precedes it,
            // and nothing in this function undoes it.
            let after = declared.map_or(0, |d| d.end);
            !blanks
                .iter()
                .filter(&sees)
                .any(|b| b.initializer && b.span.start > at)
                && !blanked(start, offset)
                && self.uses.get(name).is_some_and(|uses| {
                    uses.len() <= MAX_PER_NAME
                        && !uses
                            .iter()
                            .any(|&u| u >= after && u < at && self.scope_of(u).is_none())
                })
        })
    }

    /// True when the declaration or assignment starting at `offset`
    /// binds a name every use of which a later write precedes.
    pub(crate) fn overwrites_declaration(&self, assign: &AssignFact, left: &str) -> bool {
        let names: Vec<&str> = match &assign.bound {
            Some(bound) => bound.iter().map(|b| b.name.as_str()).collect(),
            None => vec![declared_name(left)],
        };
        names
            .iter()
            .any(|name| self.overwrites_name(name, assign.span.start))
    }

    /// The same for one name declared at `offset`.
    pub(crate) fn overwrites_name(&self, name: &str, offset: usize) -> bool {
        self.declarations(name)
            .iter()
            .filter(|d| d.span.start == offset)
            .any(|d| self.neutralized_declaration(name, d))
    }

    /// True when the argument `arg`, used at `offset`, is a buffer a
    /// write filled on every path to this use.
    pub(crate) fn filled_before(&self, arg: &str, offset: usize) -> bool {
        let Some(name) = buffer_name(arg) else {
            return false;
        };
        let declared = self.declaration_at(name, offset).map(|d| &d.span);
        self.covered(name, declared, offset)
    }

    /// True when a line match quoting `excerpt` on `line` (0-based)
    /// names a declaration a write neutralizes.
    pub(crate) fn overwrites_on_line(&self, line: usize, excerpt: &str) -> bool {
        excerpt
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|word| self.neutralized.contains(&(line, word.to_string())))
    }

    /// What the receiver of a call at `offset` is, from its own text
    /// and from the declaration of its name.
    pub(crate) fn generator(&self, receiver: &str, offset: usize) -> Generator {
        let receiver = receiver.trim();
        if receiver.is_empty() {
            return Generator::Unknown;
        }
        let name = receiver
            .strip_prefix("this.")
            .or_else(|| receiver.strip_prefix("self."))
            .or_else(|| receiver.strip_prefix('@'))
            .unwrap_or(receiver);
        // An expression speaks for itself; a name speaks through
        // what it is bound to, never through its spelling.
        if !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return classify(receiver);
        }
        if let Some(d) = self
            .declaration_at(name, offset)
            .filter(|d| !d.value.is_empty())
        {
            let class = classify(&d.value);
            if class != Generator::Unknown {
                return class;
            }
        } else if classify(name) != Generator::Unknown {
            return classify(name);
        }
        // A typed parameter, field or declaration.
        if self.secure_typed.contains(name) {
            return Generator::Secure;
        }
        Generator::Unknown
    }

    /// True when the receiver of a `setSeed` at `offset` is a
    /// `SecureRandom`, whatever its algorithm.
    pub(crate) fn is_secure_random(&self, receiver: &str, offset: usize) -> bool {
        let receiver = receiver.trim();
        let name = receiver.strip_prefix("this.").unwrap_or(receiver);
        let spelled = |code: &str| words(code).any(|word| word == "SecureRandom");
        spelled(receiver)
            || (self.generator(receiver, offset) == Generator::Secure
                && (self
                    .declaration_at(name, offset)
                    .is_some_and(|d| spelled(&d.value))
                    || self.secure_typed.contains(name)))
    }

    /// The declaration that introduced the value the expression `expr`
    /// names at `offset`, through plain aliases: its span and its
    /// right side. None for anything but one name, read whole, sliced
    /// or converted; for a name saying key, which becomes an IV only
    /// where it is used as one; for a parameter; and for a buffer a
    /// write touches, which stays a matter of each use.
    pub(crate) fn introduction(&self, expr: &str, offset: usize) -> Option<(Range<usize>, &str)> {
        let mut name = named_value(expr).filter(|name| !says_key(name))?;
        let mut at = offset;
        let mut found = None;
        // An alias of an alias ends where the value is written.
        for _ in 0..4 {
            let Some(d) = self.declaration_at(name, at) else {
                break;
            };
            if d.span.contains(&at) {
                break;
            }
            if self.written_to(name, &d.span) {
                return None;
            }
            at = d.span.start;
            found = Some((d.span.clone(), d.value.as_str()));
            match named_value(&d.value) {
                // An alias of a key is where the key becomes an IV.
                Some(next) if next != name && !says_key(next) => name = next,
                _ => break,
            }
        }
        found
    }

    /// The declaration that introduced the seed the expression `expr`
    /// names at `offset`, through plain aliases, when it holds a value
    /// fixed in the code or read from the clock; true for the clock.
    /// A text value counts under a name saying seed, or anywhere with
    /// `any_text`.
    pub(crate) fn seed_introduction(
        &self,
        expr: &str,
        offset: usize,
        any_text: bool,
    ) -> Option<(Range<usize>, bool)> {
        let mut name = named_value(expr)?;
        let mut at = offset;
        for _ in 0..4 {
            let d = self.declaration_at(name, at)?;
            if d.span.contains(&at) {
                return None;
            }
            let value = d.value.trim().trim_end_matches(';').trim();
            let clock = is_clock(value);
            let text = is_literal_bytes(value) || is_quoted(value);
            let seed = || any_text || tokenize(name).iter().any(|t| t == "seed");
            if clock || is_integer(value) || (text && seed()) {
                return Some((d.span.clone(), clock));
            }
            name = named_value(value).filter(|next| *next != name)?;
            at = d.span.start;
        }
        None
    }

    /// The declaration binding the name `receiver` at `offset` to a
    /// non-cryptographic generator it constructs.
    pub(crate) fn weak_generator(&self, receiver: &str, offset: usize) -> Option<Range<usize>> {
        let name = named_value(receiver)?;
        let d = self.declaration_at(name, offset)?;
        (d.value.contains('(') && classify(&d.value) == Generator::Weak).then(|| d.span.clone())
    }

    /// True when some write sees the declaration at `span`.
    fn written_to(&self, name: &str, span: &Range<usize>) -> bool {
        [&self.sites, &self.blanks]
            .iter()
            .filter_map(|all| all.get(name))
            .any(|writes| {
                writes.len() > MAX_PER_NAME
                    || writes.iter().any(|write| {
                        write
                            .declared
                            .as_ref()
                            .is_some_and(|d| d.start < span.end && span.start < d.end)
                    })
            })
    }

    /// What `name` is bound to for a use at `offset`.
    pub(crate) fn binding(&self, name: &str, offset: usize) -> Binding<'_> {
        if let Some(d) = self.declaration_at(name, offset) {
            return Binding::Value(&d.value);
        }
        let parameter = self
            .scopes
            .iter()
            .any(|(span, params)| span.contains(&offset) && params.iter().any(|p| p == name));
        if parameter {
            Binding::Parameter
        } else {
            Binding::Unseen
        }
    }

    /// True when the call text `raw` at `offset` seeds, with a value
    /// fixed in the code or read from the clock, a `SHA1PRNG`
    /// instance that has produced nothing yet. The SUN implementation
    /// then takes that seed as its whole seed, so the output repeats;
    /// every other `SecureRandom` only mixes a seed in.
    pub(crate) fn fixes_a_sha1prng(&self, raw: &str, offset: usize) -> bool {
        if !raw.contains("setSeed") {
            return false;
        }
        let Some(call) = invocation(raw, offset) else {
            return false;
        };
        let args = top_level_args(call.args);
        last_segment(call.callee) == "setseed"
            && args.len() == 1
            && self.unused_sha1prng(receiver_of(call.callee), offset)
            && self.constant_seed(args[0], offset, 0)
    }

    /// True when the call text `raw` at `offset` gives a
    /// `SecureRandom` a seed written in the code (no clock).
    pub(crate) fn seeds_a_secure_random(&self, raw: &str, offset: usize) -> bool {
        if !raw.contains("setSeed") {
            return false;
        }
        let Some(call) = invocation(raw, offset) else {
            return false;
        };
        let args = top_level_args(call.args);
        last_word(call.callee) == "setSeed"
            && args.len() == 1
            && self.is_secure_random(receiver_of(call.callee), offset)
            && !is_clock(args[0])
            && self.constant_seed(args[0], offset, 0)
            && !self.binding_value(args[0], offset).is_some_and(is_clock)
    }

    fn binding_value(&self, arg: &str, offset: usize) -> Option<&str> {
        let name = arg.trim().trim_start_matches("this.");
        match self.binding(name, offset) {
            Binding::Value(value) => Some(value),
            _ => None,
        }
    }

    /// True when the receiver at `offset` is a `SHA1PRNG` instance
    /// with no output between its creation and this point.
    pub(crate) fn unused_sha1prng(&self, receiver: &str, offset: usize) -> bool {
        if self.is_sha1prng(receiver, offset) {
            return true;
        }
        let name = last_word(receiver);
        let Some(d) = self.declaration_at(name, offset) else {
            return false;
        };
        if !self.is_sha1prng(&d.value, d.span.start) {
            return false;
        }
        let scope = self.scope_of(offset);
        let outputs = self.outputs.get(name).map_or(&[][..], Vec::as_slice);
        let from = outputs.partition_point(|&at| at < d.span.end);
        !outputs[from..]
            .iter()
            .take_while(|&&at| at < offset)
            .take(MAX_PER_NAME)
            .any(|&at| self.scope_of(at) == scope)
    }

    /// True when the expression is
    /// `SecureRandom.getInstance("SHA1PRNG")`, with no provider or
    /// the `SUN` one, the name written or held in a constant.
    fn is_sha1prng(&self, code: &str, offset: usize) -> bool {
        let code = code.trim().trim_end_matches(';').trim_end();
        if !code.contains("SecureRandom") || !code.ends_with(')') {
            return false;
        }
        let Some(call) = invocation(code, 0) else {
            return false;
        };
        let head: String = call.callee.split_whitespace().collect();
        if !head.ends_with("SecureRandom.getInstance") {
            return false;
        }
        let args = top_level_args(call.args);
        let named = |arg: &str, name: &str| {
            let value = self.binding_value(arg, offset).unwrap_or(arg);
            value.trim().trim_matches('"').eq_ignore_ascii_case(name)
        };
        args.first().is_some_and(|a| named(a, "SHA1PRNG"))
            && (args.len() == 1 || (args.len() == 2 && named(args[1], "SUN")))
    }

    /// True when a seed argument is fixed in the code or read from
    /// the clock, directly or through one name.
    fn constant_seed(&self, arg: &str, offset: usize, depth: usize) -> bool {
        let arg = arg.trim().trim_end_matches(';').trim();
        if is_integer(arg) || is_clock(arg) || is_literal_bytes(arg) {
            return true;
        }
        let name = arg.strip_prefix("this.").unwrap_or(arg);
        let plain = !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_');
        if depth > 0 || !plain || self.filled_before(name, offset) {
            return false;
        }
        match self.binding(name, offset) {
            Binding::Value(value) => self.constant_seed(value, offset, depth + 1),
            _ => false,
        }
    }

    /// The destination argument of a writing invocation, and whether
    /// it writes only bytes fixed in the code.
    fn written(&self, call: &Invocation<'_>, args: &[&str]) -> Option<(usize, bool)> {
        let method = last_segment(call.callee);
        let receiver = receiver_of(call.callee);
        // A random fill counts only from a generator known to be
        // cryptographic: a name that merely says so is not one.
        let secure = || {
            !self.math_rand.contains(receiver.trim())
                && self.generator(receiver, call.offset) == Generator::Secure
                && self
                    .fixed_seeds
                    .get(last_word(receiver))
                    .is_none_or(|&at| at > call.offset)
        };
        // A read is runtime data unless the source is a
        // non-cryptographic generator.
        let weak = || {
            self.generator(receiver, call.offset) == Generator::Weak
                || self.math_rand.contains(receiver.trim())
        };
        let position = match method.as_str() {
            "memset" | "bzero" | "explicitbzero" => return Some((0, true)),
            "fill" | "clear" if receiver.ends_with("Arrays") || receiver.ends_with("Array") => {
                return Some((0, true));
            }
            "nextbytes" | "fillbytes" | "tryfillbytes" | "getbytes" | "getnonzerobytes"
            | "fill" | "tryfill"
                if secure() =>
            {
                0
            }
            "randomfill" | "randomfillsync" | "getrandomvalues" => 0,
            "randbytes" | "randprivbytes" | "randombytes" | "randombytesbuf" | "getrandom"
            | "arc4randombuf" => 0,
            "bcryptgenrandom" | "mbedtlsctrdrbgrandom" | "mbedtlshmacdrbgrandom" => 1,
            "cryptgenrandom" | "secrandomcopybytes" => 2,
            "read" | "readfully" | "readexact" | "readinto" | "readbytes" if !weak() => 0,
            "readfull" | "readatleast" => 1,
            "putuint16" | "putuint32" | "putuint64" | "putuvarint" | "putvarint" => 0,
            // A copy writes runtime data only when its source is not
            // itself a constant.
            "arraycopy" | "blockcopy" => return self.copy(args, 0, 2, call.offset),
            "copy" if receiver.ends_with("Array") => {
                return self.copy(args, 0, 1, call.offset);
            }
            "copy" if receiver.is_empty() => return self.copy(args, 1, 0, call.offset),
            "memcpy" | "memmove" => return self.copy(args, 1, 0, call.offset),
            _ => return None,
        };
        Some((position, false))
    }

    fn copy(
        &self,
        args: &[&str],
        source: usize,
        target: usize,
        offset: usize,
    ) -> Option<(usize, bool)> {
        let from = args.get(source)?.trim();
        if is_constant_source(from) {
            return Some((target, true));
        }
        // A constant allocation is runtime data once filled.
        if let Some(name) = buffer_name(from)
            && self
                .declaration_at(name, offset)
                .is_some_and(|d| is_constant_source(&d.value))
            && !self.filled_before(name, offset)
        {
            return Some((target, true));
        }
        Some((target, false))
    }

    /// The declarations of a name, none past the per-name bound.
    fn declarations(&self, name: &str) -> &[Declared] {
        self.declared
            .get(name)
            .filter(|list| list.len() <= MAX_PER_NAME)
            .map_or(&[], Vec::as_slice)
    }

    /// The writes of a name, none past the per-name bound.
    fn writes<'a>(&self, all: &'a HashMap<String, Vec<Write>>, name: &str) -> &'a [Write] {
        all.get(name)
            .filter(|list| list.len() <= MAX_PER_NAME)
            .map_or(&[], Vec::as_slice)
    }

    /// True when a declaration's value never ships: some write sees
    /// it, and every use that sees it is dominated by a fill. With no
    /// use at all, the write must be in the declaration's own body.
    fn neutralized_declaration(&self, name: &str, d: &Declared) -> bool {
        let sees = |write: &&Write| {
            write
                .declared
                .as_ref()
                .is_some_and(|seen| seen.start < d.span.end && d.span.start < seen.end)
        };
        let sites = self.writes(&self.sites, name);
        if !sites.iter().any(|w| sees(&w)) {
            return false;
        }
        let Some(uses) = self.uses.get(name) else {
            return false;
        };
        let live: Vec<usize> = match d.scope {
            // The uses up to the end of the function, or the next
            // declaration of the name there.
            Some(start) => {
                let Some(end) = self
                    .scopes
                    .iter()
                    .filter(|(span, _)| span.start == start)
                    .map(|(span, _)| span.end)
                    .min()
                else {
                    return false;
                };
                let until = self
                    .declarations(name)
                    .iter()
                    .filter(|next| next.scope == d.scope && next.span.start >= d.span.end)
                    .map(|next| next.span.start)
                    .fold(end, usize::min);
                let from = uses.partition_point(|&at| at < d.span.end);
                let to = uses.partition_point(|&at| at < until);
                uses[from..to.max(from)].to_vec()
            }
            // A field or module buffer: every use that sees it,
            // wherever the text puts it.
            None => {
                if uses.len() > MAX_PER_NAME {
                    return false;
                }
                uses.iter()
                    .copied()
                    .filter(|&at| !d.span.contains(&at))
                    .filter(|&at| {
                        self.declaration_at(name, at).is_some_and(|seen| {
                            seen.span.start < d.span.end && d.span.start < seen.span.end
                        })
                    })
                    .collect()
            }
        };
        if live.is_empty() {
            return sites
                .iter()
                .filter(sees)
                .any(|w| self.scope_of(w.span.start) == d.scope);
        }
        live.iter().all(|&at| self.covered(name, Some(&d.span), at))
    }

    /// The declaration of `name` a use at `offset` sees: the nearest
    /// earlier one of the innermost enclosing scope that has one, a
    /// parameter shadowing everything outside its function.
    fn declaration_at(&self, name: &str, offset: usize) -> Option<&Declared> {
        let declared = self.declarations(name);
        if declared.is_empty() {
            return None;
        }
        let mut enclosing: Vec<&(Range<usize>, Vec<String>)> = self
            .scopes
            .iter()
            .filter(|(span, _)| span.contains(&offset))
            .collect();
        enclosing.sort_by_key(|(span, _)| span.end - span.start);
        for (span, params) in enclosing {
            let found = declared
                .iter()
                .filter(|d| d.span.start <= offset && d.scope == Some(span.start))
                .max_by_key(|d| d.span.start);
            if found.is_some() {
                return found;
            }
            if params.iter().any(|p| p == name) {
                return None;
            }
        }
        // File or class level: visible from every function.
        declared
            .iter()
            .filter(|d| d.scope.is_none())
            .max_by_key(|d| (d.span.start <= offset, d.span.start))
    }

    /// The start of the innermost function holding `offset`.
    fn scope_of(&self, offset: usize) -> Option<usize> {
        self.scopes
            .iter()
            .filter(|(span, _)| span.contains(&offset))
            .min_by_key(|(span, _)| span.end - span.start)
            .map(|(span, _)| span.start)
    }
}

/// An integer literal, signed, with an optional `L` suffix.
fn is_integer(raw: &str) -> bool {
    let raw = raw.trim().trim_start_matches('-').replace('_', "");
    let raw = raw.strip_suffix(['L', 'l']).unwrap_or(&raw);
    match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()),
        None => !raw.is_empty() && raw.chars().all(|c| c.is_ascii_digit()),
    }
}

/// One string literal and nothing else, in any quoting.
fn is_quoted(raw: &str) -> bool {
    let body = raw.trim_start_matches(['b', 'r']);
    ['"', '\''].iter().any(|&q| {
        body.len() > 2
            && body.starts_with(q)
            && body.ends_with(q)
            && !body[1..body.len() - 1].contains([q, '$'])
    })
}

/// Bytes written out in the code: a string literal, alone or turned
/// into bytes, or an array of literal elements.
fn is_literal_bytes(raw: &str) -> bool {
    if let Some(body) = raw.strip_prefix('"') {
        let Some(close) = body.find('"') else {
            return false;
        };
        let (content, rest) = (&body[..close], body[close + 1..].trim());
        let converted = [".getBytes(", ".toByteArray(", ".encodeToByteArray("]
            .iter()
            .any(|suffix| rest.starts_with(suffix))
            && rest.ends_with(')')
            && !rest.contains('+');
        return !content.contains('$') && (rest.is_empty() || converted);
    }
    let elements = if let Some(inner) = raw.strip_prefix("byteArrayOf(") {
        inner.strip_suffix(')')
    } else if raw.starts_with('{') || raw.starts_with("new byte[]") {
        raw.split_once('{')
            .and_then(|(_, inner)| inner.strip_suffix('}'))
    } else {
        None
    };
    elements.is_some_and(|list| {
        let elements = top_level_args(list);
        !elements.is_empty()
            && elements.iter().all(|element| {
                let element = element.trim_start_matches("(byte)").trim();
                let element = element.strip_suffix(".toByte()").unwrap_or(element);
                is_integer(element) || element.starts_with('\'')
            })
    })
}

/// The identifiers of a piece of code, as written.
fn words(code: &str) -> impl Iterator<Item = &str> {
    code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
}

/// True when the text names a cryptographic or system generator type
/// or constructor.
fn is_secure_type(word: &str) -> bool {
    matches!(
        word,
        "SecureRandom"
            | "SystemRandom"
            | "RandomNumberGenerator"
            | "RNGCryptoServiceProvider"
            | "OsRng"
            | "ThreadRng"
            | "thread_rng"
    )
}

/// The generator class of an expression: the type or constructor it
/// spells, or one of the platform's generator objects.
fn classify(code: &str) -> Generator {
    let required = code.trim().starts_with("require(") && code.contains("crypto");
    // The callee side only: arguments do not name the generator.
    let code = code.split(['"', '\'']).next().unwrap_or("").trim();
    let code = code.trim_end_matches(';').trim_end();
    let constructed = code.contains('(') || code.starts_with("new ");
    let head = code.split('(').next().unwrap_or("");
    let secure = words(code).any(is_secure_type)
        || matches!(
            code,
            "secrets"
                | "crypto"
                | "webcrypto"
                | "window.crypto"
                | "self.crypto"
                | "globalThis.crypto"
                | "crypto.webcrypto"
                | "rand.Reader"
                | "getrandom"
        )
        || head.trim_end() == "rand::rng"
        || required;
    if secure {
        return Generator::Secure;
    }
    let tokens = tokenize(code);
    let joined = tokens.join("");
    let weak = (constructed && tokenize(head).last().is_some_and(|last| last == "random"))
        // The static non-cryptographic generators.
        || code == "Random"
        || [
            "threadlocalrandom",
            "randomshared",
            "randomdefault",
            "mt19937",
            "randnewsource",
        ]
        .iter()
        .any(|name| joined.contains(name));
    if weak {
        Generator::Weak
    } else {
        Generator::Unknown
    }
}

/// The names typed with a system generator: `SecureRandom rng`,
/// `rng: SecureRandom`, `rng: &mut OsRng`. A name also typed `Random`
/// somewhere in the file is not one.
fn secure_typed(text: &str) -> HashSet<String> {
    let names_of = |types: &[&str]| {
        let mut names = HashSet::new();
        for kind in types {
            for (at, matched) in text.match_indices(kind) {
                let before = &text[..at];
                // A whole word only.
                if before.ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let after = &text[at + matched.len()..];
                if after.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let after = after.trim_start_matches([' ', '\t', '?']);
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    names.insert(name);
                }
                let before = before.trim_end_matches([' ', '\t']);
                let before = before.strip_suffix("mut").unwrap_or(before);
                let before = before.trim_end_matches([' ', '\t', '&']);
                if let Some(head) = before.strip_suffix(':') {
                    let name = last_word(head);
                    if !name.is_empty() {
                        names.insert(name.to_string());
                    }
                }
            }
        }
        names
    };
    let mut secure = names_of(&[
        "SecureRandom",
        "RandomNumberGenerator",
        "OsRng",
        "ThreadRng",
    ]);
    if !secure.is_empty() {
        for name in names_of(&["Random"]) {
            secure.remove(&name);
        }
    }
    secure
}

/// True when an occurrence of a buffer name, between `before` and
/// `after`, reads or passes on its content.
fn reads_content(before: &str, after: &str) -> bool {
    let after = after.trim_start();
    if let Some(member) = after.strip_prefix('.')
        && ["length", "len", "size", "Length", "byteLength"].contains(
            &member
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap_or(""),
        )
    {
        return false;
    }
    let before = before.trim_end();
    if before.ends_with('.') && !before.ends_with("this.") && !before.ends_with("self.") {
        return false;
    }
    ![
        "len(",
        "sizeof(",
        "sizeof",
        "cap(",
        "memset(",
        "Arrays.fill(",
    ]
    .iter()
    .any(|head| before.ends_with(head))
}

/// True when a copy source holds only what the code writes: a
/// literal, or an allocation no one has written yet.
fn is_constant_source(value: &str) -> bool {
    let value = value.trim().trim_end_matches(';').trim_end();
    if value.starts_with(['"', '\'', '{', '['])
        || value.starts_with("b\"")
        || value.starts_with("b'")
        || value.contains("new byte[] {")
        || value.contains("byte{")
        || value.starts_with("new byte[")
        || value.starts_with("new char[")
        || value.starts_with("new Uint8Array(")
        || value.starts_with("new Array(")
        || value.starts_with("vec![")
    {
        return true;
    }
    let sized = |prefix: &str| value.starts_with(prefix) && value.ends_with(')');
    [
        "Buffer.alloc(",
        "make([]byte",
        "bytes(",
        "bytearray(",
        "ByteArray(",
        "byteArrayOf(",
        "Buffer.from('",
        "Buffer.from(\"",
        "Buffer.from([",
    ]
    .iter()
    .any(|prefix| sized(prefix))
}

/// The names a Go file imports `math/rand` under.
fn math_rand_names(text: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    if !text.contains("\"math/rand") {
        return names;
    }
    for line in text.lines() {
        let line = line.trim().trim_start_matches("import ").trim();
        if let Some((alias, path)) = line.split_once('"')
            && path.starts_with("math/rand")
        {
            let alias = alias.trim();
            names.insert(if alias.is_empty() { "rand" } else { alias }.to_string());
        }
    }
    names
}

/// Split a declaration on its first top-level `=`.
pub(crate) fn split_declaration(raw: &str) -> Option<(&str, &str)> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut previous = ' ';
    let mut chars = raw.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '=' if depth == 0 => {
                let next = chars.peek().map(|(_, c)| *c).unwrap_or(' ');
                if next != '=' && !"=<>!+-*/%&|.".contains(previous) {
                    return Some((&raw[..index], &raw[index + 1..]));
                }
            }
            _ => {}
        }
        previous = ch;
    }
    None
}

/// The name a declaration's left side binds: `byte[] iv`,
/// `val iv: ByteArray`, `iv :`, `unsigned char iv[16]`, `this.iv`.
fn declared_name(left: &str) -> &str {
    let mut head = left.trim();
    // A type annotation or Go's `:=`.
    if let Some(colon) = head.find(':')
        && !head[colon..].starts_with("::")
    {
        head = head[..colon].trim_end();
    }
    while head.ends_with(']') {
        match head.rfind('[') {
            Some(open) => head = head[..open].trim_end(),
            None => break,
        }
    }
    last_word(head)
}

/// The last identifier of an expression.
pub(crate) fn last_word(raw: &str) -> &str {
    raw.trim_end()
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("")
}

/// The buffer an argument passes: a name, through reference
/// decorations, indexing and `this.`/`self.`/`@`.
fn buffer_name(arg: &str) -> Option<&str> {
    let mut rest = arg.trim();
    while let Some(stripped) = ["&", "*", "mut ", "ref ", "out ", "this.", "self.", "@"]
        .iter()
        .find_map(|prefix| rest.strip_prefix(prefix))
    {
        rest = stripped.trim_start();
    }
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    let starts_a_name = name
        .chars()
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_');
    let tail = tail.trim_start();
    (starts_a_name && (tail.is_empty() || tail.starts_with('[') || tail.starts_with(".as_mut")))
        .then_some(name)
}

/// True when the name says it holds a key or a password.
fn says_key(name: &str) -> bool {
    tokenize(name).iter().any(|t| {
        matches!(
            t.as_str(),
            "key" | "secret" | "pwd" | "password" | "passphrase"
        )
    })
}

/// The one name an expression reads: `IV`, `&IV`, `self::IV`,
/// `IV[:8]`, `IV.getBytes()`, `IV.copyOf(8)`.
fn named_value(expr: &str) -> Option<&str> {
    let mut rest = expr.trim().trim_end_matches(';');
    while let Some(stripped) = [
        "&", "*", "mut ", "this.", "this->", "$this->", "self.", "self::", "static::", "$", "@",
    ]
    .iter()
    .find_map(|prefix| rest.strip_prefix(prefix))
    {
        rest = stripped.trim_start();
    }
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_')
    {
        return None;
    }
    let converted = tail.strip_prefix('.').is_some_and(|member| {
        let method = member
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        [
            "as_bytes",
            "as_ref",
            "b",
            "bytes",
            "clone",
            "copyOf",
            "copyOfRange",
            "data",
            "encode",
            "getBytes",
            "into",
            "slice",
            "subarray",
            "substring",
            "toByteArray",
            "toString",
            "to_vec",
        ]
        .contains(&method)
    });
    (tail.is_empty() || tail.starts_with('[') || converted).then_some(name)
}

/// The method name of a callee, folded: lowercase, no underscores.
fn last_segment(callee: &str) -> String {
    last_word(callee).replace('_', "").to_ascii_lowercase()
}

/// The text before a callee's method name.
pub(crate) fn receiver_of(callee: &str) -> &str {
    let callee = callee.trim_end();
    let head = &callee[..callee.len() - last_word(callee).len()];
    let head = head.trim_end().trim_end_matches(['.', ':', '>', '-', '?']);
    head.strip_suffix("new").map_or(head, |rest| {
        if rest.is_empty() || rest.ends_with(char::is_whitespace) {
            rest.trim_end()
        } else {
            head
        }
    })
}

/// The final invocation of a call node's text.
pub(crate) fn invocation(raw: &str, start: usize) -> Option<Invocation<'_>> {
    let mut open: Vec<usize> = Vec::new();
    let mut last: Option<(usize, usize)> = None;
    let mut quote: Option<char> = None;
    for (index, ch) in raw.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' => open.push(index),
            ')' => {
                if let Some(at) = open.pop()
                    && open.is_empty()
                {
                    last = Some((at, index));
                }
            }
            _ => {}
        }
    }
    let (from, to) = last?;
    Some(Invocation {
        callee: raw[..from].trim_end(),
        args: &raw[from + 1..to],
        offset: start,
    })
}

/// An argument list split on its top-level commas.
pub(crate) fn top_level_args(args: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut from = 0usize;
    for (index, ch) in args.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(args[from..index].trim());
                from = index + 1;
            }
            _ => {}
        }
    }
    if !args[from..].trim().is_empty() {
        out.push(args[from..].trim());
    }
    out
}
