#!/usr/bin/env python3
"""PreToolUse: block a tool call that would read or write a secret file (2026-11-04, issue #284 item 2).

The policy is config/secret-deny.toml, rendered by bin/render-secret-deny into config/secret_deny_policy.json, which
this hook reads (found from this file's realpath: <repo>/claude/hooks/ -> <repo>/config/; SECRET_DENY_POLICY overrides
it). docs/secret-deny.md says what is enforced where and the honest limits.

What it inspects: Read/Edit/MultiEdit/Write/NotebookEdit `file_path`/`notebook_path`; Grep `path` and `glob`; a Bash
`command` or Codex `cmd` (shlex tokens, `<file`, `--x=file`, `a:b` parts, `~`/`~user`/`$HOME`/`${HOME}`, glob tokens; every word, the
lines of a `*** Begin Patch` block included, since the shell runs them); Codex `apply_patch` file headers (`*** Add|Update|
Delete File:`, `*** Move to:`) in any string of a non-file tool's input, and only for a genuine patch payload (SHELL_TOOLS,
PATCH_TOOLS, patch_payload) is a patch block's body left out of the shell words. Glob
is not gated (it returns names only). Each candidate path is evaluated as given, absolutized against the payload's `cwd`,
and as its realpath, separately: the call is blocked when ANY candidate matches a deny pattern and no allow pattern
matches that same candidate. A pattern ending in `/**` also denies its directory (`grep -r x ~/.ssh`, `tar c ~/.ssh`).

A Bash command's literal words are all checked first (cheap), then the glob words without `**`, then those with it.
Each glob word (`*`, `?`, `[...]` or `{a,b}`) is expanded against the filesystem by the hook's own segment-by-segment
walk (os.scandir; a wildcard never matches a leading `.`; a `**` segment is zero or more non-hidden directory levels, as
zsh and bash's globstar expand it; a symlinked directory a wildcard reaches is not entered, so `/proc/*/root` loops end,
but the link itself is checked as a path, so `d -> ~/.ssh` hits `~/.ssh`; a final match may be a symlink and is checked
through its realpath), and each match checked as a path. The walk is bounded for the whole call: MAX_GLOB_SCAN directory
entries, MAX_GLOB_HITS matches per word and GLOB_S seconds. When nothing matches, or the walk was cut short (a bound, or
a symlinked directory skipped), the pattern itself is checked: it blocks when some path could match it and a deny
pattern and no allow pattern, under two rules that keep code and regexes from tripping it: the hidden-file rule (a
wildcard never consumes a leading `.`) and pinning (the token's wildcards may not stand in for a deny pattern's literal
text; a cheap test on the token's literals, `**/` read as "" or `/`, skips the rules it cannot spell). So every word gets
at least that check, `cat ~/.ssh/id_*` and `find . -name '*.key'` block, while `echo *` and `grep 'a.*'`
pass (an absolute deep miss that finishes under the shared glob budget also passes via the pattern check; one
truncated by that budget fails closed). A glob word gets WORD_S on its first try within a shared FIRST_PASS_S cap; one that runs longer is set aside
(cached) and retried after every other word: pattern-only first, then a real walk with remaining budget when the
pattern cannot decide (broad globs such as `id_*` / `*` need the walk to catch `id_rsa` / `server.key` on disk).
If that walk cannot run, times out, or is truncated by the shared GLOB_S / scan bound (completing slow dummies
can start and exhaust GLOB_S under WORD_S while FIRST_PASS_S == GLOB_S, or burn MAX_GLOB_SCAN before a later
secret glob — relative/cwd or absolute/tilde-expanded), the call fails closed. Absolute deep globs whose walk
was not truncated by that shared budget still fall back to the pattern check (intentional allow when the
pattern is clean; a truncated walk never cache-allows). Eight crafted slow words used to spend 8×WORD_S
and fail the call open before a later `cat ~/.ssh/id_*` (docs/secret-deny.md C7, 2026-11-04); the first-pass
cap and set-aside retry close that: a word that times out twice, an OutOfTime while glob words remain unchecked,
a set-aside word whose pattern-only check is inconclusive with no walk budget left, a deferred walk truncated
by GLOB_S / MAX_GLOB_SCAN / MAX_GLOB_HITS, or a first-pass glob (relative/cwd or absolute/tilde) truncated the
same way, fails closed (blocks) instead of allowing. `_glob_budget_hit` is sticky across brace alternatives
inside one word (`{,id_*}` must not clear a prior truncate).

Grep (2026-11-04): Claude's Grep runs ripgrep with `--hidden`, so it reads dotfiles and descends into `~/.ssh`. Its root
(`path`, else the cwd) is walked breadth-first (bounded: depth, entries, time shared by every root; VCS dirs and
node_modules skipped); every distinct directory the root may name is walked, as concrete() gives a file's forms
(2026-11-06: `link/..` searches beside link's target, a normalizing tool searches the normalized path), and the
call blocks when a denied file under one is one the `glob` and `type` let through, as ripgrep combines them (the last
matching glob decides; a positive glob reads a file whatever the `type`; a known `type`, as its file names, filters only
the files no positive glob decides; its names are RG_TYPES unioned with `rg --type-list` of the rg on PATH), naming the
file and how to leave it out. When the walk hits a bound it fails open,
except for a root that contains a home-level deny
(`~`, `/home`, `/`), which blocks. `.gitignore` is not consulted, so a gitignored `.env` still blocks a whole-project Grep
(the price of not parsing ignore files). Only when the root does not exist or the walk was cut short is the glob also
checked as a pattern (pinning, no hidden-file rule): then `glob: ".env*"` blocks and `"*.py"` passes.

Block: exit 2 with one line on stderr naming the rule and docs/secret-deny.md (Claude and Codex both block on 2).
Fail open: bad stdin, a missing or corrupt policy, or any exception exits 0 with a short stderr notice, so a bug never
turns into a block on every Read. SECRET_DENY_OFF=1 (operator's environment) turns it off.

Runs under Python 3.9 (macOS /usr/bin/python3): no tomllib, no `match`, no runtime `X | Y` types.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

sys.dont_write_bytecode = True

DOC = "docs/secret-deny.md"
FILE_TOOLS = {
    "Read": ("file_path",),
    "Edit": ("file_path",),
    "MultiEdit": ("file_path",),
    "Write": ("file_path",),
    "NotebookEdit": ("notebook_path", "file_path"),
    "NotebookRead": ("notebook_path", "file_path"),
}
UNGATED = {"Glob"}
# Tools whose `command` / `cmd` a shell runs: every word of it is analyzed, `*** Begin Patch` regions included. Codex's
# names are listed too (an extra name only makes the hook check more).
SHELL_TOOLS = {"Bash", "shell", "local_shell", "exec_command", "unified_exec", "shell_command", "container.exec"}
COMMAND_KEYS = ("command", "cmd")
PATCH_TOOLS = {"apply_patch", "ApplyPatch"}   # Codex's patch tool: its patch regions are data, only headers are paths
MAX_TOKEN = 4096        # PATH_MAX; a longer token is a heredoc body or data, not a path
MAX_TOKENS = 20000
MAX_GLOB_HITS = 500       # matches checked per Bash glob word; past it the word's pattern is checked too
MAX_GLOB_SCAN = 20000     # directory entries the Bash glob walk may read in one call
GLOB_S = 2.0              # Bash glob walk time in one call (inside BUDGET_S); past it every glob word gets the pattern check
GLOB_MARGIN_S = 3.0       # BUDGET_S time the glob walk always leaves for the checks that follow it
WORD_S = 1.0              # one Bash glob word's first try; past it the word waits until every other word is checked
FIRST_PASS_S = 2.0        # shared first-pass WORD_S budget across all Bash glob words (inside BUDGET_S)
MAX_BRACE = 64
MAX_STATES = 200000     # product-automaton budget; exhausting it counts as an overlap (blocks)
BUDGET_S = 8.0          # whole-call analysis budget; past it the hook fails open (except Bash glob: fail closed)
WALK_S = 4.0            # Grep root walk budget (inside BUDGET_S); past it the walk counts as truncated
MAX_WALK_DEPTH = 6      # directory levels below a Grep root
MAX_WALK_ENTRIES = 20000
WALK_SKIP = {".git", ".svn", ".hg", ".bzr", ".jj", ".sl", "node_modules"}   # Grep's VCS exclusions, plus node_modules
PATCH_BEGIN = re.compile(r"^\*\*\* Begin Patch[ \t]*$", re.MULTILINE)
PATCH_END = re.compile(r"^\*\*\* End Patch[ \t]*$", re.MULTILINE)
PATCH_HEADER = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to):[ \t]*(.+?)[ \t]*$", re.MULTILINE)
BRACE_GROUP = re.compile(r"\{[^{}\"': ]*(?:,|\.\.)[^{}\"': ]*\}")
GLOB_CHARS = set("*?[")


# ---- glob patterns: atoms, a regex for concrete paths, an NFA for pattern overlap ----------------------------------
LIT, QM, STAR, DSTAR, DSLASH = range(5)   # literal char, ?, * (no /), ** (any, / included), **/ ("" or ".*/")


class OutOfTime(Exception):
    pass


class WordOutOfTime(Exception):
    """One Bash glob word's own budget (WORD_S) ran out: the word is set aside and retried after every other word."""


class GlobBudgetExceeded(Exception):
    """Bash glob analysis could not finish within budget: fail closed (an unchecked word may name a secret)."""

    def __init__(self, word: str = ""):
        self.word = word
        Exception.__init__(self, "glob analysis budget exceeded%s" % ((" on %s" % word) if word else ""))


# Sentinel in Checker._words: word was set aside after WordOutOfTime; deferred retry clears it.
_SET_ASIDE = object()

_DEADLINE = [float("inf")]
_WORD_DEADLINE = [float("inf")]


def tick() -> None:
    now = time.monotonic()
    if now > _DEADLINE[0]:
        raise OutOfTime("analysis took longer than %.0f s" % BUDGET_S)
    if now > _WORD_DEADLINE[0]:
        raise WordOutOfTime()


def literal_prefix(ats: list) -> str:
    out = []
    for kind, c in ats:
        if kind != LIT:
            break
        out.append(c)
    return "".join(out)


def literal_runs(ats: list) -> list:
    """The runs of consecutive literal atoms."""
    runs, cur = [], []
    for kind, c in ats:
        if kind == LIT:
            cur.append(c)
        elif cur:
            runs.append("".join(cur))
            cur = []
    if cur:
        runs.append("".join(cur))
    return runs


def token_items(ats: list) -> list:
    """What a token can spell under pinning, item by item: a literal character; "\\x00" for `?` (it must take a character
    by a wildcard move, so it breaks a run); None for `**/`, which spells "" or a literal `/`. `*` and `**` drop out:
    under pinning they can only match "" inside a deny pattern's literal run. Under pinning every literal run of a deny
    pattern is spelled by consecutive token literal moves with only empty wildcard matches between them, so a run the
    token cannot spell (`spells`) rules the overlap out (2026-11-04: `f(**kw0)` in a heredoc cost 80 ms a word; a
    `**/node_modules/**` line of a .gitignore heredoc 0.1-0.7 s before `**/` was modelled here)."""
    out = []
    for kind, c in ats:
        if kind == LIT:
            out.append(c)
        elif kind == QM:
            out.append("\x00")
        elif kind == DSLASH:
            out.append(None)
    return out


def spells(items: list, run: str) -> bool:
    """True when `run` is a substring of some string the items spell (each None as "" or "/"). Sound for pinning: it
    answers False only when no choice of the `**/` items puts `run` among the token's consecutive literals."""
    n = len(items)

    def close(states):
        todo = list(states)
        seen = set(states)
        while todo:
            j = todo.pop()
            if j < n and items[j] is None and j + 1 not in seen:
                seen.add(j + 1)
                todo.append(j + 1)
        return seen

    states = close(range(n + 1))
    for ch in run:
        states = close({j + 1 for j in states if j < n and (items[j] == ch or (items[j] is None and ch == "/"))})
        if not states:
            return False
    return True


def atoms(pat: str, prefix: str = "") -> list:
    """`prefix` is taken literally (a cwd may hold glob characters). `[...]` becomes one `?`; policy patterns never
    hold one (render refuses it)."""
    out = [(LIT, c) for c in prefix]
    i, n = 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "*":
            j = i
            while j < n and pat[j] == "*":
                j += 1
            if j - i == 1:
                out.append((STAR, None))
                i = j
            elif j < n and pat[j] == "/":
                out.append((DSLASH, None))
                i = j + 1
            else:
                out.append((DSTAR, None))
                i = j
            continue
        if c == "?":
            out.append((QM, None))
        elif c == "[" and pat.find("]", i + 2) != -1:
            out.append((QM, None))
            i = pat.find("]", i + 2) + 1
            continue
        else:
            out.append((LIT, c))
        i += 1
    return out


def to_regex(ats: list, fold: bool):
    parts = []
    for kind, c in ats:
        if kind == LIT:
            parts.append(re.escape(c))
        elif kind == QM:
            parts.append("[^/]")
        elif kind == STAR:
            parts.append("[^/]*")
        elif kind == DSTAR:
            parts.append(".*")
        else:
            parts.append("(?:.*/)?")
    return re.compile("".join(parts), re.DOTALL | (re.IGNORECASE if fold else 0))


class Nfa:
    """States 0..n follow the atoms; `**/` adds one extra state. Transitions are (kind, char, target) with kind 'lit',
    'ns' (any char but /) or 'any'. With `dotfile`, a wildcard never consumes a `.` that starts a path segment (the
    shell's and ripgrep's hidden-file rule: `*.py` does not reach `.env.py`, `**/` does not enter `.ssh/`)."""

    def __init__(self, ats: list, dotfile: bool = False):
        self.dotfile = dotfile
        n = len(ats)
        self.eps = [[] for _ in range(n + 1)]
        self.trans = [[] for _ in range(n + 1)]
        self.final = n
        for i, (kind, c) in enumerate(ats):
            if kind == LIT:
                self.trans[i].append(("lit", c, i + 1))
            elif kind == QM:
                self.trans[i].append(("ns", None, i + 1))
            elif kind == STAR:
                self.trans[i].append(("ns", None, i))
                self.eps[i].append(i + 1)
            elif kind == DSTAR:
                self.trans[i].append(("any", None, i))
                self.eps[i].append(i + 1)
            else:
                m = len(self.eps)
                self.eps.append([])
                self.trans.append([("any", None, m), ("lit", "/", i + 1)])
                self.eps[i].extend([i + 1, m])

    def closure(self, states) -> frozenset:
        seen = set(states)
        todo = list(states)
        while todo:
            for t in self.eps[todo.pop()]:
                if t not in seen:
                    seen.add(t)
                    todo.append(t)
        return frozenset(seen)

    def literals(self, states):
        """The set of characters these states can take when all their transitions are literals, else None."""
        out = set()
        for s in states:
            for kind, c, _ in self.trans[s]:
                if kind != "lit":
                    return None
                out.add(c)
        return out

    def moves(self, state: int, ch: str, seg_start: bool = False) -> list:
        """[(target, kind)] for one character from one state (no epsilon closure)."""
        hidden = self.dotfile and seg_start and ch == "."
        out = []
        for kind, c, t in self.trans[state]:
            if kind == "lit":
                if c == ch:
                    out.append((t, kind))
            elif not hidden and (kind == "any" or ch != "/"):
                out.append((t, kind))
        return out

    def step(self, states, ch: str, seg_start: bool = False) -> frozenset:
        return self.closure({t for s in states for t, _ in self.moves(s, ch, seg_start)})


_NFAS = {}


def nfa(ats: list, dotfile: bool = False) -> Nfa:
    key = (tuple(ats), dotfile)
    m = _NFAS.get(key)
    if m is None:
        m = _NFAS[key] = Nfa(ats, dotfile)
    return m


def nonempty(include: list, exclude: list, dotfile_first: bool = False, pin_first: bool = False) -> bool:
    """True when some string matches every atom list in `include` and none in `exclude`. The include side runs as a
    product of NFA state tuples, the exclude side as subsets, so the answer is exact; a blown budget answers True.

    `dotfile_first` gives include[0] the hidden-file rule (it is a shell or ripgrep glob). `pin_first` (with two
    include lists) forbids a wildcard of include[0] from consuming a character that include[1] matches with a literal:
    a glob token must spell a denied name itself (`id_*` reaches no `id_rsa`, `*` reaches no `x.key`), while a deny
    wildcard still lets a token reach into a denied directory (`~/.ssh/id_*` against `~/.ssh/**`)."""
    inc = [nfa(a, dotfile_first and i == 0) for i, a in enumerate(include)]
    exc = [nfa(a) for a in exclude]
    k = len(inc)
    pin = pin_first and k >= 2
    alphabet = {c for a in list(include) + list(exclude) for kind, c in a if kind == LIT}
    alphabet.update(("/", ".", "\x00"))   # "\x00" stands for every other character (never a pattern literal)

    def close(tup):
        out = [()]
        for i, st in enumerate(tup):
            out = [o + (c,) for o in out for c in inc[i].closure({st})]
        return out

    start_inc = frozenset(close((0,) * k))
    start = (start_inc, tuple(m.closure({0}) for m in exc), True)
    seen = {start}
    todo = [start]
    while todo:
        tick()
        tuples, ex, seg = todo.pop()
        if any(all(t[i] == inc[i].final for i in range(k)) for t in tuples) and not any(
                m.final in ex[j] for j, m in enumerate(exc)):
            return True
        # Only characters every include machine can take here: a literal-only state set narrows it to its literals.
        chars = alphabet
        for i in range(k):
            lits = inc[i].literals({t[i] for t in tuples})
            if lits is not None:
                chars = lits if chars is alphabet else chars & lits
        for ch in chars:
            nxt_t = set()
            for t in tuples:
                combos = [((), False, False)]   # (targets so far, first is a wildcard move, second is a literal move)
                for i in range(k):
                    moves = inc[i].moves(t[i], ch, seg)
                    combos = [(tg + (to,), w or (i == 0 and kind != "lit"), l or (i == 1 and kind == "lit"))
                              for tg, w, l in combos for to, kind in moves]
                for tg, w, l in combos:
                    if pin and w and l:
                        continue
                    nxt_t.update(close(tg))
            if not nxt_t:
                continue
            nxt = (frozenset(nxt_t), tuple(m.step(ex[j], ch, seg) for j, m in enumerate(exc)), ch == "/")
            if nxt in seen:
                continue
            if len(seen) >= MAX_STATES:
                return True
            seen.add(nxt)
            todo.append(nxt)
    return False


# ---- the policy ---------------------------------------------------------------------------------------------------
def home_forms() -> list:
    home = os.path.expanduser("~").rstrip("/") or "/"
    forms = [home]
    try:
        real = os.path.realpath(home)
        if real not in forms:
            forms.append(real)
    except OSError:
        pass
    return forms


def absolute_forms(pat: str, homes: list) -> list:
    """A policy pattern as absolute-path globs: `~/x` per home form, `/x` as is, `**/x` as is, a bare `x` as `**/x`."""
    if pat.startswith("~/"):
        return [h.rstrip("/") + pat[1:] for h in homes]
    if pat.startswith("/") or pat.startswith("**/"):
        return [pat]
    return ["**/" + pat]


class Rule:
    def __init__(self, name: str, glob_str: str, fold: bool):
        self.name = name
        self.atoms = atoms(glob_str.lower() if fold else glob_str)
        self.regex = to_regex(self.atoms, fold)
        self.prefix = literal_prefix(self.atoms)
        self.runs = literal_runs(self.atoms)
        seg_start = 0
        for idx, (k, c) in enumerate(self.atoms):
            if k == DSLASH or (k == LIT and c == "/"):
                seg_start = idx + 1
        last_seg = self.atoms[seg_start:]
        self.dot_exact = bool(last_seg) and last_seg[0] == (LIT, ".") and all(k == LIT for k, _ in last_seg)
        if last_seg and last_seg[0] == (LIT, ".") and not self.dot_exact:
            run = []
            for k, c in last_seg[1:]:
                if k != LIT:
                    break
                run.append(c)
            self.dot_run = "".join(run)
        else:
            self.dot_run = None


class Policy:
    def __init__(self, deny: list, allow: list, homes=None, fold=None):
        if fold is None:
            fold = sys.platform == "darwin"   # APFS is case-insensitive: `.ENV` opens `.env`
        self.fold = fold
        self._verdicts = {}
        self._overlaps = {}
        homes = homes if homes is not None else home_forms()
        self.deny = []
        self.allow = []
        for pat in deny:
            for g in absolute_forms(pat, homes):
                self.deny.append(Rule(pat, g, fold))
                if g.endswith("/**") and len(g) > 3:   # `dir/**` also denies the directory itself (a Grep or tar root)
                    self.deny.append(Rule(pat, g[:-3], fold))
        for pat in allow:
            for g in absolute_forms(pat, homes):
                self.allow.append(Rule(pat, g, fold))
        # One alternation of every deny regex: a cheap first test for the Grep walk's many paths.
        self.any_deny = re.compile("|".join("(?:%s)" % r.regex.pattern for r in self.deny),
                                   re.DOTALL | (re.IGNORECASE if fold else 0))
        # Where each absolute deny rule lives: the directory holding its first wildcard, or a literal path's parent.
        # A Grep root at or above one of these (`~`, `/home`, `/`) can reach that secret.
        self.anchors = []
        for r in self.deny:
            if not r.prefix.startswith("/"):
                continue
            whole = len(r.prefix) == len(r.atoms)
            anchor = os.path.dirname(r.prefix) if whole else r.prefix.rsplit("/", 1)[0]
            anchor = anchor or "/"
            if anchor not in [a for a, _ in self.anchors]:
                self.anchors.append((anchor, r.name))

    def anchor_under(self, root: str):
        """(anchor, rule name) of an absolute deny rule whose anchor is `root` or lies below it, or None."""
        key = root.lower() if self.fold else root
        base = key.rstrip("/") + "/"
        for anchor, name in self.anchors:
            if anchor == key or anchor.startswith(base):
                return anchor, name
        return None

    def verdict(self, path: str):
        """The deny rule name a concrete absolute path hits, or None (no deny, or an allow matches this path)."""
        if any(r.regex.fullmatch(path) for r in self.allow):
            return None
        for r in self.deny:
            if r.regex.fullmatch(path):
                return r.name
        return None

    def denying_rules(self, path: str) -> list:
        """Every deny rule name a concrete absolute path hits; empty when an allow matches it (issue #1305)."""
        if any(r.regex.fullmatch(path) for r in self.allow):
            return []
        names = []
        for r in self.deny:
            if r.name not in names and r.regex.fullmatch(path):
                names.append(r.name)
        return names

    def pattern_verdict(self, glob_str: str, prefix: str = "", dotfile: bool = True):
        """The deny rule name some path matching the glob (`prefix` taken literally) could hit with no allow covering
        it, or None. `dotfile` applies the shell's hidden-file rule; Grep's ripgrep runs with `--hidden`, so not there."""
        key = (glob_str, prefix, dotfile)
        if key not in self._verdicts:
            self._verdicts[key] = self._pattern_verdict(glob_str, prefix, dotfile)
        return self._verdicts[key]

    def _pattern_verdict(self, glob_str: str, prefix: str, dotfile: bool = True):
        ats = atoms(glob_str.lower() if self.fold else glob_str, prefix.lower() if self.fold else prefix)
        lead = literal_prefix(ats)
        items = token_items(ats)
        allows = [r.atoms for r in self.allow]
        for r in self.deny:
            if not (lead.startswith(r.prefix) or r.prefix.startswith(lead)):
                continue   # their fixed leading text differs: no common path
            if not all(spells(items, run) for run in r.runs):
                continue   # the token cannot spell this rule's literal text (pinning, see nonempty)
            if nonempty([ats, r.atoms], allows, dotfile_first=dotfile, pin_first=True):
                return r.name
        return None

    def can_overlap_deny(self, glob_str: str, prefix: str = "") -> bool:
        """True when some path matching `glob_str` (with literal `prefix`) could hit a deny rule without being
        covered by an allow rule (unpinned). Used to skip capped filesystem walks for promoted git pathspecs
        whose tail cannot name a secret (`**/*.py`, `**/*.md`) while keeping walks for all-wildcard and
        dotfile-matching tails (`**`, `**/*env`, `**/*env.local`)."""
        key = (glob_str, prefix)
        if key not in self._overlaps:
            self._overlaps[key] = self._can_overlap_deny(glob_str, prefix)
        return self._overlaps[key]

    def _can_overlap_deny(self, glob_str: str, prefix: str) -> bool:
        ats = atoms(glob_str.lower() if self.fold else glob_str, prefix.lower() if self.fold else prefix)
        lead = literal_prefix(ats)
        items = token_items(ats)
        allows = [r.atoms for r in self.allow]
        for r in self.deny:
            if not (lead.startswith(r.prefix) or r.prefix.startswith(lead)):
                continue
            if nonempty([ats, r.atoms], allows, dotfile_first=True, pin_first=False):
                return True
            if r.dot_exact or (r.dot_run is not None and (not r.dot_run or spells(items, r.dot_run))):
                if nonempty([ats, r.atoms], allows, dotfile_first=False, pin_first=False):
                    return True
        return False


def policy_path() -> str:
    env = os.environ.get("SECRET_DENY_POLICY")
    if env:
        return env
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    return os.path.join(root, "config", "secret_deny_policy.json")


def load_policy(path=None) -> Policy:
    with open(path or policy_path(), encoding="utf-8") as f:
        data = json.load(f)
    deny, allow = data.get("deny"), data.get("allow")
    for name, lst in (("deny", deny), ("allow", allow)):
        if not isinstance(lst, list) or not all(isinstance(x, str) and x for x in lst):
            raise ValueError("policy field %r is not a list of strings" % name)
    if not deny:
        raise ValueError("policy has no deny patterns")
    return Policy(deny, allow)


# ---- candidates -----------------------------------------------------------------------------------------------------
def expand_home(s: str) -> str:
    home = os.path.expanduser("~")
    s = s.replace("${HOME}", home).replace("$HOME", home)
    if s == "~" or s.startswith("~/"):
        s = home + s[1:]
    elif s.startswith("~"):
        try:
            s = os.path.expanduser(s)   # `~user/...`: that user's home (unchanged when there is no such user)
        except (KeyError, ValueError, OSError):
            pass
    return s


def is_glob(s: str) -> bool:
    return bool(GLOB_CHARS.intersection(s)) or bool(BRACE_GROUP.search(s))


def expand_braces(s: str) -> list:
    """The shell's (and ripgrep's) `{a,b}` alternatives, innermost group first. A `{1..3}` range, or more than
    MAX_BRACE results, becomes `*` instead: a superset, so a token can only block more."""
    done, todo = [], [s]
    while todo:
        cur = todo.pop()
        m = BRACE_GROUP.search(cur)
        if not m:
            done.append(cur)
            continue
        body = m.group()[1:-1]
        alts = body.split(",") if "," in body else ["*"]
        todo.extend(cur[:m.start()] + a + cur[m.end():] for a in alts)
        if len(done) + len(todo) > MAX_BRACE:
            prev = None
            while prev != s:
                prev, s = s, BRACE_GROUP.sub("*", s)
            return [s]
    return done


def concrete(path: str, cwd: str) -> list:
    out = []
    if os.path.isabs(path):
        out.append(path)
    joined = os.path.join(cwd, path)
    full = os.path.normpath(joined)
    out.append(full)
    try:
        # Both realpaths: the kernel opens `link/../x` beside link's target (realpath of the unnormalized join,
        # Codex review on PR 289), while a tool that normalizes `..` by text first opens the normalized path,
        # which may itself be a symlink to a secret (adversary on PR 289). Checking more paths only blocks more.
        out.append(os.path.realpath(joined))
        out.append(os.path.realpath(full))
    except (OSError, ValueError):
        pass
    seen = []
    for p in out:
        if p not in seen:
            seen.append(p)
    return seen


_scandir = os.scandir   # the Bash glob walk's directory reader (a test replaces it with a synthetic tree)
_SEG_RX = {}


def seg_regex(seg: str):
    rx = _SEG_RX.get(seg)
    if rx is None:
        rx = _SEG_RX[seg] = re.compile(fnmatch.translate(seg))
    return rx


class Checker:
    def __init__(self, policy: Policy, cwd: str):
        self.policy = policy
        self.cwd = cwd
        try:
            real = os.path.realpath(cwd)
        except (OSError, ValueError):
            real = cwd
        self.cwds = [cwd] if real == cwd else [cwd, real]
        self._words = {}
        self.deferred = []       # glob words whose WORD_S ran out, retried after every other word
        self._aside_count = {}   # times a glob word was set aside; a second time fails closed
        self._scanned = 0        # directory entries the glob walk has read in this call
        self._glob_until = None  # the glob walk's deadline, set on its first use
        self._glob_budget_hit = False  # True when expand truncated on GLOB_S / MAX_GLOB_SCAN / MAX_GLOB_HITS

    def path(self, raw: str):
        """(rule, shown path) for a literal path, or None."""
        if not raw or len(raw) > MAX_TOKEN or "\x00" in raw:
            return None
        p = expand_home(raw)
        for cand in concrete(p, self.cwd):
            hit = self.policy.verdict(cand)
            if hit:
                return hit, cand
        return None

    def glob(self, raw: str, match_dotfiles: bool = False):
        """(rule, shown) for a glob: filesystem matches checked as paths; with none, the pattern itself."""
        if not raw or len(raw) > MAX_TOKEN or "\x00" in raw:
            return None
        # Reset once per word, not per brace alternative: a later empty alt (`{,id_*}`) must not
        # clear a truncate flag set while walking an earlier secret alt (Security HIGH, PR 413 tip).
        self._glob_budget_hit = False
        for pat in expand_braces(expand_home(raw)):
            found = self._glob_one(raw, pat, match_dotfiles=match_dotfiles)
            if found:
                return found
        return None

    def expand(self, base: str, segs: list, state: dict, match_dotfiles: bool = False):
        """(path, is_match) under `base` (taken literally) for the glob segments, depth first and lazily, as the shell
        expands them: a wildcard segment never matches a leading `.` (unless `match_dotfiles` is True for git pathspec
        wildcards, which match dotfiles while skipping `.git/`); a literal segment is joined as is (and followed, as
        the shell does); a `**` segment is zero or more non-hidden directory levels (zsh's default, bash's globstar;
        2026-11-04), and as the last segment every non-hidden entry below. A directory a wildcard or `**` reaches is
        entered only when it is not a symlink (`/proc/*/root` and `a -> ..` loop); such a symlink is yielded with
        is_match False, so the caller checks the link itself (its realpath: `d -> ~/.ssh` hits `~/.ssh`), and the walk
        is marked incomplete. A final match may be a symlink (the caller checks its realpath). Every entry read counts
        against MAX_GLOB_SCAN and the call's GLOB_S deadline; hitting either sets state["complete"] False."""
        if self._glob_until is None:
            self._glob_until = min(time.monotonic() + GLOB_S, _DEADLINE[0] - GLOB_MARGIN_S)
        until = self._glob_until
        stack = [(base, 0)]
        seen = set()
        while stack:
            d, i = stack.pop()
            if (d, i) in seen:
                continue
            seen.add((d, i))
            seg = segs[i]
            last = i == len(segs) - 1
            if not GLOB_CHARS.intersection(seg):
                self._scanned += 1
                if self._scanned > MAX_GLOB_SCAN or time.monotonic() > until:
                    state["complete"] = False
                    self._glob_budget_hit = True
                    tick()   # WordOutOfTime / OutOfTime when those deadlines also elapsed
                    return
                p = os.path.join(d, seg)
                if last:
                    if os.path.lexists(p):
                        yield p, True
                elif os.path.isdir(p):
                    stack.append((p, i + 1))
                continue
            rec = seg == "**"
            rx = None if rec else seg_regex(seg)
            dot = match_dotfiles or seg.startswith(".")
            found, sub, links = [], [], []
            if rec and last and i > 0:
                found.append(d.rstrip("/") + "/")   # bash's `a/**` lists `a/` itself
            try:
                it = _scandir(d)
            except OSError:
                it = None
            if it is not None:
                try:
                    with it:
                        for e in it:   # reading can fail midway (EACCES on /proc/1/map_files): the shell sees no more
                            self._scanned += 1
                            if self._scanned > MAX_GLOB_SCAN or time.monotonic() > until:
                                state["complete"] = False
                                self._glob_budget_hit = True
                                tick()   # WordOutOfTime / OutOfTime when those deadlines also elapsed
                                return
                            name = e.name
                            if match_dotfiles and name == ".git":
                                continue
                            if (name[:1] == "." and not dot) or (rx is not None and not rx.match(name)):
                                continue
                            p = os.path.join(d, name)
                            if last and not rec:
                                found.append(p)
                                continue
                            try:
                                if e.is_symlink():
                                    if last:
                                        found.append(p)
                                    elif e.is_dir():   # follows the link: only a link to a directory is one to enter
                                        state["complete"] = False
                                        links.append(p)
                                elif e.is_dir(follow_symlinks=False):
                                    if rec and last:
                                        found.append(p)
                                    sub.append((p, i if rec else i + 1))
                                elif rec and last:
                                    found.append(p)
                            except OSError:
                                continue
                except OSError:
                    pass
            for p in found:
                yield p, True
            for p in links:
                yield p, False
            if rec and not last:
                sub.insert(0, (d, i + 1))   # zero levels: popped first
            stack.extend(reversed(sub))

    def _glob_one(self, raw: str, pat: str, match_dotfiles: bool = False):
        base = "/" if os.path.isabs(pat) else self.cwd
        segs = [x for x in pat.split("/") if x]
        state = {"complete": True}
        # Do not clear `_glob_budget_hit` here: brace alts share one word's sticky truncate flag
        # (see `glob()`). Setting True below / in `expand` still latches for check_command.
        n = links = 0
        if segs:
            for h, is_match in self.expand(base, segs, state, match_dotfiles=match_dotfiles):
                if not is_match:
                    links += 1
                    if links <= MAX_GLOB_HITS:
                        found = self.path(h)
                        if found:
                            return found
                    continue
                n += 1
                found = self.path(h)
                if found:
                    return found
                if n >= MAX_GLOB_HITS:
                    state["complete"] = False
                    # Hits bound is the same incomplete-walk case as GLOB_S / MAX_GLOB_SCAN: latch
                    # `_glob_budget_hit` so check_command fails closed for walk-dependent secrets
                    # (`*`, `id_*`) — closes the PR 413 Security MEDIUM fail-open on hits alone.
                    self._glob_budget_hit = True
                    break
        if n and state["complete"]:
            return None
        # No match, or a walk cut short: the pattern itself (so a bound never lets a word through unchecked).
        if os.path.isabs(pat):
            hit = self.policy.pattern_verdict(pat)
            return (hit, raw) if hit else None
        for base in self.cwds:
            hit = self.policy.pattern_verdict(pat, base.rstrip("/") + "/")
            if hit:
                return hit, raw
        return None

    def set_aside(self, raw: str, match_dotfiles: bool = False, origin=None):
        """Mark a glob word as deferred without spending WORD_S (first-pass cap exhausted, or a timed-out check).
        A second set-aside of the same word (deferred retry also timed out) fails closed."""
        key = (raw, match_dotfiles)
        shown = raw if origin is None else origin
        if self._words.get(key) is _SET_ASIDE:
            return   # already deferred this round (duplicate token or re-entry)
        n = self._aside_count.get(key, 0) + 1
        self._aside_count[key] = n
        if n > 1:
            raise GlobBudgetExceeded(shown)
        self._words[key] = _SET_ASIDE
        entry = (raw, match_dotfiles, shown)
        if entry not in self.deferred:
            self.deferred.append(entry)

    def glob_pattern_only(self, raw: str):
        """Pattern check only (no filesystem walk): cheap first step of a set-aside retry. Inconclusive for broad
        globs (`id_*`, `*`) that need a walk to catch deny matches on disk — the deferred retry then walks or refuses."""
        if not raw or len(raw) > MAX_TOKEN or "\x00" in raw:
            return None
        for pat in expand_braces(expand_home(raw)):
            if os.path.isabs(pat):
                hit = self.policy.pattern_verdict(pat)
                if hit:
                    return hit, raw
                continue
            for base in self.cwds:
                hit = self.policy.pattern_verdict(pat, base.rstrip("/") + "/")
                if hit:
                    return hit, raw
        return None

    def glob_can_overlap_deny(self, raw: str) -> bool:
        """True when any brace alternative of `raw` can overlap a deny rule (unpinned)."""
        if not raw or len(raw) > MAX_TOKEN or "\x00" in raw:
            return False
        for pat in expand_braces(expand_home(raw)):
            if os.path.isabs(pat):
                if self.policy.can_overlap_deny(pat):
                    return True
                continue
            for base in self.cwds:
                if self.policy.can_overlap_deny(pat, base.rstrip("/") + "/"):
                    return True
        return False

    def word(self, raw: str, word_s=None, pattern_only: bool = False, match_dotfiles: bool = False, origin=None):
        """A word's (rule, shown) or None. With `word_s`, a glob word whose check runs longer than that is set aside in
        self.deferred (answering None for now), so one slow word cannot use up the time the words after it need.
        A set-aside is cached (`_SET_ASIDE`); a deferred retry clears it and, with `pattern_only`, skips the walk
        (caller then walks or fails closed when the pattern cannot decide). A second set-aside of the same word fails
        closed (`GlobBudgetExceeded`)."""
        key = (raw, match_dotfiles)
        if key in self._words:
            cached = self._words[key]
            if cached is not _SET_ASIDE:
                return cached
            if word_s is not None and not pattern_only:
                return None   # still first pass; already deferred
            del self._words[key]
        tick()
        if not is_glob(raw):
            self._words[key] = self.path(raw)
            return self._words[key]
        if word_s is not None:
            _WORD_DEADLINE[0] = time.monotonic() + word_s
        try:
            res = self.glob_pattern_only(raw) if pattern_only else self.glob(raw, match_dotfiles=match_dotfiles)
        except WordOutOfTime:
            self.set_aside(raw, match_dotfiles=match_dotfiles, origin=origin)
            return None
        finally:
            _WORD_DEADLINE[0] = float("inf")
        self._words[key] = res
        return res


# ---- Grep: ripgrep with --hidden over a root ------------------------------------------------------------------------
def _grep_glob_regex(alt: str, cross: bool, fold: bool):
    """A ripgrep `--glob` as a regex over a path relative to the search root (gitignore rules: no `/` but a trailing
    one matches a name at any depth, else it is anchored at the root). `cross` lets `*` cross `/` too (a superset)."""
    a = alt.rstrip("/") or alt
    if a.startswith("/"):
        a = a[1:]
    elif "/" not in a:
        a = "**/" + a
    ats = atoms(a.lower() if fold else a)
    if cross:
        ats = [(DSTAR, None) if k == STAR else (k, c) for k, c in ats]
    return to_regex(ats, fold)


class GrepGlob:
    """Which files under the root Grep's `glob` (and `type`) lets ripgrep read. Every plausible reading of the string
    counts (as one glob; split on whitespace; split on whitespace and commas outside braces), and a file is reached when
    ANY reading reaches it. Within a reading the globs act as ripgrep's overrides (checked against /usr/bin/rg 14.1.0,
    2026-11-04): the LAST glob that matches a path decides it (`-g '!.env' -g '*'` reads `.env`); a directory a `!`
    glob decides is not entered; a file a positive glob decides is read whatever the `type` (`-t ts -g 'src/**'` reads
    `src/.env`); a file no glob matches is skipped when the reading has a positive glob, and otherwise left to the
    `type` (so `!x` globs alone still combine with it). Positive globs are matched loosely (`*` may cross `/`, case
    folded on macOS, and a matched directory covers its files), `!` globs strictly (a trailing `/` matches directories
    only), so the doubt always falls on the side of reaching the file."""

    def __init__(self, g: str, fold: bool):
        ws = g.split()
        cs = [p for part in ws for p in (part.split(",") if "{" not in part else [part]) if p]
        readings = [[g]]
        for parts in (ws, cs):
            if parts and parts not in readings:
                readings.append(parts)
        self.positives = []
        self.readings = []
        for parts in readings:
            globs, has_pos = [], False
            for part in parts:
                negp = part.startswith("!")
                body = part[1:] if negp else part
                if not body:
                    continue
                for alt in expand_braces(body):
                    if negp:
                        dir_only = alt.endswith("/") and alt.rstrip("/") != ""
                        globs.append((True, _grep_glob_regex(alt, False, False), dir_only))
                    else:
                        has_pos = True
                        globs.append((False, _grep_glob_regex(alt, True, fold), False))
                        if alt not in self.positives:
                            self.positives.append(alt)
            self.readings.append((globs, has_pos))

    @staticmethod
    def _last(globs: list, parts: list, is_dir: bool):
        """The last glob that decides the path parts[:] (negative strictly on the path, positive on it or a parent):
        True for a negative, False for a positive, None when none matches."""
        path = "/".join(parts)
        for negp, rx, dir_only in reversed(globs):
            if negp:
                if (is_dir or not dir_only) and rx.fullmatch(path):
                    return True
            elif any(rx.fullmatch("/".join(parts[:i])) for i in range(1, len(parts) + 1)):
                return False
        return None

    def reaches(self, rel: str, type_ok=None) -> bool:
        parts = rel.split("/")
        for globs, has_pos in self.readings:
            if any(self._last(globs, parts[:k], True) for k in range(1, len(parts))):
                continue   # a `!` glob decides one of its directories: ripgrep never enters it
            last = self._last(globs, parts, False)
            if last is True:
                continue
            if last is False:
                return True   # a positive glob decides it: read whatever the type
            if has_pos:
                continue
            if type_ok is None or type_ok(rel):
                return True
        return False


def grep_walk(policy: Policy, roots: list, reach, deadline=None):
    """Breadth-first over roots[0] (its other forms name the same files): ((rule, path) of the first denied file the glob
    reaches, or None, truncated). Symlinks are not followed (ripgrep's default); VCS dirs and node_modules are skipped.
    `deadline` is shared by every root of one Grep call (default: WALK_S from now, inside the call's budget)."""
    if deadline is None:
        deadline = min(_DEADLINE[0] - 1.0, time.monotonic() + WALK_S)
    todo = [("", 0)]
    n, truncated, i = 0, False, 0
    while i < len(todo):
        rel, depth = todo[i]
        i += 1
        if time.monotonic() > deadline:
            return None, True
        try:
            it = os.scandir(os.path.join(roots[0], rel) if rel else roots[0])
        except OSError:
            continue
        try:
            with it:
                for e in it:   # reading can fail midway (EACCES): ripgrep cannot read the rest either
                    n += 1
                    if n > MAX_WALK_ENTRIES or (n % 256 == 0 and time.monotonic() > deadline):
                        return None, True
                    r = rel + "/" + e.name if rel else e.name
                    try:
                        is_dir = e.is_dir(follow_symlinks=False)
                    except OSError:
                        is_dir = False
                    if is_dir:
                        if e.name in WALK_SKIP:
                            continue
                        if depth + 1 > MAX_WALK_DEPTH:
                            truncated = True
                            continue
                        todo.append((r, depth + 1))
                        continue
                    for root in roots:
                        p = root.rstrip("/") + "/" + r
                        if policy.any_deny.fullmatch(p):
                            rule = policy.verdict(p)
                            if rule and reach(r):
                                return (rule, p), False
        except OSError:
            continue
    return None, truncated


# ripgrep's file types for Grep's `type`: the file names each one reads, copied from `rg --type-list` of ripgrep 14.1.0
# (2026-11-04; Ruby is `ruby`, not `rb`), plus `.env` and `*.env` in `sh`, which ripgrep 15.2 added (2026-11-06, Codex
# security review on PR 289). A type not here leaves the walk unfiltered (every file counts), which can only block more;
# a name here that ripgrep drops only makes the walk reach more. At run time the globs of an `rg` on PATH are added to a
# type's (rg_type_globs), so a newer ripgrep can only widen the filter, never narrow it.
RG_TYPES = {
    "py": ("*.py", "*.pyi"),
    "js": ("*.cjs", "*.js", "*.jsx", "*.mjs", "*.vue"),
    "ts": ("*.cts", "*.mts", "*.ts", "*.tsx"),
    "go": ("*.go",),
    "rust": ("*.rs",),
    "java": ("*.java", "*.jsp", "*.jspx", "*.properties"),
    "c": ("*.[chH]", "*.[chH].in", "*.cats"),
    "cpp": ("*.[ChH]", "*.[ChH].in", "*.[ch]pp", "*.[ch]pp.in", "*.[ch]xx", "*.[ch]xx.in", "*.cc", "*.cc.in", "*.hh",
            "*.hh.in", "*.inl"),
    "sh": ("*.bash", "*.bashrc", "*.csh", "*.cshrc", "*.ksh", "*.kshrc", "*.sh", "*.tcsh", "*.zsh", ".bash_login",
           ".bash_logout", ".bash_profile", ".bashrc", ".cshrc", ".kshrc", ".login", ".logout", ".profile", ".tcshrc",
           ".zlogin", ".zlogout", ".zprofile", ".zshenv", ".zshrc", "bash_login", "bash_logout", "bash_profile",
           "bashrc", "profile", "zlogin", "zlogout", "zprofile", "zshenv", "zshrc", ".env", "*.env"),
    "md": ("*.markdown", "*.md", "*.mdown", "*.mdwn", "*.mdx", "*.mkd", "*.mkdn"),
    "json": ("*.json", "*.sarif", "composer.lock"),
    "yaml": ("*.yaml", "*.yml"),
    "toml": ("*.toml", "Cargo.lock"),
    "ruby": ("*.gemspec", "*.rb", "*.rbw", ".irbrc", "Gemfile", "Rakefile", "config.ru"),
    "php": ("*.php", "*.php3", "*.php4", "*.php5", "*.php7", "*.php8", "*.pht", "*.phtml"),
    "swift": ("*.swift",),
    "kotlin": ("*.kt", "*.kts"),
    "html": ("*.ejs", "*.htm", "*.html"),
    "css": ("*.css", "*.scss"),
}


RG_LIST_S = 1.0   # `rg --type-list` time, inside BUDGET_S; past it (or on any failure) the static map stands alone
RG_LIST_MAX_BYTES = 65536   # a longer `rg --type-list` answer is ignored (14.1.0 prints about 9 KiB)
RG_LIST_MAX_GLOBS = 200     # so is one naming more globs for a type (the largest real type has a few dozen)


def _split_type_globs(s: str) -> list:
    """`rg --type-list` globs of one type: comma-separated, a comma inside `{...}` kept."""
    out, cur, depth = [], [], 0
    for ch in s:
        if ch == "{":
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
        if ch == "," and not depth:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur).strip())
    return [g for g in out if g]


def rg_live_types() -> dict:
    """{type: [globs]} from `rg --type-list` of the rg on PATH (argv list, at most RG_LIST_S and never past the call's
    budget), or {} when there is no rg or it fails. Only ever added to the static map, so a bad answer cannot narrow."""
    try:
        rg = shutil.which("rg")
        left = _DEADLINE[0] - time.monotonic() - 2.0
        if not rg or left <= 0.05:
            return {}
        r = subprocess.run([rg, "--type-list"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=min(RG_LIST_S, left), check=False)
        if r.returncode != 0 or len(r.stdout) > RG_LIST_MAX_BYTES:
            return {}
        out = {}
        for line in r.stdout.decode("utf-8", "replace").splitlines():
            name, sep, rest = line.partition(":")
            if sep and name.strip():
                globs = _split_type_globs(rest)
                if len(globs) > RG_LIST_MAX_GLOBS:
                    return {}       # an rg that floods its answer is ignored whole: the static map stands alone
                out[name.strip()] = globs
        return out
    except Exception:  # noqa: BLE001 - the live rg type list is optional: any failure leaves the static map alone
        return {}


def rg_type_globs(t: str, live=None):
    """The globs ripgrep's type `t` reads: the static map's, unioned with the live rg's (`live`, else rg_live_types()).
    None for a type the static map does not know (the walk is then unfiltered, whatever the live rg says)."""
    globs = RG_TYPES.get(t)
    if globs is None:
        return None
    if live is None:
        live = rg_live_types()
    out = list(globs)
    for g in live.get(t) or ():
        if g not in out:
            out.append(g)
    return out


def rg_type_filter(t: str, fold: bool, live=None):
    """A test on a path relative to the Grep root for a known ripgrep type (its base name against the type's globs;
    a glob holding `/` against the whole relative path too), or None for an unknown type."""
    globs = rg_type_globs(t, live)
    if globs is None:
        return None
    base_rx, path_rx = [], []
    for g in globs:
        for alt in expand_braces(g):
            (path_rx if "/" in alt else base_rx).append("(?:%s)" % fnmatch.translate(alt))
    try:
        flags = re.IGNORECASE if fold else 0
        brx = re.compile("|".join(base_rx), flags) if base_rx else None
        prx = re.compile("|".join(path_rx), flags) if path_rx else None
    except re.error:
        return None   # a glob this hook cannot read: filter nothing (blocks more, never less)

    def ok(rel):
        if brx is not None and brx.match(rel.rsplit("/", 1)[-1]):
            return True
        return bool(prx is not None and (prx.match(rel) or prx.match(rel.rsplit("/", 1)[-1])))
    return ok


def check_grep(ck: Checker, policy: Policy, ti: dict, cwd: str):
    """(rule, path, hint) when Grep (ripgrep --hidden) could read a denied file, else None."""
    raw = ti.get("path") if isinstance(ti.get("path"), str) and ti.get("path") else None
    narrow = "pass a narrower path"
    found = ck.path(raw or cwd)
    if found:
        return found + (narrow,)
    # Every root ripgrep might search, as concrete() gives a file (2026-11-06, Codex review on PR 289): the kernel
    # resolves `link/..` beside link's target (rg searches ~/.config/gh for `link/..` when link -> ~/.config/gh/subdir),
    # while a normalizing tool searches the normalized path. Each distinct directory is walked; any hit blocks.
    cands = concrete(expand_home(raw or cwd), cwd)
    g = ti.get("glob") if isinstance(ti.get("glob"), str) and ti.get("glob").strip() else None
    gg = GrepGlob(g, policy.fold) if g else None
    t = ti.get("type").strip() if isinstance(ti.get("type"), str) and ti.get("type").strip() else None
    tf = rg_type_filter(t, policy.fold) if t else None
    if t and tf is None:
        narrow += " (type %r is not one this hook maps to file names, so it narrows nothing here: use a glob that " \
                  "names the files instead, such as '*.<extension>')" % t

    def reach(rel):
        # ripgrep: a positive glob decides alone; `type` filters only the files no positive glob speaks for.
        if gg:
            return gg.reaches(rel, tf)
        return tf(rel) if tf is not None else True

    groups, unseen = [], []   # groups: [forms] per distinct directory (its realpath as key); unseen: missing roots
    for c in cands:
        if os.path.isdir(c):
            try:
                key = os.path.realpath(c)
            except (OSError, ValueError):
                key = c
            for grp in groups:
                if grp[0] == key:
                    break
            else:
                grp = [key, []]
                groups.append(grp)
            for form in (c, key):
                if form not in grp[1]:
                    grp[1].append(form)
        elif not os.path.exists(c):
            unseen.append(c)
        # else a file: ripgrep reads just it, and ck.path checked it
    deadline = min(_DEADLINE[0] - 1.0, time.monotonic() + WALK_S)   # one walk budget for every root
    for _, roots in groups:
        hit, truncated = grep_walk(policy, roots, reach, deadline)
        if hit:
            name = os.path.basename(hit[1])
            return hit + ("Grep reads hidden files; %s or a glob that leaves it out (e.g. '*.py', or '!%s')"
                          % (narrow, name),)
        if not truncated:
            continue   # the whole tree was seen: what the glob reaches is known, so its text proves nothing more
        for form in roots:
            anc = policy.anchor_under(form)
            if anc:
                return (anc[1], form, "this tree holds %s and is too big to check; %s (a project directory)"
                        % (anc[0], narrow))
        unseen.extend(roots)
    # A root is missing or its walk was cut short: the glob's text stands in for the files not seen.
    if gg:
        for root in unseen:
            base = root.rstrip("/") + "/"
            for alt in gg.positives:
                pat = alt.lstrip("/") if "/" in alt.rstrip("/") else "**/" + alt
                hit = policy.pattern_verdict(pat, base, dotfile=False)
                if hit:
                    return hit, os.path.join(root, g), "use a glob that cannot match it"
    return None


# Standard system binary directories allowed when an allowlisted command is invoked by path (prevents `./cat`
# or `/tmp/cat` spoofing an allowlisted sink/outside command).
SAFE_BIN_DIRS = frozenset({"/bin", "/usr/bin", "/opt/homebrew/bin", "/usr/local/bin"})
# Tight allowlist of non-shell data sinks whose properly terminated quoted-delimiter heredoc bodies may skip
# filesystem glob walks (literal path checks and `glob_pattern_only` still run on every word in the body).
SAFE_HEREDOC_SINKS = frozenset({
    "cat", "tee", "gh", "clip", "pbcopy", "xclip", "xsel", "wl-copy",
    "jq", "yq", "python3", "python", "head", "tail", "wc", "sort",
    "uniq", "tr", "cut", "base64", "shasum", "sha256sum", "md5",
    "md5sum", "git", "diff",
})
# Tight allowlist of simple outside commands permitted alongside a quoted-delimiter heredoc (anything else —
# shells, wrappers, `install`, `ln`, `cp`, `mv`, `osascript`, `rbash`, `exec`, `alias`, `make`, arbitrary scripts —
# fails closed to full literal + filesystem glob analysis).
SAFE_OUTSIDE_CMDS = SAFE_HEREDOC_SINKS | frozenset({
    "echo", "printf", "true", "false", "cd", "mkdir", "pwd", "ls",
    "stat", "test", "[", "touch", "rm",
})
COMPOUND_KEYWORDS = frozenset({
    "if", "then", "else", "elif", "fi", "for", "while", "until",
    "do", "done", "case", "esac", "coproc", "select", "function",
})
SHELL_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# PS0-PS4 / PROMPT_COMMAND: bash expands PS4 (command substitution included) on every `set -x` trace line
# (2026-11-28 adversary: `PS4='$(. ./p)'; set -x; true` ran a heredoc-written file).
UNSAFE_ASSIGN_EXACT = frozenset({"PATH", "BASH_ENV", "ENV", "IFS", "PS0", "PS1", "PS2", "PS3", "PS4",
                                 "PROMPT_COMMAND"})
UNSAFE_ASSIGN_PREFIXES = ("GIT_", "LD_", "DYLD_", "PYTHON")
PYTHON_EXEC_FLAG = re.compile(r"^-[A-Za-z]*[cm]")
REDIR_TOKENS = frozenset({"<", ">", ">>", ">|", "<>", "<<<", "<<", "<&", ">&", "&>", "&>>"})
OUT_REDIR_TOKENS = frozenset({">", ">>", ">|", "&>", "&>>"})
SHLEX_PUNCT = ";&|()<>\n"
FALLBACK_SPLIT = re.compile(r"[\s();<>|&,]+")
SCAN_TICK_MASK = 2047   # call tick() every 2048 scanner steps inside split_quoted_heredocs


def _parse_heredoc_delim(line: str, pos: int):
    """Parse a POSIX/bash heredoc delimiter word right after `<<` or `<<-`.

    Returns `(delim, quoted, end_pos)` or `None` when missing, empty, unterminated, or ambiguous
    (`$'...'` / CRLF / trailing backslash), so the caller fails closed.
    """
    n = len(line)
    while pos < n and line[pos] in " \t":
        pos += 1
    if pos >= n or line[pos] in ";|&()<>#\n\r":
        return None
    chars = []
    quoted = False
    while pos < n:
        ch = line[pos]
        if ch in " \t;|&()<>\n\r":
            break
        if ch == "'":
            quoted = True
            k = line.find("'", pos + 1)
            if k < 0:
                return None
            chars.append(line[pos + 1:k])
            pos = k + 1
        elif ch == '"':
            quoted = True
            pos += 1
            while pos < n and line[pos] != '"':
                if line[pos] == "\\":
                    if pos + 1 >= n:
                        return None
                    nxt = line[pos + 1]
                    chars.append(nxt if nxt in '\\"$`' else "\\" + nxt)
                    pos += 2
                else:
                    chars.append(line[pos])
                    pos += 1
            if pos >= n:
                return None
            pos += 1
        elif ch == "\\":
            if pos + 1 >= n:
                return None
            quoted = True
            chars.append(line[pos + 1])
            pos += 2
        elif ch == "$" and pos + 1 < n and line[pos + 1] in ("'", '"'):
            return None   # `$'...'` / `$"..."` in delimiter: fail closed
        else:
            chars.append(ch)
            pos += 1
    if pos < n and line[pos] == "\r":
        return None
    delim = "".join(chars)
    if not delim:
        return None
    return delim, quoted, pos


def _heredoc_terminates(line: str, delim: str, strip_tabs: bool) -> bool:
    """Exact POSIX heredoc terminator match; only `<<-` strips leading tabs (never spaces)."""
    return (line.lstrip("\t") if strip_tabs else line) == delim


def _is_word_boundary(text: str, pos: int, length: int) -> bool:
    before_ok = pos == 0 or text[pos - 1] in " \t\r\n;&|(){"
    end = pos + length
    after_ok = end >= len(text) or text[end] in " \t\r\n;&|()}"
    return before_ok and after_ok


def _strip_shell_comments(text: str) -> str:
    """Remove unquoted `# ...` shell comments that begin at word start, preserving mid-word `#`
    (`a#b`, `url#frag`, `${x#y}`, `foo\\ #`) and newlines (Lead adversary F4)."""
    if "#" not in text:
        return text
    out = []
    stack = []   # "'", "$'", '"', "${"
    at_word_start = True
    i, n = 0, len(text)
    steps = 0
    while i < n:
        steps += 1
        if (steps & SCAN_TICK_MASK) == 0:
            tick()
        ch = text[i]
        top = stack[-1] if stack else None
        if top == "'":
            k = text.find("'", i)
            if k < 0:
                out.append(text[i:])
                break
            out.append(text[i:k + 1])
            stack.pop()
            i = k + 1
            continue
        if top == "$'":
            if ch == "\\" and i + 1 < n:
                out.append(text[i:i + 2])
                i += 2
                continue
            out.append(ch)
            if ch == "'":
                stack.pop()
            i += 1
            continue
        if top == '"':
            if ch == "\\" and i + 1 < n:
                out.append(text[i:i + 2])
                i += 2
                continue
            if ch == '"':
                out.append(ch)
                stack.pop()
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "{":
                out.append("${")
                stack.append("${")
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        if top == "${":
            if ch == "\\" and i + 1 < n:
                out.append(text[i:i + 2])
                i += 2
                continue
            if ch == "}":
                out.append(ch)
                stack.pop()
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "'":
                out.append("$'")
                stack.append("$'")
                i += 2
                continue
            if ch == "'":
                out.append(ch)
                stack.append("'")
                i += 1
                continue
            if ch == '"':
                out.append(ch)
                stack.append('"')
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "{":
                out.append("${")
                stack.append("${")
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            at_word_start = False
            i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            out.append("$'")
            stack.append("$'")
            at_word_start = False
            i += 2
            continue
        if ch == "'":
            out.append(ch)
            stack.append("'")
            at_word_start = False
            i += 1
            continue
        if ch == '"':
            out.append(ch)
            stack.append('"')
            at_word_start = False
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            out.append("${")
            stack.append("${")
            at_word_start = False
            i += 2
            continue
        if ch == "#" and at_word_start:
            nl = text.find("\n", i + 1)
            if nl < 0:
                break
            i = nl
            at_word_start = True
            continue
        out.append(ch)
        at_word_start = ch in " \t\r\n;|&(<>"
        i += 1
    return "".join(out)


def _tokenize_pipeline(pipe_text: str):
    """Split a command/pipeline string into stages of tokens with shlex (POSIX unquoting), or None on error."""
    try:
        lex = shlex.shlex(_strip_shell_comments(pipe_text), posix=True, punctuation_chars=SHLEX_PUNCT)
        lex.whitespace = " \t\r"
        lex.whitespace_split = True
        lex.commenters = ""
        toks = list(lex)
    except ValueError:
        return None
    stages, cur = [], []
    for tok in toks:
        if tok in REDIR_TOKENS:
            cur.append(tok)
        elif tok and set(tok) <= set(SHLEX_PUNCT):
            if cur:
                stages.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        stages.append(cur)
    return stages


def _parse_stage(stage_toks: list):
    """(cmd_word, args, assigns, targets, unsafe_redir, has_compound) for one stage's tokens.

    Strips redirections (including any fd digit immediately before a redirection operator, regardless of position).
    Returns leading inline `SHELL_ASSIGN` tokens (`assigns = words[:k]`) instead of dropping them.
    """
    words = []
    targets = set()
    unsafe_redir = False
    has_compound = False
    i, n = 0, len(stage_toks)
    while i < n:
        tok = stage_toks[i]
        if tok in REDIR_TOKENS:
            if tok in OUT_REDIR_TOKENS and i + 1 < n:
                targets.add(stage_toks[i + 1])
            elif tok in (">&", "<&") and i + 1 < n and stage_toks[i + 1] not in ("1", "2", "-"):
                unsafe_redir = True
            i += 2
            continue
        # Strip fd digits attached to any redirection (`2>/dev/null`, `exec 3<<'EOF' 4>/dev/null`).
        if tok.isdigit() and i + 1 < n and stage_toks[i + 1] in REDIR_TOKENS:
            i += 1
            continue
        if tok in COMPOUND_KEYWORDS:
            has_compound = True
        words.append(tok)
        i += 1
    k = 0
    while k < len(words) and SHELL_ASSIGN.match(words[k]):
        k += 1
    assigns = words[:k]
    if k >= len(words):
        return "", [], assigns, targets, unsafe_redir, has_compound
    head = words[k]
    args = words[k + 1:]
    if os.path.basename(head) == "tee":
        for a in args:
            if a == "--":
                continue
            if not a.startswith("-") and a != "-":
                targets.add(a)
    return head, args, assigns, targets, unsafe_redir, has_compound


def _has_unsafe_assigns(assigns: list) -> bool:
    """True when any inline assignment sets a sensitive execution-hook env var."""
    for tok in assigns:
        name = tok.split("=", 1)[0]
        if name in UNSAFE_ASSIGN_EXACT or name.startswith(UNSAFE_ASSIGN_PREFIXES):
            return True
    return False


def _is_allowlisted_cmd(head: str, allowlist) -> bool:
    """True only for a bare allowlisted name or a direct path in SAFE_BIN_DIRS (blocks `./cat`, `/tmp/cat`)."""
    if not head or "$" in head or "`" in head:
        return False
    if "/" not in head:
        return head in allowlist
    return "//" not in head and os.path.dirname(head) in SAFE_BIN_DIRS and os.path.basename(head) in allowlist


def _is_unsafe_stage_flags(base: str, args: list) -> bool:
    """True when an allowlisted command carries flags/operands that execute inline code, scripts, or helpers."""
    if base in ("python", "python3"):
        for a in args:
            if PYTHON_EXEC_FLAG.match(a):
                return True
            if a == "--":
                return True
            if not a.startswith("-") and a != "-":
                return True   # script file operand (e.g. `python3 s.py`)
        return False
    if base == "git":
        return any(a.startswith("-c") or a.startswith("--config-env") or a.startswith("--exec-path") for a in args)
    if base == "sort":
        return any(
            a.startswith("--compress-program")
            or (a.startswith("--co") and "--compress-program".startswith(a.split("=", 1)[0]))
            for a in args
        )
    return False


def _stage_is_safe_sink(stage_toks: list):
    """(is_safe_sink, targets) for one stage of a heredoc's own pipeline (strict allowlist + safe path)."""
    head, args, assigns, targets, unsafe_redir, has_compound = _parse_stage(stage_toks)
    if not head or unsafe_redir or has_compound or _has_unsafe_assigns(assigns):
        return False, targets
    if not _is_allowlisted_cmd(head, SAFE_HEREDOC_SINKS):
        return False, targets
    if _is_unsafe_stage_flags(os.path.basename(head), args):
        return False, targets
    return True, targets


def _pipeline_is_safe_sink(pipe_text: str):
    """(is_safe_sink, targets) when every stage of `pipe_text` is an allowlisted non-shell data sink."""
    stages = _tokenize_pipeline(pipe_text)
    if not stages:
        return False, set()
    targets = set()
    for st in stages:
        ok, st_targets = _stage_is_safe_sink(st)
        targets.update(st_targets)
        if not ok:
            return False, targets
    return True, targets


# No `x`/`xtrace`: a trace expands PS4 under bash (2026-11-28 adversary finding 2).
SET_OPTION_FLAGS = re.compile(r"^[-+][euo]+$")
SET_OPTION_NAMES = frozenset({"errexit", "nounset", "pipefail"})


def _is_option_only_set(args: list) -> bool:
    """True for the `set` builtin with shell-option arguments only (`set -e`, `set -euo pipefail`, `set +u`), which
    runs nothing (2026-11-28). Bare `set` (dumps variables), positional parameters (`set -- x`, `set foo`), zsh
    `set -A`, `set -x`/`xtrace`, any other option name, and an `o` flag not followed by a listed name stay outside
    the allowlist."""
    if not args:
        return False
    names_due = 0
    for a in args:
        if SET_OPTION_FLAGS.match(a):
            names_due += a.count("o")
        elif a in SET_OPTION_NAMES and names_due:
            names_due -= 1
        else:
            return False
    return names_due == 0


def _outside_is_safe(cleaned_outside: str):
    """Single O(N) pass over all non-heredoc lines: `(safe, all_cmd_words)`.

    Uses a tight allowlist (`SAFE_OUTSIDE_CMDS` + `SAFE_BIN_DIRS`): returns `(False, set())` (fail closed on every
    heredoc) if the outside command cannot be tokenized cleanly, contains compound keywords, non-allowlisted
    commands or custom paths (`./cat`, `/tmp/cat`, `install`, `ln`, `osascript`, `rbash`, shells, wrappers, etc.),
    unsafe redirections, sensitive inline env assignments (`GIT_*`, `PATH`, `LD_*`, `DYLD_*`, `BASH_ENV`, `ENV`,
    `IFS`, `PYTHON*`), or code-executing flags on `python`/`git`/`sort`.
    """
    stages = _tokenize_pipeline(cleaned_outside)
    if stages is None:
        return False, set()
    all_cmd_words = set()
    for st in stages:
        tick()
        head, args, assigns, _, unsafe_redir, has_compound = _parse_stage(st)
        if has_compound or unsafe_redir or _has_unsafe_assigns(assigns):
            return False, set()
        if not head:
            continue
        if head == "set" and _is_option_only_set(args):
            continue
        if not _is_allowlisted_cmd(head, SAFE_OUTSIDE_CMDS):
            return False, set()
        base = os.path.basename(head)
        if _is_unsafe_stage_flags(base, args):
            return False, set()
        all_cmd_words.add(head)
        if base:
            all_cmd_words.add(base)
    return True, all_cmd_words


def split_quoted_heredocs(cmd: str):
    """Split a shell command into `(full_text, literal_only_bodies)` in linear O(N) time.

    `full_text` holds everything needing full (literal + filesystem glob walk + pattern) analysis.
    `literal_only_bodies` holds bodies of properly terminated quoted-delimiter heredocs belonging to simple
    top-level allowlisted data-sink pipelines (`SAFE_HEREDOC_SINKS`) when all outside commands are in
    `SAFE_OUTSIDE_CMDS` (and `SAFE_BIN_DIRS` if qualified by path) and the command contains no command
    substitutions (`$(`, `` ` ``), process substitutions (`<(`, `>(`), arithmetic (`((`, `$((`), subshells or
    brace groups (`(`, `)`, `{`, `}`), compound constructs, unclosed quotes/expansions, or target execution.
    Words in `literal_only_bodies` still undergo literal path checks and pattern-only glob checks
    (`glob_pattern_only`), skipping only filesystem glob walks.

    Any parse ambiguity, nested/compound construct, unterminated heredoc, or unclosed state fails closed (`(cmd, [])`).
    """
    lines = cmd.split("\n")
    n_lines = len(lines)
    outside_parts = []      # raw non-heredoc lines for full analysis
    cleaned_outside = []    # same lines with heredoc introducer spans blanked for single-pass command check
    heredocs = []           # parsed, terminated heredocs
    pending_pipe = []       # heredocs from a logical line ending in `|` / `|&`
    stack = []              # only "'", "$'", '"', "${" — $(, ((, `, <(, >( fail closed immediately
    steps = 0
    i = 0

    while i < n_lines:
        tick()
        raw_lines = [lines[i]]
        # Accumulate logical-line segments in a list (O(N), never quadratic string concat).
        seg = lines[i]
        seg_chunks = []
        seg_offset = 0
        col = 0
        pipe_start = 0
        line_hds = []
        first_pipe_end = None
        parse_failed = False
        # Track the previous UNESCAPED character on this logical line: "" at start of line, None immediately after
        # any `\x` escape or completed heredoc delimiter (never merges with a following `<`, `#`, or `'`).
        prev_ch = ""

        while True:
            steps += 1
            if (steps & SCAN_TICK_MASK) == 0:
                tick()
            n = len(seg)
            if col >= n:
                seg_chunks.append(seg)
                break
            ch = seg[col]
            top = stack[-1] if stack else None

            # Backslash-newline line continuation (outside `'...'` and `$'...'`).
            if ch == "\\" and top not in ("'", "$'") and col + 1 == n and i + 1 < n_lines:
                if prev_ch not in ("", " ", "\t"):
                    parse_failed = True
                    break
                seg_chunks.append(seg[:col])
                seg_offset += col
                i += 1
                raw_lines.append(lines[i])
                seg = lines[i]
                col = 0
                continue

            pos = seg_offset + col

            if top == "'":
                if ch == "'":
                    stack.pop()
                prev_ch = ch
                col += 1
                continue
            if top == "$'":
                if ch == "\\":
                    col += 2
                    prev_ch = None
                    continue
                if ch == "'":
                    stack.pop()
                prev_ch = ch
                col += 1
                continue
            if top == '"':
                if ch == "\\":
                    col += 2
                    prev_ch = None
                    continue
                if ch == '"':
                    stack.pop()
                    prev_ch = ch
                    col += 1
                    continue
                if ch == "`" or seg.startswith("$(", col):
                    parse_failed = True   # command substitution / arithmetic inside `"..."`: fail closed
                    break
                if seg.startswith("${", col):
                    stack.append("${")
                    prev_ch = "{"
                    col += 2
                    continue
                prev_ch = ch
                col += 1
                continue
            if top == "${":
                if ch == "\\":
                    col += 2
                    prev_ch = None
                    continue
                if ch == "`" or seg.startswith("$(", col):
                    parse_failed = True   # command substitution / arithmetic inside `${...}`: fail closed
                    break
                if ch == "}":
                    stack.pop()
                    prev_ch = ch
                    col += 1
                    continue
                if ch == "'" and '"' in stack:
                    # Single quote inside double-quoted `${...}` diverges between bash and zsh: fail closed.
                    parse_failed = True
                    break
                if ch == "<" and seg.startswith("<<", col) and not seg.startswith("<<<", col) and prev_ch != "<":
                    parse_failed = True
                    break
                if ch == "'" and prev_ch == "$":
                    stack.append("$'")
                elif ch == "'":
                    stack.append("'")
                elif ch == '"':
                    stack.append('"')
                elif seg.startswith("${", col):
                    stack.append("${")
                    prev_ch = "{"
                    col += 2
                    continue
                prev_ch = ch
                col += 1
                continue

            # Top level (`stack` is empty).
            if ch == "\\":
                col += 2
                prev_ch = None
                continue
            if ch == "`":
                parse_failed = True       # backticks: fail closed
                break
            if ch == "#" and (prev_ch == "" or (prev_ch is not None and prev_ch in " \t\r;&|()")):
                for hd in line_hds:
                    if hd["pipe_end"] is None:
                        hd["pipe_end"] = pos
                if first_pipe_end is None:
                    first_pipe_end = pos
                seg_chunks.append(seg[:col])
                break
            if ch == "'" and prev_ch == "$":
                stack.append("$'")
                prev_ch = ch
                col += 1
                continue
            if ch == "'":
                stack.append("'")
                prev_ch = ch
                col += 1
                continue
            if ch == '"':
                stack.append('"')
                prev_ch = ch
                col += 1
                continue
            if (seg.startswith("$(", col) or seg.startswith("((", col)
                    or seg.startswith("<(", col) or seg.startswith(">(", col)):
                parse_failed = True       # command/process substitution or arithmetic: fail closed
                break
            if seg.startswith("${", col):
                stack.append("${")
                prev_ch = "{"
                col += 2
                continue
            if ch in "()" or (ch in "{}" and _is_word_boundary(seg, col, 1)):
                parse_failed = True       # subshell, function def, case arm, or brace group: fail closed
                break

            # Pipeline-ending operators at top level (`;` / `&&` / `||` / standalone `&`).
            if seg.startswith("&&", col) or seg.startswith("||", col):
                for hd in line_hds:
                    if hd["pipe_end"] is None:
                        hd["pipe_end"] = pos
                if first_pipe_end is None:
                    first_pipe_end = pos
                prev_ch = ch
                col += 2
                pipe_start = seg_offset + col
                continue
            if ch == ";":
                for hd in line_hds:
                    if hd["pipe_end"] is None:
                        hd["pipe_end"] = pos
                if first_pipe_end is None:
                    first_pipe_end = pos
                prev_ch = ch
                col += 1
                pipe_start = seg_offset + col
                continue
            if ch == "&":
                next_ch = seg[col + 1] if col + 1 < n else ""
                if (prev_ch is None or prev_ch not in "<>|") and next_ch not in ">&":
                    for hd in line_hds:
                        if hd["pipe_end"] is None:
                            hd["pipe_end"] = pos
                    if first_pipe_end is None:
                        first_pipe_end = pos
                    prev_ch = ch
                    col += 1
                    pipe_start = seg_offset + col
                    continue

            # Heredoc introducer `<<` or `<<-` (never `<<<`).
            if ch == "<" and seg.startswith("<<", col) and not seg.startswith("<<<", col) and prev_ch != "<":
                hd_col_start = col
                # Include optional attached fd digits before `<<` (`0<<'EOF'`) so blanking removes them too.
                while hd_col_start > 0 and seg[hd_col_start - 1].isdigit():
                    hd_col_start -= 1
                if hd_col_start > 0 and seg[hd_col_start - 1] not in " \t;&|(){":
                    hd_col_start = col
                p = col + 2
                strip_tabs = p < n and seg[p] == "-"
                if strip_tabs:
                    p += 1
                parsed = _parse_heredoc_delim(seg, p)
                if parsed is None:
                    parse_failed = True
                    break
                delim, quoted, end_col = parsed
                line_hds.append({
                    "delim": delim,
                    "quoted": quoted,
                    "strip_tabs": strip_tabs,
                    "pipe_start": pipe_start,
                    "pipe_end": None,
                    "span": (seg_offset + hd_col_start, seg_offset + end_col),
                    "continues_pipe": False,
                    "force_full": False,
                    "body": "",
                    "pipe_text": "",
                })
                # Delimiter word is complete: never let its trailing char (e.g. `<` in `<<\<`) merge with `<<'REAL'`.
                prev_ch = None
                col = end_col
                continue

            prev_ch = ch
            col += 1

        if parse_failed:
            return cmd, []

        buf = "".join(seg_chunks)
        code_end = len(buf)
        if first_pipe_end is None:
            first_pipe_end = code_end
        for hd in line_hds:
            if hd["pipe_end"] is None:
                hd["pipe_end"] = code_end

        if line_hds:
            cleaned_chars = list(buf)
            for hd in line_hds:
                a, b = hd["span"]
                for idx in range(a, b):
                    cleaned_chars[idx] = " "
            cleaned_line = "".join(cleaned_chars)
        else:
            cleaned_line = buf

        tail_stripped = buf[pipe_start:code_end].rstrip(" \t")
        trailing_pipe = (tail_stripped.endswith("|") and not tail_stripped.endswith("||")
                         and not tail_stripped.endswith(">|")) or tail_stripped.endswith("|&")

        if pending_pipe:
            cont_seg = cleaned_line[:first_pipe_end]
            if cont_seg.strip():
                for hd in pending_pipe:
                    hd["pipe_text"] = hd["pipe_text"] + " " + cont_seg
                if not (trailing_pipe and first_pipe_end == code_end and pipe_start == 0):
                    pending_pipe.clear()

        outside_parts.append("\n".join(raw_lines))
        cleaned_outside.append(cleaned_line)

        for hd in line_hds:
            hd["pipe_text"] = cleaned_line[hd["pipe_start"]:hd["pipe_end"]]
            if trailing_pipe and hd["pipe_start"] == pipe_start:
                hd["continues_pipe"] = True
            j = i + 1
            while j < n_lines and not _heredoc_terminates(lines[j], hd["delim"], hd["strip_tabs"]):
                j += 1
            if j >= n_lines:
                return cmd, []   # unterminated heredoc: fail closed on whole command
            hd["body"] = "\n".join(lines[i + 1:j])
            i = j
            heredocs.append(hd)
            if hd["continues_pipe"]:
                pending_pipe.append(hd)

        i += 1

    # Unclosed quote/expansion or dangling trailing `|` at EOF: fail closed.
    if stack or pending_pipe or not heredocs:
        return cmd, []

    # Single O(N) allowlist pass over all outside command lines.
    outside_ok, all_cmd_words = _outside_is_safe("\n".join(cleaned_outside))
    if not outside_ok:
        return cmd, []

    full_chunks = list(outside_parts)
    literal_only_bodies = []
    for hd in heredocs:
        if not hd["quoted"] or hd["force_full"]:
            full_chunks.append(hd["body"])
            continue
        is_safe, targets = _pipeline_is_safe_sink(hd["pipe_text"])
        if not is_safe:
            full_chunks.append(hd["body"])
            continue
        # If any file written by this heredoc is invoked as a command elsewhere in the call, fail closed.
        executed = False
        for t in targets:
            if t and t != "/dev/null" and (t in all_cmd_words or os.path.basename(t) in all_cmd_words):
                executed = True
                break
        if executed:
            full_chunks.append(hd["body"])
            continue
        literal_only_bodies.append(hd["body"])

    return "\n".join(full_chunks), literal_only_bodies


PROMPT_SUBST_VARS = frozenset({"PS0", "PS1", "PS2", "PS3", "PS4", "PROMPT", "RPROMPT", "RPS1", "RPS2"})
PROMPT_EXEC_VARS = frozenset({"PROMPT_COMMAND"})
MAX_SHELL_WORDS_DEPTH = 3
MAX_BRACE_DEPTH = 16
MAX_SHELL_EXPANSIONS = 1024   # aggregate cap across unquoted brace + parameter expansions per command (fail closed)
MAX_SHELL_SCAN_STEPS = 200000   # aggregate cap on parameter-expansion scanner steps per command (fail closed)


def _charge_expansion(budget: list, amount: int, word: str) -> None:
    """Charge `amount` against the command's aggregate brace/parameter expansion budget, failing closed past cap."""
    tick()
    budget[0] += amount
    if budget[0] > MAX_SHELL_EXPANSIONS:
        raise GlobBudgetExceeded(word)


def _split_raw_shell_words(cmd: str) -> list:
    """Split a shell command into raw words preserving quotes/escapes so unquoted brace expansion can be identified.

    Skips unquoted `#` shell comments (only when `#` starts a word after whitespace or a shell delimiter, never
    mid-word like `foo#bar`, `${x#y}`, or `$(...)#foo`). Periodically ticks so huge inputs respect the budget.
    """
    words, cur = [], []
    quote = None
    i, n = 0, len(cmd)
    steps = 0
    while i < n:
        steps += 1
        if (steps & SCAN_TICK_MASK) == 0:
            tick()
        ch = cmd[i]
        if quote == "'":
            cur.append(ch)
            if ch == "'":
                quote = None
            i += 1
        elif quote == "$'":
            if ch == "\\" and i + 1 < n:
                cur.append(cmd[i:i + 2])
                i += 2
                continue
            cur.append(ch)
            if ch == "'":
                quote = None
            i += 1
        elif quote == '"':
            if ch == "\\" and i + 1 < n:
                cur.append(cmd[i:i + 2])
                i += 2
                continue
            cur.append(ch)
            if ch == '"':
                quote = None
            i += 1
        else:
            if ch == "\\" and i + 1 < n:
                cur.append(cmd[i:i + 2])
                i += 2
                continue
            if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
                cur.append("$'")
                quote = "$'"
                i += 2
                continue
            if ch in ("'", '"'):
                cur.append(ch)
                quote = ch
                i += 1
                continue
            if ch == "#" and not cur and (i == 0 or cmd[i - 1] in " \t\r\n;|&(<>"):
                nl = cmd.find("\n", i + 1)
                if nl < 0:
                    break
                i = nl + 1
                continue
            if ch in " \t\r\n;|&()<>":
                if cur:
                    words.append("".join(cur))
                    cur = []
                i += 1
                continue
            cur.append(ch)
            i += 1
    if cur:
        words.append("".join(cur))
    return words


def _unquote_shell_word(raw: str) -> str:
    """Apply POSIX shell quote removal to one raw shell word."""
    out = []
    quote = None
    i, n = 0, len(raw)
    while i < n:
        ch = raw[i]
        if quote == "'":
            if ch == "'":
                quote = None
            else:
                out.append(ch)
            i += 1
        elif quote == "$'":
            if ch == "\\" and i + 1 < n:
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == "'":
                quote = None
            else:
                out.append(ch)
            i += 1
        elif quote == '"':
            if ch == "\\" and i + 1 < n:
                nxt = raw[i + 1]
                out.append(nxt if nxt in '\\"$`' else "\\" + nxt)
                i += 2
                continue
            if ch == '"':
                quote = None
            else:
                out.append(ch)
            i += 1
        else:
            if ch == "\\" and i + 1 < n:
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == "$" and i + 1 < n and raw[i + 1] == "'":
                quote = "$'"
                i += 2
                continue
            if ch in ("'", '"'):
                quote = ch
                i += 1
                continue
            out.append(ch)
            i += 1
    return "".join(out)


def _skip_quoted_or_param(s: str, i: int, n: int) -> int:
    """Advance past a quoted span (`'...'`, `$'...'`, `"..."`), escape `\\x`, or `${...}` starting at `i`."""
    ch = s[i]
    if ch == "\\":
        return min(i + 2, n)
    if ch == "'":
        k = s.find("'", i + 1)
        return n if k < 0 else k + 1
    if ch == "$" and i + 1 < n and s[i + 1] == "'":
        j = i + 2
        while j < n:
            if s[j] == "\\":
                j += 2
                continue
            if s[j] == "'":
                return j + 1
            j += 1
        return n
    if ch == '"':
        j = i + 1
        while j < n:
            if s[j] == "\\":
                j += 2
                continue
            if s[j] == '"':
                return j + 1
            j += 1
        return n
    if ch == "$" and i + 1 < n and s[i + 1] == "{":
        j = i + 2
        depth = 1
        while j < n and depth > 0:
            c = s[j]
            if c == "\\":
                j = min(j + 2, n)
                continue
            if c == "'":
                k = s.find("'", j + 1)
                j = n if k < 0 else k + 1
                continue
            if c == "$" and j + 1 < n and s[j + 1] == "'":
                j += 2
                while j < n:
                    if s[j] == "\\":
                        j += 2
                        continue
                    if s[j] == "'":
                        j += 1
                        break
                    j += 1
                continue
            if c == '"':
                j += 1
                while j < n:
                    if s[j] == "\\":
                        j += 2
                        continue
                    if s[j] == '"':
                        j += 1
                        break
                    j += 1
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            j += 1
        return j
    return i + 1


def _has_unquoted_dotdot(s: str) -> bool:
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if ch in ("\\", "'", '"') or (ch == "$" and i + 1 < n and s[i + 1] in ("'", "{")):
            i = _skip_quoted_or_param(s, i, n)
            continue
        if ch == "." and i + 1 < n and s[i + 1] == ".":
            return True
        i += 1
    return False


def _parse_brace_item(s: str, i: int, n: int, in_brace: bool, depth: int):
    """Parse one unquoted brace-expansion item; returns `(alts_or_None, next_i, stopped_ch, expanded)`."""
    if depth > MAX_BRACE_DEPTH:
        return None, n, "", True
    alts = [""]
    expanded = False
    while i < n:
        ch = s[i]
        if ch in ("\\", "'", '"') or (ch == "$" and i + 1 < n and s[i + 1] in ("'", "{")):
            j = _skip_quoted_or_param(s, i, n)
            chunk = s[i:j]
            alts = [a + chunk for a in alts]
            i = j
            continue
        if in_brace and ch in (",", "}"):
            return alts, i, ch, expanded
        if ch == "{":
            group_start = i
            j = i + 1
            items = []
            total_items = 0
            overflow = False
            sub_expanded = False
            while True:
                item_alts, j, stop, item_exp = _parse_brace_item(s, j, n, True, depth + 1)
                if item_alts is None:
                    overflow = True
                    break
                items.append(item_alts)
                total_items += len(item_alts)
                sub_expanded = sub_expanded or item_exp
                if total_items > MAX_BRACE:
                    overflow = True
                    break
                if stop == ",":
                    j += 1
                    continue
                break
            if overflow:
                return None, n, "", True
            if stop != "}":
                # Unclosed `{`: keep `{` and top-level `,` literal while preserving already-parsed inner
                # expansions in `items` (strictly linear; avoids O(2^depth) backtracking on `{{{{...a}`).
                cur_alts = [a + "{" for a in alts]
                for idx_it, it in enumerate(items):
                    sep = "," if idx_it > 0 else ""
                    if len(cur_alts) * len(it) > MAX_BRACE:
                        return None, n, "", True
                    cur_alts = [a + sep + b for a in cur_alts for b in it]
                alts = cur_alts
                expanded = expanded or sub_expanded
                i = j
                continue
            if len(items) >= 2:
                group_alts = [x for it in items for x in it]
                expanded = True
            else:
                raw_body = s[group_start + 1:j]
                if _has_unquoted_dotdot(raw_body):
                    group_alts = ["*"]
                    expanded = True
                else:
                    group_alts = ["{" + x + "}" for x in items[0]]
                    expanded = expanded or sub_expanded
            if len(alts) * len(group_alts) > MAX_BRACE:
                return None, n, "", True
            alts = [a + b for a in alts for b in group_alts]
            i = j + 1
            continue
        alts = [a + ch for a in alts]
        i += 1
    return alts, i, "", expanded


def _expand_unquoted_braces(cmd: str, budget=None) -> list:
    """Expand unquoted bash brace groups (`{a:,}*`, `{"a b",}*`, `{a\\ b,}*`, nested) while leaving quoted JSON/dicts
    untouched (Issue #1039, 2026-12-18). Charges `budget` and fails closed via `GlobBudgetExceeded` past cap."""
    if "{" not in cmd or "}" not in cmd:
        return []
    if budget is None:
        budget = [0, 0]
    out = []
    for raw in _split_raw_shell_words(cmd)[:MAX_TOKENS]:
        if "{" not in raw or "}" not in raw or len(raw) > MAX_TOKEN:
            continue
        tick()
        alts, _, _, expanded = _parse_brace_item(raw, 0, len(raw), False, 0)
        if alts is None:
            # Overflow on an unquoted brace group: collapse to `*` (sound superset, matching expand_braces).
            _charge_expansion(budget, MAX_BRACE, raw)
            out.append("*")
            continue
        if not expanded:
            continue
        _charge_expansion(budget, len(alts), raw)
        for alt in alts:
            w = _unquote_shell_word(alt)
            if w and len(w) <= MAX_TOKEN:
                out.append(w)
    return out


def _parse_param_expr(s: str, start: int, budget=None):
    """Parse `${param<op>word}` at `s[start:start+2] == '${'`.

    Returns `(close_idx, param_name, op, word, can_be_empty)` for word-producing operators (`:-`, `-`, `:=`, `=`, `:+`,
    `+`, and `/` pattern substitution), or `None` when not one (e.g. `${VAR}`, `${VAR#p}`, `${VAR%.key}`, `${VAR:0:5}`).
    """
    n = len(s)
    if start + 2 >= n or s[start:start + 2] != "${":
        return None
    j = start + 2
    depth = 1
    scan_limit = (MAX_SHELL_SCAN_STEPS - budget[1]) if budget is not None else 0
    steps = 0
    try:
        while j < n and depth > 0:
            steps += 1
            if (steps & SCAN_TICK_MASK) == 0:
                tick()
            if budget is not None and steps > scan_limit:
                raise GlobBudgetExceeded(s[start:start + 64])
            ch = s[j]
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch == "'":
                k = s.find("'", j + 1)
                if k < 0:
                    return None
                j = k + 1
                continue
            if ch == '"':
                j += 1
                while j < n and s[j] != '"':
                    steps += 1
                    if (steps & SCAN_TICK_MASK) == 0:
                        tick()
                    if budget is not None and steps > scan_limit:
                        raise GlobBudgetExceeded(s[start:start + 64])
                    if s[j] == "\\":
                        j += 2
                        continue
                    j += 1
                if j >= n:
                    return None
                j += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
    finally:
        if budget is not None:
            budget[1] += steps
    if depth != 0:
        return None
    end = j
    inner = s[start + 2:end]
    p, m = 0, len(inner)
    # Optional zsh parameter expansion flags `(...)` and prefix modifiers (`~`, `=`, `+`, `^`).
    if p < m and inner[p] == "(":
        pdepth = 1
        p += 1
        while p < m and pdepth > 0:
            if inner[p] == "\\" and p + 1 < m:
                p += 2
                continue
            if inner[p] == "(":
                pdepth += 1
            elif inner[p] == ")":
                pdepth -= 1
            p += 1
    while p < m and inner[p] in "~=+^":
        p += 1
    indirect = False
    # Bash indirect expansion `${!name:-word}` (only when `!` prefixes a name/digit, not special param `${!:-word}`).
    if p + 1 < m and inner[p] == "!" and (inner[p + 1].isalnum() or inner[p + 1] == "_"):
        indirect = True
        p += 1
    if p >= m:
        return None
    if inner[p].isalpha() or inner[p] == "_":
        name_start = p
        p += 1
        while p < m and (inner[p].isalnum() or inner[p] == "_"):
            p += 1
        param_name = inner[name_start:p]
        if p < m and inner[p] == "[":
            bdepth = 1
            p += 1
            while p < m and bdepth > 0:
                if inner[p] == "\\" and p + 1 < m:
                    p += 2
                    continue
                if inner[p] == "[":
                    bdepth += 1
                elif inner[p] == "]":
                    bdepth -= 1
                p += 1
    elif inner[p].isdigit():
        name_start = p
        while p < m and inner[p].isdigit():
            p += 1
        param_name = inner[name_start:p]
    elif inner[p] in "@*#?$-!_":
        param_name = inner[p]
        p += 1
    else:
        return None
    if indirect:
        param_name = ""
    if p >= m:
        return None
    two = inner[p:p + 2]
    if two in (":-", ":=", ":+"):
        return end, param_name, two, inner[p + 2:], two == ":+"
    one = inner[p]
    if one in ("-", "=", "+"):
        return end, param_name, one, inner[p + 1:], True
    if one == "/":
        q = p + 1
        if q < m and inner[q] in "/#%":
            q += 1
        slash = -1
        while q < m:
            if inner[q] == "\\" and q + 1 < m:
                q += 2
                continue
            if inner[q] == "/":
                slash = q
                break
            q += 1
        word = inner[slash + 1:] if slash >= 0 else ""
        return end, param_name, "/", word, False
    return None


def _expand_param_token(tok: str, budget=None) -> tuple:
    """Expand `${param<op>word}` inside one token; returns `(expanded_tokens, nested_cmd_substs)`."""
    if "${" not in tok or "}" not in tok:
        return [], []
    if budget is None:
        budget = [0, 0]
    results, substs = [], []
    seen = {tok}
    todo = [tok]
    while todo:
        tick()
        cur = todo.pop(0)
        pos = 0
        while True:
            idx = cur.find("${", pos)
            if idx < 0 or "}" not in cur[idx + 2:]:
                break
            parsed = _parse_param_expr(cur, idx, budget)
            if parsed is None:
                pos = idx + 2
                continue
            end, param_name, op, word, can_be_empty = parsed
            prefix, suffix = cur[:idx], cur[end + 1:]
            if "$(" in word or "`" in word:
                substs.extend(_extract_cmd_substs(word))
            reps = [word]
            if can_be_empty and "" not in reps and not (prefix == "" and suffix.startswith("/")):
                reps.append("")
            if param_name == "HOME" and op in (":-", "-", ":=", "="):
                reps.append("${HOME}")
            for rep in reps:
                nxt = prefix + rep + suffix
                if nxt and len(nxt) <= MAX_TOKEN and nxt not in seen:
                    if len(results) >= MAX_BRACE:
                        raise GlobBudgetExceeded(tok)
                    _charge_expansion(budget, 1, tok)
                    seen.add(nxt)
                    results.append(nxt)
                    todo.append(nxt)
            break
    return results, substs


def _extract_cmd_param_words(cmd: str, budget=None) -> list:
    """Extract parameter-expansion inner words when `${...}` spans characters that shlex splits across tokens
    (whitespace or punctuation, e.g. `cat ${x:-a *}`, `cat ${x:-* }`, zsh `cat ${(e)x:-*}`).

    Skips single-quoted spans and unquoted `#` comments, ticks, and charges `budget` (failing closed past cap).
    """
    if "${" not in cmd or "}" not in cmd:
        return []
    if budget is None:
        budget = [0, 0]
    out = []
    split_chars = " \t\n();<>|&"
    i, n = 0, len(cmd)
    quote = None
    at_word_start = True
    steps = 0
    while i < n:
        steps += 1
        if (steps & SCAN_TICK_MASK) == 0:
            tick()
        ch = cmd[i]
        if quote == "'":
            k = cmd.find("'", i)
            if k < 0:
                break
            quote = None
            i = k + 1
            continue
        if quote == "$'":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                quote = None
                i += 1
                continue
            if ch == "$" and i + 1 < n and cmd[i + 1] == "{":
                parsed = _parse_param_expr(cmd, i, budget)
                if parsed is not None:
                    end, _, _, word, _ = parsed
                    span = cmd[i:end + 1]
                    if word and any(c in span for c in split_chars) and len(word) <= MAX_TOKEN:
                        _charge_expansion(budget, 1, span)
                        out.append(word)
                    i = end + 1
                    continue
                i += 2
                continue
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            at_word_start = False
            i += 2
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            quote = "$'"
            at_word_start = False
            i += 2
            continue
        if ch == "'":
            quote = "'"
            at_word_start = False
            i += 1
            continue
        if ch == '"':
            quote = '"'
            at_word_start = False
            i += 1
            continue
        if ch == "#" and at_word_start and (i == 0 or cmd[i - 1] in " \t\r\n;|&(<>"):
            nl = cmd.find("\n", i + 1)
            if nl < 0:
                break
            at_word_start = True
            i = nl + 1
            continue
        if ch in " \t\r\n;|&()<>":
            at_word_start = True
            i += 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "{":
            parsed = _parse_param_expr(cmd, i, budget)
            if parsed is not None:
                end, _, _, word, _ = parsed
                span = cmd[i:end + 1]
                if word and any(c in span for c in split_chars) and len(word) <= MAX_TOKEN:
                    _charge_expansion(budget, 1, span)
                    out.append(word)
                at_word_start = False
                i = end + 1
                continue
            at_word_start = False
            i += 2
            continue
        at_word_start = False
        i += 1
    return out


def _extract_cmd_substs(text: str) -> list:
    """Extract command-substitution bodies (`$(...)` and `` `...` ``) from prompt/assignment text (Issue #1039)."""
    if "$(" not in text and "`" not in text:
        return []
    bodies = []
    i, n = 0, len(text)
    first_dp = -1
    unmatched_close = -1
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            # Python shlex keeps `\$` and `\`` inside double quotes, while POSIX shells unescape them into live
            # `$(...)` / `` `...` `` in PS4="+\$(cat *)" — never let `\` mask a command-substitution opener.
            if text[i + 1] == "`" or (text[i + 1] == "$" and i + 2 < n and text[i + 2] == "("):
                i += 1
                continue
            i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            if first_dp < 0:
                first_dp = i
            j = i + 2
            depth = 1
            quote = None
            while j < n and depth > 0:
                c = text[j]
                if quote == "'":
                    if c == "'":
                        quote = None
                    j += 1
                    continue
                if quote == '"':
                    if c == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if c == '"':
                        quote = None
                    j += 1
                    continue
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c in ("'", '"'):
                    quote = c
                    j += 1
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            body = text[i + 2:j]
            if body:
                bodies.append(body)
            i = j + 1 if depth == 0 else n
            continue
        if ch == ")" and first_dp >= 0:
            unmatched_close = i
            i += 1
            continue
        if ch == "`":
            j = i + 1
            chars = []
            while j < n and text[j] != "`":
                if text[j] == "\\":
                    if j + 1 >= n or text[j + 1] == "`":
                        break
                    if text[j + 1] in "\\$":
                        chars.append(text[j + 1])
                        j += 2
                        continue
                chars.append(text[j])
                j += 1
            body = "".join(chars)
            if body:
                bodies.append(body)
            if j < n and text[j] == "\\" and j + 1 < n and text[j + 1] == "`":
                i = j + 2
            else:
                i = j + 1 if j < n else n
            continue
        i += 1
    # Handles `case x in x) ... ;; esac` inside `$(...)` where the arm's `)` closes `depth` early.
    if unmatched_close > first_dp >= 0:
        span = text[first_dp + 2:unmatched_close]
        if span and span not in bodies:
            bodies.append(span)
    return bodies


def _git_default_pathspec_to_globs(pat: str) -> list:
    """Convert a default git pathspec (where `*`/`?` match across `/` and leading `.`) into recursive globs."""
    if set(pat) <= set("*?/"):
        return ["**"]
    segs = [s for s in pat.split("/") if s]
    if not segs:
        return []
    combos = [[]]
    for seg in segs:
        if not GLOB_CHARS.intersection(seg):
            opts = [[seg]]
        elif set(seg) <= set("*?"):
            opts = [["**"]]
        elif "*" in seg:
            head = seg[:seg.find("*")]
            tail = seg[seg.rfind("*") + 1:]
            if not head and tail:
                opts = [["**", "*" + tail]]
            elif head and not tail:
                opts = [[seg], [head + "*", "**"]]
            else:
                opts = [[seg], [head + "*", "**", "*" + tail]]
        else:
            opts = [[seg]]
            if "?" in seg:
                head = seg[:seg.find("?")]
                tail = seg[seg.rfind("?") + 1:]
                if head and tail:
                    opts.append([head + "*", "**", "*" + tail])
                elif not head and tail:
                    opts.append(["**", "*" + tail])
                elif head and not tail:
                    opts.append([head + "*", "**"])
        combos = [c + o for c in combos for o in opts]
        if len(combos) > MAX_BRACE:
            return ["**"]
    out = []
    for c in combos:
        g = "/".join(c)
        if g not in out:
            out.append(g)
    return out


def _git_pathspec_words(tok: str) -> list:
    """Expand a git magic pathspec (`:*`, `:/*`, `:/`, `:(top)`, `:(top)*`, `:a/*`, `:(glob)**/*`, `:(literal)...`)
    to paths/globs matching at every depth git searches (Issue #1039, 2026-12-18)."""
    if not tok.startswith(":") or len(tok) <= 1:
        return []
    if tok.startswith(":("):
        end = tok.find(")", 2)
        if end < 0:
            return []
        magics = {m.strip().split("=", 1)[0] for m in tok[2:end].split(",") if m.strip()}
        pat = tok[end + 1:]
    else:
        pos = 1
        magics = set()
        while pos < len(tok) and tok[pos] in "/!^":
            magics.add("top" if tok[pos] == "/" else "exclude")
            pos += 1
        if pos < len(tok) and tok[pos] == ":":
            pos += 1
        pat = tok[pos:]
    if "exclude" in magics:
        return []
    pat = pat.lstrip("/")
    if not pat:
        return ["**"] if "top" in magics else []
    forms = [pat]
    if "icase" in magics and pat.lower() != pat:
        forms.append(pat.lower())
    if "literal" in magics:
        return forms
    if "glob" in magics:
        return forms
    out = []
    for p in forms:
        if not GLOB_CHARS.intersection(p):
            out.append(p)
        else:
            for g in _git_default_pathspec_to_globs(p):
                if g not in out:
                    out.append(g)
    return out


GIT_GLOBAL_VAL_OPTS = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix", "--exec-path",
})
GIT_LS_FILES_VAL_OPTS = frozenset({
    "-x", "--exclude", "-X", "--exclude-from", "--exclude-per-directory",
    "--abbrev", "--format", "--pathspec-from-file",
})
GIT_GREP_VAL_OPTS = frozenset({
    "-A", "-B", "-C", "-m", "--max-count", "--max-depth", "--threads",
    "--parent-basename", "-O", "--open-files-in-pager",
})
GIT_GREP_PAT_OPTS = frozenset({"-e", "-f", "--regexp", "--file"})


def _git_colonless_pathspecs(toks: list) -> set:
    """Return colon-less glob tokens in `toks` that appear in git pathspec argument position
    (after `--`, or as positional pathspecs of `git grep` / `git ls-files`; Lead adversary F3)."""
    out = set()
    cmds, cur = [], []
    for t in toks:
        if t in (";", "&&", "||", "|", "|&", "&", "\n"):
            if cur:
                cmds.append(cur)
                cur = []
        else:
            cur.append(t)
    if cur:
        cmds.append(cur)
    for args in cmds:
        i, n = 0, len(args)
        while i < n:
            w = args[i].strip("`'\"")
            if SHELL_ASSIGN.match(w):
                i += 1
                continue
            if w == "command":
                i += 1
                while i < n and args[i].startswith("-"):
                    i += 1
                continue
            if w == "env":
                i += 1
                while i < n:
                    ew = args[i].strip("`'\"")
                    if ew in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                        i += 2
                        continue
                    if ew.startswith("-") or SHELL_ASSIGN.match(ew):
                        i += 1
                        continue
                    break
                continue
            break
        if i >= n or os.path.basename(args[i].strip("`'\"")) != "git":
            continue
        i += 1
        while i < n:
            w = args[i].strip("`'\"")
            if w in GIT_GLOBAL_VAL_OPTS:
                i += 2
                continue
            if w.startswith("-"):
                i += 1
                continue
            break
        if i >= n:
            continue
        sub = args[i].strip("`'\"")
        i += 1
        after_dd = False
        grep_has_pat = False
        while i < n:
            w = args[i].strip("`'\"")
            if after_dd:
                if w and not w.startswith(":") and GLOB_CHARS.intersection(w):
                    out.add(w)
                i += 1
                continue
            if w == "--":
                after_dd = True
                i += 1
                continue
            if sub == "ls-files":
                if w in GIT_LS_FILES_VAL_OPTS:
                    i += 2
                    continue
                if w.startswith("-"):
                    i += 1
                    continue
                if w and not w.startswith(":") and GLOB_CHARS.intersection(w):
                    out.add(w)
            elif sub == "grep":
                if w in GIT_GREP_PAT_OPTS:
                    grep_has_pat = True
                    i += 2
                    continue
                if w.startswith(("--regexp=", "--file=")):
                    grep_has_pat = True
                    i += 1
                    continue
                if w.startswith("-") and not w.startswith("--") and len(w) >= 2:
                    if w[-1] in ("e", "f") and "e" not in w[1:-1] and "f" not in w[1:-1]:
                        grep_has_pat = True
                        i += 2
                        continue
                    if "e" in w[1:] or "f" in w[1:]:
                        grep_has_pat = True
                        i += 1
                        continue
                if w in GIT_GREP_VAL_OPTS:
                    i += 2
                    continue
                if w.startswith("-"):
                    i += 1
                    continue
                if not grep_has_pat:
                    grep_has_pat = True
                elif w and not w.startswith(":") and GLOB_CHARS.intersection(w):
                    out.add(w)
            i += 1
    return out


def _shlex_tokens(text: str) -> list:
    cleaned = _strip_shell_comments(text)
    try:
        lex = shlex.shlex(cleaned, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        toks = []
        for line in cleaned.split("\n"):
            try:
                lex = shlex.shlex(line, posix=True, punctuation_chars=True)
                lex.whitespace_split = True
                lex.commenters = ""
                toks.extend(lex)
            except ValueError:
                toks.extend(p for p in FALLBACK_SPLIT.split(line) if p)
            if len(toks) >= MAX_TOKENS:
                break
        return toks


def shell_words(cmd: str, git_cmd: bool = False, git_pathspec: bool = False, _depth: int = 0, _budget=None,
                expand: bool = True, _promoted=None) -> list:
    if _budget is None:
        _budget = [0, 0]
    toks = _shlex_tokens(cmd)[:MAX_TOKENS]
    if expand and _depth < MAX_SHELL_WORDS_DEPTH:
        try:
            brace_words = _expand_unquoted_braces(cmd, _budget)
        except OutOfTime as exc:
            raise GlobBudgetExceeded("brace-expansion") from exc
        if brace_words:
            toks = list(toks) + brace_words
    has_git = git_cmd or any(os.path.basename(t.strip("`'\"")) == "git" for t in toks)
    colonless = _git_colonless_pathspecs(toks) if has_git else set()
    out = []

    def _record_promoted(items: list, origin: str) -> None:
        for gw in items:
            if not is_glob(gw) or _promoted is None:
                out.append(gw)
            else:
                _promoted.append((gw, origin))

    for tok in toks:
        tok = tok.strip("`'\"").lstrip("<>")
        if not tok or len(tok) > MAX_TOKEN or not tok.strip("();<>|&"):
            continue
        out.append(tok)
        if "=" in tok:
            lhs, rhs = tok.split("=", 1)
            out.append(rhs)
            if _depth < MAX_SHELL_WORDS_DEPTH:
                var = lhs[:-1] if lhs.endswith("+") else lhs
                if var in PROMPT_EXEC_VARS:
                    try:
                        _charge_expansion(_budget, 1, rhs)
                        out.extend(shell_words(rhs, _depth=_depth + 1, _budget=_budget, expand=expand,
                                               _promoted=_promoted))
                    except OutOfTime as exc:
                        raise GlobBudgetExceeded(tok) from exc
                elif var in PROMPT_SUBST_VARS:
                    for body in _extract_cmd_substs(rhs):
                        try:
                            _charge_expansion(_budget, 1, body)
                            out.extend(shell_words(body, _depth=_depth + 1, _budget=_budget, expand=expand,
                                                   _promoted=_promoted))
                        except OutOfTime as exc:
                            raise GlobBudgetExceeded(body) from exc
        if ":" in tok:
            out.extend(part for part in tok.split(":") if part)
            if has_git and tok.startswith(":"):
                _record_promoted(_git_pathspec_words(tok), tok)
        elif has_git and (tok in colonless or (git_pathspec and GLOB_CHARS.intersection(tok))):
            _record_promoted(_git_default_pathspec_to_globs(tok), tok)
        if expand and "${" in tok:
            try:
                expanded, substs = _expand_param_token(tok, _budget)
            except OutOfTime as exc:
                raise GlobBudgetExceeded(tok) from exc
            seen_ew_parts = set()
            is_git_ps = has_git and (tok in colonless or git_pathspec)
            for ew in expanded:
                out.append(ew)
                if ":" in ew:
                    for part in ew.split(":"):
                        if part and part not in seen_ew_parts:
                            seen_ew_parts.add(part)
                            out.append(part)
                    if has_git and ew.startswith(":"):
                        _record_promoted(_git_pathspec_words(ew), tok)
                elif is_git_ps and GLOB_CHARS.intersection(ew):
                    _record_promoted(_git_default_pathspec_to_globs(ew), tok)
            if _depth < MAX_SHELL_WORDS_DEPTH:
                for body in substs:
                    try:
                        _charge_expansion(_budget, 1, body)
                        out.extend(shell_words(body, _depth=_depth + 1, _budget=_budget, _promoted=_promoted))
                    except OutOfTime as exc:
                        raise GlobBudgetExceeded(body) from exc
    if expand and _depth < MAX_SHELL_WORDS_DEPTH and "${" in cmd:
        try:
            pwords = _extract_cmd_param_words(cmd, _budget)
        except OutOfTime as exc:
            raise GlobBudgetExceeded("${...") from exc
        for pword in pwords:
            try:
                out.extend(shell_words(pword, git_cmd=has_git, git_pathspec=git_pathspec, _depth=_depth + 1,
                                       _budget=_budget, _promoted=_promoted))
            except OutOfTime as exc:
                raise GlobBudgetExceeded(pword) from exc
    return out



def split_patch(text: str):
    """(shell text outside any patch, [header paths]) for a string holding `*** Begin Patch` blocks."""
    outside, paths, pos = [], [], 0
    for m in PATCH_BEGIN.finditer(text):
        if m.start() < pos:
            continue
        outside.append(text[pos:m.start()])
        end = PATCH_END.search(text, m.end())
        stop = end.end() if end else len(text)
        paths.extend(PATCH_HEADER.findall(text[m.start():stop]))
        pos = stop
    outside.append(text[pos:])
    return "\n".join(outside), paths


def strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            for s in strings(v):
                yield s
    elif isinstance(obj, list):
        for v in obj:
            for s in strings(v):
                yield s


# ---- ssh key use is not key reading (issue #1305, operator ruling 2026-12-05; docs/secret-deny.md C5) ----------------
# `ssh -i ~/.ssh/KEY host` hands the key to ssh and never shows it to the agent. The exception below lets a key path
# through only as the key argument of ssh/scp/sftp/rsync, and only for a command this strict parser fully understands:
# anything it cannot parse, or cannot prove simple, keeps the ordinary block (fail closed). The key words are replaced
# by `/dev/null` and the rest of the command is then checked by the ordinary gate, so every other word that names a
# ~/.ssh path (a copied-out key, a `-E` log, a `-S` control path, a host argument) still blocks.
SSH_USE_CMDS = ("ssh", "scp", "sftp", "rsync")
SSH_FLAGS = {"ssh": frozenset("46aCfgKkNnqTtXxYy"), "scp": frozenset("346BCpqrT"), "sftp": frozenset("46aCpq")}
SSH_VALS = {"ssh": frozenset("BbcDeiJLlmopRW"), "scp": frozenset("ciJloP"), "sftp": frozenset("ciJloP")}
RSYNC_FLAGS = frozenset("avzhPnrtlpoDuHxcCqWgkSimL")
RSYNC_LONG = frozenset({"archive", "recursive", "compress", "delete", "dry-run", "progress", "verbose", "partial",
                        "human-readable", "stats", "itemize-changes", "times", "perms", "links", "update", "checksum",
                        "quiet"})
# `-o` keywords the exception accepts (anything else, `Include`, `Match`, `ProxyCommand`, `LocalCommand`, `PKCS11Provider`,
# `KnownHostsCommand`, ..., refuses it). A keyword that names a path is still checked as a word afterwards.
SSH_OK_KEYWORDS = frozenset({
    "identityfile", "identitiesonly", "batchmode", "stricthostkeychecking", "connecttimeout", "connectionattempts",
    "userknownhostsfile", "port", "user", "hostname", "serveraliveinterval", "serveralivecountmax",
    "passwordauthentication", "pubkeyauthentication", "preferredauthentications", "compression",
    "requesttty", "loglevel", "identityagent", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
    "ciphers", "macs", "kexalgorithms", "tcpkeepalive", "ipqos", "addressfamily", "bindaddress", "hashknownhosts",
    "verifyhostkeydns", "updatehostkeys", "proxyjump", "kbdinteractiveauthentication", "numberofpasswordprompts"})
SSH_RAW_BANNED = ("proxycommand", "localcommand", "knownhostscommand", "pkcs11", "securitykey")   # anywhere in the text
SSH_KEY_RULES = frozenset({"~/.ssh/**", "id_rsa", "id_ecdsa", "id_ed25519", "*.key", "*-key.pem", "*.key.pem",
                           "privkey*.pem"})   # the deny rules a private key under ~/.ssh may hit, and no other
SSH_NOT_KEY_PREFIXES = ("config", "known_hosts", "authorized_keys")
SSH_NOT_KEY_NAMES = ("environment", "rc")
STRICT_BAD = frozenset(";&|<>()`\\{}*?[]!#\r\n\x00")
STRICT_REDIR = frozenset({"2>/dev/null", ">/dev/null", "2>&1", "&>/dev/null"})
KEY_BAD_CHARS = frozenset("$%*?[]{}\\'\"` \t\n\x00;&|<>()!#")
JUMP_OK = re.compile(r"[A-Za-z0-9_.@:,-]+")
SSH_OPT = re.compile(r"\s*([A-Za-z0-9]+)\s*(?:=\s*|\s+)(\S.*?)\s*")


def _dollar_home(text: str, i: int):
    """(replacement, next index) for `$HOME` / `${HOME}` at text[i], else None."""
    if text.startswith("${HOME}", i):
        end = i + 7
    elif text.startswith("$HOME", i) and not (text[i + 5:i + 6].isalnum() or text[i + 5:i + 6] == "_"):
        end = i + 5
    else:
        return None
    if text[end:end + 1] in (":", "["):
        return None   # `$HOME:a`, `${HOME}[1,-1]` are zsh modifiers, not the plain variable (adversary, 2026-12-05)
    return os.path.expanduser("~"), end


def strict_words(text: str, outer: bool):
    """The shell words of one simple command, or None when anything is not plainly a word: a metacharacter, glob, brace,
    backslash, backtick, `!`, `#`, newline, an unterminated quote, any `$` but `$HOME`/`${HOME}` (and those only when
    `outer`: the text still goes through the shell), or a redirection other than a bare `>/dev/null`, `2>/dev/null`,
    `2>&1`, `&>/dev/null` (dropped). Quoting is honoured, so `-i"~/.ssh/k"` is one word."""
    words, val, raw = [], [], []
    bad = quoted = has = False
    i, n = 0, len(text)

    def flush():
        if not has:
            return True
        if bad:
            if quoted or "".join(raw) not in STRICT_REDIR:
                return False
        else:
            words.append("".join(val))
        return True

    while i < n:
        c = text[i]
        if c in " \t":
            if not flush():
                return None
            val, raw, bad, quoted, has = [], [], False, False, False
            i += 1
            continue
        has = True
        if c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                return None
            val.append(text[i + 1:j])
            raw.append(text[i:j + 1])
            quoted = True
            i = j + 1
        elif c == '"':
            j = i + 1
            quoted = True
            raw.append('"')
            while True:
                if j >= n:
                    return None
                d = text[j]
                if d == '"':
                    break
                if d in "`\\!":
                    return None
                if d == "$":
                    rep = _dollar_home(text, j) if outer else None
                    if rep is None:
                        return None
                    val.append(rep[0])
                    j = rep[1]
                    continue
                val.append(d)
                j += 1
            raw.append('"')
            i = j + 1
        elif c == "$":
            rep = _dollar_home(text, i) if outer else None
            if rep is None:
                return None
            val.append(rep[0])
            raw.append(text[i:rep[1]])
            i = rep[1]
        else:
            if c in STRICT_BAD:
                bad = True
            val.append(c)
            raw.append(c)
            i += 1
    if not flush():
        return None
    return words


def ssh_key_ok(ck: Checker, v: str) -> bool:
    """True when `v` is plainly one private key file under ~/.ssh: absolute or `~/`, no glob, variable, token or quote,
    no trailing slash, not a directory, and every spelling of it (as typed, `..` collapsed, realpath of either) lies
    under the home's .ssh, is not config/known_hosts/authorized_keys, and hits only key deny rules (`~/.ssh/**` among
    them)."""
    if not v or len(v) > MAX_TOKEN or v.endswith("/") or any(c in KEY_BAD_CHARS for c in v):
        return False
    if not (v.startswith("~/") or v.startswith("/")):
        return False
    p = expand_home(v)
    if not os.path.isabs(p):
        return False
    cands = [os.path.normpath(p)]
    try:
        cands.append(os.path.realpath(p))
        cands.append(os.path.realpath(cands[0]))
    except (OSError, ValueError):
        return False
    dirs = [h.rstrip("/") + "/.ssh/" for h in home_forms()]
    fold = ck.policy.fold
    for c in cands:
        key = c.lower() if fold else c
        if not any(key.startswith(d.lower() if fold else d) for d in dirs):
            return False
        base = os.path.basename(key)
        if base.startswith(SSH_NOT_KEY_PREFIXES) or base in SSH_NOT_KEY_NAMES or os.path.isdir(c):
            return False
        names = ck.policy.denying_rules(c)
        if "~/.ssh/**" not in names or not set(names) <= SSH_KEY_RULES:
            return False
    return True


def _ssh_opt(ch: str, val: str, keys: list, out: list, prefix: str) -> bool:
    if ch == "i":
        keys.append(val)
        out.extend([prefix, "/dev/null"])
        return True
    if ch == "o":
        m = SSH_OPT.fullmatch(val)
        if not m:
            return False
        kw, v = m.group(1).lower(), m.group(2)
        if kw not in SSH_OK_KEYWORDS:
            return False
        if kw == "identityfile":
            keys.append(v)
            out.extend([prefix, "IdentityFile=/dev/null"])
            return True
        if kw in ("proxyjump", "hostname", "user") and not (JUMP_OK.fullmatch(v) and not v.startswith("-")):
            return False
    elif ch == "J" and not (JUMP_OK.fullmatch(val) and not val.startswith("-")):
        return False
    out.extend([prefix, val])
    return True


def _ssh_parse(prog: str, args: list, keys: list, out: list, inner: bool = False) -> bool:
    """getopt-style walk of ssh/scp/sftp arguments with a closed option table; an unknown option, `--`, an option after
    the first positional, or (inside rsync's `-e`) any positional refuses. Key arguments go to `keys`."""
    flags, vals = SSH_FLAGS[prog], SSH_VALS[prog]
    pos = False
    i = 0
    while i < len(args):
        w = args[i]
        i += 1
        if pos or not w.startswith("-") or w == "-":
            if w.startswith("-") or inner:
                return False
            pos = True
            out.append(w)
            continue
        if w == "--":
            return False
        j = 1
        while j < len(w):
            ch = w[j]
            if ch in flags:
                j += 1
                continue
            if ch not in vals:
                return False
            rest = w[j + 1:]
            if rest == "":
                if i >= len(args):
                    return False
                rest = args[i]
                i += 1
            if not _ssh_opt(ch, rest, keys, out, w[:j + 1]):
                return False
            break
        else:
            out.append(w)
    return True


def _rsync_parse(args: list, keys: list, out: list) -> bool:
    pos = False
    rsh = None
    i = 0
    while i < len(args):
        w = args[i]
        i += 1
        if pos or not w.startswith("-") or w == "-":
            if w.startswith("-"):
                return False
            pos = True
            out.append(w)
            continue
        if w.startswith("--"):
            name, eq, v = w[2:].partition("=")
            if name == "rsh":
                if not eq:
                    if i >= len(args):
                        return False
                    v = args[i]
                    i += 1
                if rsh is not None:
                    return False
                rsh = v
                continue
            if eq or name not in RSYNC_LONG:
                return False
            out.append(w)
            continue
        j = 1
        while j < len(w):
            ch = w[j]
            if ch in RSYNC_FLAGS:
                j += 1
                continue
            if ch != "e" or rsh is not None:
                return False
            rsh = w[j + 1:]
            if rsh == "":
                if i >= len(args):
                    return False
                rsh = args[i]
                i += 1
            if j > 1:
                out.append(w[:j])
            break
        else:
            out.append(w)
    if rsh is None:
        return True   # no remote shell program named: no key
    inner = strict_words(rsh, False)
    if not inner or os.path.basename(inner[0]) != "ssh":
        return False
    if inner[0] != "ssh" and os.path.dirname(inner[0]) not in SAFE_BIN_DIRS:
        return False
    sub = []
    if not _ssh_parse("ssh", inner[1:], keys, sub, inner=True):
        return False
    out.extend(["-e", shlex.join([inner[0]] + sub)])
    return True


def ssh_key_use_scrub(ck: Checker, cmd: str):
    """The command with every ssh key argument replaced by `/dev/null` (plus its whitespace pieces as extra words) when
    `cmd` is one simple ssh/scp/sftp/rsync command whose key arguments are all private keys under ~/.ssh; else None, and
    the ordinary check runs on the original text."""
    if ".ssh" not in cmd.lower():
        return None
    low = cmd.lower()
    if any(b in low for b in SSH_RAW_BANNED):
        return None
    words = strict_words(cmd.strip(), True)
    if not words:
        return None
    head = words[0]
    prog = os.path.basename(head)
    if prog not in SSH_USE_CMDS or (head != prog and os.path.dirname(head) not in SAFE_BIN_DIRS):
        return None
    keys, out = [], []
    ok = _rsync_parse(words[1:], keys, out) if prog == "rsync" else _ssh_parse(prog, words[1:], keys, out)
    if not ok or not keys or not all(ssh_key_ok(ck, k) for k in keys):
        return None
    pieces = [p for w in out if re.search(r"\s", w) for p in w.split()]
    return " ".join(shlex.quote(w) for w in [head] + out + pieces)


def check_command(ck: Checker, cmd: str, shell_tool: bool = True, ssh_use: bool = True, git_cmd: bool = False,
                  git_pathspec: bool = False):
    """Patch headers, then every literal word (cheap), then the glob words without `**` (a bounded walk, then their
    pattern), then those with `**` (the costly ones), each glob word within WORD_S under a shared FIRST_PASS_S cap;
    last, set-aside words are retried: pattern-only first, then a real walk with remaining budget when the pattern
    cannot decide. A second timeout on one word, an OutOfTime while glob words remain, a set-aside word that still
    needs a walk with no budget left, a deferred walk truncated by GLOB_S / MAX_GLOB_SCAN, or a first-pass
    glob truncated the same way (relative/cwd or absolute/tilde-expanded; expand ticks on truncate; absolute
    deep globs keep the pattern fallback only when the shared budget did not truncate), fails closed
    (`GlobBudgetExceeded`) instead of allowing.

    For a shell tool (`shell_tool`, the default) every word of the text is analyzed, `*** Begin Patch` regions included:
    the shell runs them (2026-11-06, Cursor review on PR 289: `*** Begin Patch\\ncat ~/.ssh/id_rsa\\n*** End Patch`
    is three commands to Bash), and their headers are checked as well. Only a genuine patch payload (a non-shell tool
    such as Codex `apply_patch`) has its patch regions left out of the shell words, so a patch body that mentions
    `.env` passes there."""
    if shell_tool and ssh_use:
        scrubbed = ssh_key_use_scrub(ck, cmd)   # ssh key USE (issue #1305), not a read: see the comment above it
        if scrubbed is not None:
            cmd = scrubbed
    if PATCH_BEGIN.search(cmd):
        rest, headers = split_patch(cmd)
        shell = cmd if shell_tool else rest
    else:
        shell, headers = cmd, []
    for p in headers:
        found = ck.path(p)
        if found:
            return found
    if shell_tool and "<<" in shell:
        try:
            full_text, literal_only_bodies = split_quoted_heredocs(shell)
        except OutOfTime as exc:
            raise GlobBudgetExceeded("heredoc") from exc
    else:
        full_text, literal_only_bodies = shell, []
    promoted = []
    words = shell_words(full_text, git_cmd=git_cmd, git_pathspec=git_pathspec, _promoted=promoted)
    globs = []
    for w in words:
        if is_glob(w):
            globs.append((w, False, w))
            continue
        found = ck.word(w)
        if found:
            return found
    body_globs = []
    seen_body_globs = set()
    for body in literal_only_bodies:
        for w in shell_words(body, expand=False):
            if is_glob(w):
                if w not in seen_body_globs:
                    seen_body_globs.add(w)
                    body_globs.append(w)
                continue
            found = ck.word(w)
            if found:
                return found
    # Pattern-only check (zero filesystem scans) on glob words inside allowlisted quoted heredoc bodies:
    # blocks explicit secret globs (`~/.ssh/id_*`, `*.key`, `.env*`) even inside `python3 - <<'EOF'`,
    # without touching `ck._words` (so an identical glob in `full_text` still walks the filesystem).
    try:
        for w in body_globs:
            tick()
            found = ck.glob_pattern_only(w)
            if found:
                return found
    except OutOfTime as exc:
        raise GlobBudgetExceeded(w) from exc
    # Promoted git pathspecs (F1, F3): check pattern-only first, skip capped filesystem walk when the promoted
    # pattern cannot overlap any deny rule (e.g. `**/*.py`, `**/*.md`), and walk overlapping patterns with
    # `match_dotfiles=True` (skipping `.git/`), reporting the user's original token on pattern/budget blocks.
    seen_promoted = set()
    cur_origin = ""
    try:
        for gw, origin in promoted:
            if gw in seen_promoted:
                continue
            seen_promoted.add(gw)
            cur_origin = origin
            tick()
            found = ck.glob_pattern_only(gw)
            if found:
                return (found[0], origin if found[1] == gw else found[1])
            if ck.glob_can_overlap_deny(gw):
                globs.append((gw, True, origin))
    except OutOfTime as exc:
        raise GlobBudgetExceeded(cur_origin) from exc
    globs.sort(key=lambda item: "**" in item[0])   # stable: cheap glob words first, in command order
    first_until = time.monotonic() + FIRST_PASS_S
    try:
        for w, match_dotfiles, origin in globs:
            rem = first_until - time.monotonic()
            if rem <= 0:
                ck.set_aside(w, match_dotfiles=match_dotfiles, origin=origin)
                continue
            if match_dotfiles:
                found = ck.word(w, min(WORD_S, rem), match_dotfiles=True, origin=origin)
            else:
                found = ck.word(w, min(WORD_S, rem))
            if found:
                return (found[0], origin if found[1] == w else found[1])
            # First-pass walk truncated by GLOB_S / MAX_GLOB_SCAN: expand marks _glob_budget_hit and may
            # fall back to an inconclusive pattern check — refuse for relative/cwd and absolute/tilde alike,
            # never cache-allow walk-dependent secrets (`id_*`, `$ABS/id_*`, `*`). Pattern fallback for
            # absolute deep globs remains only when the shared budget did not truncate (and when the
            # pattern itself denies: `if found` above still returns a hit).
            if ck._glob_budget_hit:
                raise GlobBudgetExceeded(origin)
        while ck.deferred:
            w, match_dotfiles, origin = ck.deferred.pop(0)
            # Cheap pattern check first (*.key, ~/.ssh/id_*, …). Broad globs (id_*, *) often return None here.
            if match_dotfiles:
                found = ck.word(w, WORD_S, pattern_only=True, match_dotfiles=True, origin=origin)
            else:
                found = ck.word(w, WORD_S, pattern_only=True)
            if found:
                return (found[0], origin if found[1] == w else found[1])
            # Pattern alone cannot decide: never allow a walk-dependent secret glob after set-aside. Retry with a
            # real filesystem walk under the remaining overall budget, or fail closed.
            rem = _DEADLINE[0] - time.monotonic()
            if rem <= 0:
                raise GlobBudgetExceeded(origin)
            ck._words.pop((w, match_dotfiles), None)   # drop the pattern-only None cache so word() walks
            if match_dotfiles:
                found = ck.word(w, min(WORD_S, rem), pattern_only=False, match_dotfiles=True, origin=origin)
            else:
                found = ck.word(w, min(WORD_S, rem), pattern_only=False)
            if found:
                return (found[0], origin if found[1] == w else found[1])
            # Walk timed out: re-enters set_aside and, with aside_count already 1, raises GlobBudgetExceeded.
            # Walk truncated by GLOB_S / MAX_GLOB_SCAN (e.g. completing dummies already burned GLOB_S while
            # FIRST_PASS_S == GLOB_S): expand ticks, but when WORD/DEADLINE still remain the incomplete walk
            # used to fall through to an inconclusive pattern check and ALLOW — refuse for relative/cwd and
            # absolute/tilde alike (same as first-pass). Pattern fallback for absolute deep globs remains
            # only when the shared budget did not truncate; a deny from pattern_verdict still returns above.
            if ck._glob_budget_hit:
                raise GlobBudgetExceeded(origin)
            # Else the walk completed with no hit (verified miss).
    except OutOfTime as exc:
        # Overall budget ended with Bash glob words still unresolved: fail closed (secret paths may remain).
        raise GlobBudgetExceeded(ck.deferred[0][2] if ck.deferred else (globs[-1][2] if globs else "")) from exc
    return None


def patch_payload(tool: str, text: str) -> bool:
    """True when `text` is a genuine Codex apply_patch payload, whose `*** Begin Patch` regions are patch data and not
    shell: the tool is a patch tool, or a tool that is not a shell holds patch blocks and nothing else (2026-11-06).
    A shell tool's text is never one: the shell runs every line of it."""
    if tool in SHELL_TOOLS:
        return False
    if tool in PATCH_TOOLS:
        return True
    return bool(PATCH_BEGIN.search(text)) and not split_patch(text)[0].strip()


def _command_parts(val) -> list:
    if isinstance(val, str):
        return [val]
    if isinstance(val, (list, dict)):
        return list(strings(val))
    return []


def _shell_command_texts(ti) -> list:
    if not isinstance(ti, dict):
        return []
    return [ti[k] for k in COMMAND_KEYS if isinstance(ti.get(k), str)]


def check(payload: dict, policy: Policy):
    """(tool, rule, path) or (tool, rule, path, hint) when the call must be blocked, else None."""
    tool = payload.get("tool_name") or ""
    ti = payload.get("tool_input")
    if tool in UNGATED or not isinstance(ti, dict):
        return None
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        cwd = os.getcwd()
    ck = Checker(policy, cwd)
    if tool in FILE_TOOLS:
        for key in FILE_TOOLS[tool]:
            v = ti.get(key)
            if isinstance(v, str):
                found = ck.path(v)
                if found:
                    return (tool,) + found
        return None
    if tool == "Grep":
        found = check_grep(ck, policy, ti, cwd)
        return (tool,) + found if found else None
    # Bash, and any other tool (Codex `apply_patch`, `shell`, `exec_command`): its `command`/`cmd` and patch headers.
    for key in COMMAND_KEYS:
        val = ti.get(key)
        parts = _command_parts(val)
        allow_ssh_use = (
            key == "command"
            and isinstance(val, str)
            and all(ti.get(k) is None for k in COMMAND_KEYS if k != key)
        )
        list_has_git = isinstance(val, list) and any(os.path.basename(p) == "git" for p in parts)
        list_git_pathspecs = _git_colonless_pathspecs(parts) if list_has_git else set()
        for part in parts:
            found = check_command(
                ck,
                part,
                shell_tool=not patch_payload(tool, part),
                ssh_use=allow_ssh_use,
                git_cmd=list_has_git,
                git_pathspec=part in list_git_pathspecs,
            )
            if found:
                return (tool,) + found
    for s in strings({k: v for k, v in ti.items() if k not in COMMAND_KEYS}):
        if PATCH_BEGIN.search(s):
            for p in split_patch(s)[1]:
                found = ck.path(p)
                if found:
                    return (tool,) + found
    return None


def notice(msg: str) -> None:
    try:
        sys.stderr.write("secret-read-gate: %s; allowing (fail open)\n" % msg)
    except Exception:  # noqa: BLE001 - the fail-open notice itself is best effort
        pass


# 2026-11-28: a Markdown heredoc sent with `ln -s` was denied this way from cwd ~/src, and the denial did not say why.
HEREDOC_HINT = ("; a quoted heredoc body is scanned as shell unless every command outside it is a listed data command"
                " (cat, tee, mkdir, ls, set -e, ...): run others (ln, cp, scripts) in a separate call or write the"
                " file with the Write tool")


def main() -> int:
    if os.environ.get("SECRET_DENY_OFF") == "1":
        return 0
    try:
        payload = json.loads(sys.stdin.read())
        if not isinstance(payload, dict):
            raise ValueError("not an object")
    except Exception:  # noqa: BLE001 - documented fail open: unreadable hook input is allowed with a notice
        notice("unreadable hook input")
        return 0
    try:
        policy = load_policy()
    except Exception as e:  # noqa: BLE001 - documented fail open: an unusable policy is allowed with a notice
        notice("policy %s unusable (%s)" % (policy_path(), type(e).__name__))
        return 0
    _DEADLINE[0] = time.monotonic() + BUDGET_S
    try:
        hit = check(payload, policy)
    except GlobBudgetExceeded as e:
        tool = payload.get("tool_name") or "Bash"
        shown = e.word if len(e.word) <= 200 else e.word[:200] + "..."
        cmds = _shell_command_texts(payload.get("tool_input")) if tool in SHELL_TOOLS else []
        sys.stderr.write(
            "secret-read-gate: blocked %s on %s: glob analysis budget exceeded (fail closed)%s; see %s\n"
            % (tool, shown.replace("\n", " ") or "(glob)", HEREDOC_HINT if any("<<" in c for c in cmds)
               else "", DOC))
        return 2
    except Exception as e:  # noqa: BLE001 - documented fail open: an internal checker error is allowed with a notice and never wedges an agent
        notice("internal error (%s: %s)" % (type(e).__name__, str(e)[:120]))
        return 0
    if not hit:
        return 0
    tool, rule, path = hit[:3]
    hint = "; " + hit[3] if len(hit) > 3 and hit[3] else ""
    shown = path if len(path) <= 200 else path[:200] + "..."
    sys.stderr.write("secret-read-gate: blocked %s on %s: deny rule %r in config/secret-deny.toml%s; see %s\n"
                     % (tool, shown.replace("\n", " "), rule, hint.replace("\n", " "), DOC))
    cmds = _shell_command_texts(payload.get("tool_input")) if tool in SHELL_TOOLS else []
    if any(".ssh" in c.lower() and re.search(r"(?:^|[\s;&|(/])(?:ssh|scp|sftp|rsync)(?:\s|$)", c) for c in cmds):
        sys.stderr.write("secret-read-gate: to use (not read) an ssh key, see %s C5: a Host entry with IdentityFile in "
                         "~/.ssh/config, or the narrow `-i KEY` exception\n" % DOC)
    return 2


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:  # noqa: BLE001 - top-level fail open: even SystemExit or KeyboardInterrupt out of main() allows the call
        code = 0
    sys.exit(code)
