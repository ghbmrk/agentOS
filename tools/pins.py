#!/usr/bin/env python3
"""The one reader for pinned external downloads (CI-pin-liveness, #6424).

A pin file (`*.pins`, tracked) holds one pin per line, three fields split by spaces:

  <sha256, 64 lowercase hex>  <name>  <source>

A source is an https URL, or `<name>:<member>`, a member of the zip an earlier line of the same
file names. A name may repeat on consecutive lines with the same hash: those URLs are alternative
sources, tried in order. Lines starting with `#` and blank lines are skipped; any other line is an
error naming file:line. The sha256 is the only authority: no source, retry, cache or repin makes bytes
that miss it pass, and `fetch` writes DEST only after they match.

`fetch` is the one fetch layer for CI downloads (CI-pin-liveness-sites, #6515). A source that fails
in transport (no HTTP status) or answers 408, 429 or 5xx is retried with a doubling wait, a source
with another behind it on a short bound so it falls through fast, the last on the full one (RETRY);
any other failure moves to the next source at once. Bytes that miss the pin end the fetch at once:
neither a retry nor another source is asked to outvote them. With PINS_CACHE set to a directory,
`fetch` first takes NAME from PINS_CACHE/<sha256> when that file hashes to the pin (no network), drops
one that does not, and keeps each verified download there, so a source outage after one good fetch
costs nothing; the cache is never an authority, only a place the hash is checked again.

  pins.py fetch FILE NAME DEST   download NAME from its first source that serves the pinned bytes
  pins.py verify FILE NAME PATH  exit 1 unless PATH hashes to NAME's pin
  pins.py get FILE NAME          print NAME's sha256 (or a git pin's commit)
  pins.py source FILE NAME       print NAME's first source
  pins.py names FILE             print each pinned name once, in file order
  pins.py live [FILE ...]        download every source of every pin (default: every tracked pin
                                 file); exit 1 naming each one that fails
"""
import ast
import fnmatch
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
HEX = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
URL = re.compile(r"https://[A-Za-z0-9.-]+(?::443)?/[!#$%&'()*+,./0-9:;=?@A-Z_a-z~-]*")
# A git commit pin (#6515): `<40-hex commit> <name> git+<https repository>[@refs/tags/<tag>]`. git checks
# the commit's objects against its id, so the commit is the authority, as a sha256 is for a file; a tag,
# when named, must still point at it. `fetch` and `verify` refuse one (its users fetch it with git and
# check `rev-parse`); `live` fetches the commit and reads the tag.
GIT = re.compile(r"git\+(https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+?)(?:@(refs/tags/[A-Za-z0-9._+-]+))?")
COMMIT = re.compile(r"[0-9a-f]{40}")
# curl reads no .curlrc (-q, honoured only first), follows redirects only to https, fails on an HTTP
# error, gives up on a transfer stalled under 1 byte/s for 60 s, and prints the last HTTP status (000
# for none). It retries nothing itself: `download` owns the retry, so one policy covers every site.
CURL = ["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL", "--connect-timeout", "30",
        "--speed-limit", "1", "--speed-time", "60", "--max-time", "1800", "-w", "%{http_code}"]
# (retries, seconds after which no retry starts), waiting 1 s doubling between tries. A source with
# another behind it falls through within about 20 s (CI-hostcheck-mirror-bound, #5470); the last
# source keeps the full schedule, 9 tries over up to 255 s of waits (CI-hostcheck-fetch-retry, #5321).
RETRY = {"fallthrough": (2, 20), "last": (8, 600)}
CURL_HTTP_ERROR = 22  # curl -f's exit for an HTTP status of 400 or more
# curl exits that mean the network failed in passing, so a later try may succeed: proxy or host name
# not resolved (5, 6), no connection (7), an HTTP/2 or HTTP/3 framing error (16, 92, 95), a transfer
# cut short (18), a timeout or a stall under --speed-limit (28), a TLS handshake cut off (35), an
# empty reply (52), a send or receive failure (55, 56). Every other exit (a certificate that does not
# verify (60), a malformed URL (3), a local write error (23), too many redirects (47) ...) fails at once.
CURL_TRANSPORT = frozenset((5, 6, 7, 16, 18, 28, 35, 52, 55, 56, 92, 95))
sleep, clock = time.sleep, time.monotonic  # tests replace both

# Files whose fetch sites are not pinned downloads: the count, and why.
FETCH_EXEMPT = {
    "guest/openclaw/build-rootfs.sh": (4, "npm and npx named as members of node's pinned tarball, and npm in a "
                                          "comment; its `npm ci` (the committed lockfile's sha512s) is credited"),
    "image/security-snapshot.sh": (5, "probes which debian-security snapshot run is served; apt's signed "
                                      "InRelease is the authority for what it then installs"),
    "spikes/S4-openclaw-guest/run_gateway.sh": (2, "talks to a gateway on 127.0.0.1; downloads nothing"),
    "spikes/PLAN-muse-capture/run.sh": (2, "probes a gate on 127.0.0.1 through bash's /dev/tcp, and a "
                                           "manual spike's unhashed venv; not run by CI"),
    "spikes/S8-live/fwd.py": (1, "a measurement relay spike; downloads nothing it keeps"),
    "tests/test_close_guard_hook.py": (1, "a curl command line fed to the close-guard hook, never run"),
    "tests/test_hostcheck.py": (18, "curl and fetch lines as fixture text the hostcheck job must refuse; "
                                    "downloads nothing"),
    "tests/test_image_wifidel_nm.py": (1, "names curl as a package the image must not ship"),
    "tests/test_image.py": (1, "a busybox wget shebang as fixture text"),
    "tests/test_pins.py": (262, "this reader's test cases, and `curl --version` to check -q skips .curlrc"),
    "tests/test_zz_pip_build_isolation.py": (21, "hashed pip installs as fixture text for the build-isolation credit"),
    "tests/test_zz_pip_env.py": (34, "PIP_* variables beside hashed pip installs as fixture text"),
    "tests/test_py_names.py": (1, "an import line as fixture text"),
    "tests/test_s4_stub_broker.py": (1, "talks to its stub broker on 127.0.0.1"),
    "tools/board.py": (2, "GitHub API calls (its docstring is read as data, so counted); downloads nothing it runs"),
    "tools/metrics.py": (1, "GitHub API calls; downloads nothing it runs"),
    "tests/test_workflows.py": (1, "`pip install` as a pattern a workflow must not hold"),
    "tests/test_guest_userland.py": (2, "names npm and `npm ci` in comments and a pattern it checks; runs nothing"),
    "tests/test_vulncheck.py": (18, "names curl as a package, and npm as an OSV ecosystem, in fixtures"),
    "tools/vulncheck.py": (19, "names curl as its canary's package; OSV and GitHub API queries, release "
                              "notes read as text, npm tarballs checked against the lockfile's sha512, and "
                              "npm and pnpm named in its docstrings, comments and OSV queries (the ecosystem, not a command)"),
    "tests/test_zz_vision_ort_nuget.py": (2, "writes a stand-in `curl` that copies local files; downloads nothing"),
    ".github/workflows/image.yml": (1, "reads main's assurance/vulncheck.json through the GitHub contents API as "
                                       "records data for inherited mode (#6631); downloads nothing it runs"),
    "tests/test_zz_vulncheck_inherit.py": (1, "image.yml's inherited-mode curl step as fixture text it checks"),
}

# What `fetch_sites` counts. A word is split at shell quoting and punctuation and read by its basename,
# so `/usr/bin/curl`, `x=curl; $x`, `"curl"` and a `curl\` continuation are each a curl.
FETCHERS = frozenset(["curl", "wget", "aria2c"])
WORDS = re.compile(r"[@+\s'\"`$(){}\[\];|&<>=\\,]+")
NET_TEXT = re.compile(r"\burllib\.request\b|\burlopen\b|\bhttp\.client\b|\burllib3\b|\bhttpx\b|\baiohttp\b|"
                      r"\bftplib\b|\bxmlrpc\.client\b|\b(?:import|from)\s+requests\b|\brelease\s+download\b|/dev/(?:tcp|udp)/")
NET_MODULES = ("urllib.request", "urllib3", "requests", "http.client", "httpx", "aiohttp", "ftplib", "xmlrpc.client")
# Package-manager fetches their own check does not cover (CI-pin-liveness-fu2-2), deny by default (see
# tool_sites): every pip, npm, npx, pnpx, yarn or pnpm word counts, wherever it sits, unless a credit below
# reads it as a known-safe form, plus a Go setting that turns off the checksum database.
# A manager name, glued to any short-option prefix (`-mpip`, `-Iyarn`, `-Snpx`) and with any version or
# script suffix (`pip-3.12`, `pip3.12`, `yarnpkg`, `npm-cli.js`, `yarn.js`), and `corepack` itself; `WORDS`
# splits at make's `@` and `+` recipe prefixes and at `@version` (`yarn@1`, as corepack runs it).
# `pipe`, `pipx` and `npm.log` are not one.
MANAGER = re.compile(r"(?:-+[A-Za-z]*?)?(pip|npm|npx|pnpx|yarn|pnpm|corepack)(?:pkg)?(?:-?[0-9][0-9.]*|-cli)?(?:\.[cm]?js)?")
GLOB_NAMES = ("pip", "pip3", "npm", "npx", "pnpx", "yarn", "yarnpkg", "pnpm", "corepack")
PIP_READ_ONLY = frozenset(["list", "show", "freeze", "check", "hash", "help", "--version"])  # fetch nothing
PIP_NO_VALUE = frozenset(["--require-hashes", "--no-deps", "-q", "--quiet", "--no-index", "--no-cache-dir",
                          "--disable-pip-version-check", "--user", "-U", "--upgrade", "--no-build-isolation",
                          "--break-system-packages", "--only-binary=:all:", "--only-binary=:none:"])
PIP_VALUE = frozenset(["-r", "--requirement", "--only-binary"])  # each takes the next word as its value
REQ_FILE = re.compile(r"(?:[^/]*[-_.])?requirements[^/]*\.(?:txt|in)")  # the names `scanned` reads as pip requirements files
GO_UNCHECKED = re.compile(r"\bGOSUMDB=off\b|\bGONOSUMDB\b|\bGONOSUMCHECK\b|\bGOINSECURE\b|\bGOPRIVATE\b|"
                          r"\bGOFLAGS=\S*-insecure")
# Any `PIP_` variable name (CI-pin-build-isolation-fu, #6727): pip reads every `PIP_<option>` from its
# environment, and some add to the command line rather than yield to it (`PIP_REQUIREMENT` appends a
# requirements file, `PIP_CONSTRAINT`, `PIP_CONFIG_FILE`, `PIP_NO_BINARY`, `PIP_INDEX_URL`), so a credited
# hashed install could still build an sdist in isolation. Fail closed: every such word counts, wherever it
# sits (an assignment, `export`, a workflow `env:` key at any level, a `$GITHUB_ENV` line, a read), in any
# case (Windows upper-cases environment names) and with any or no suffix (`PIP_${X}`).
PIP_ENV = re.compile(r"(?<![A-Za-z0-9_])PIP_[A-Za-z0-9_]*", re.I)


SEPARATORS = r";|&(){}`<>"
QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")  # read left to right, so each span starts where shell opens one
BOUNDARY = re.compile(r"[\s#" + re.escape(SEPARATORS) + "]")


def _shifts(raw):
    """True when quote or backslash removal may move a word, command or comment boundary in this raw
    line: any backslash, a lone quote, a quoted span holding a space, a `#` or a separator, or an unquoted
    `$`, `,` or brace expansion `{x`, each of which can make words this reader does not see."""
    spans, bare = QUOTED.findall(raw), QUOTED.sub("", raw)
    return ("\\" in raw or any(BOUNDARY.search(q) for q in spans) or "'" in bare or '"' in bare
            or "$" in bare or re.search(r"\{\S|,", bare) is not None)


def _name(word):
    """The package manager a shell word names (`/usr/bin/pip3`, `-mpip`, `$n/bin/npx`, `-Iyarn`, a glob
    such as `pi[p]` or `pip*` that matches a name), else None."""
    x = word.rsplit("/", 1)[-1]
    m = MANAGER.fullmatch(x)
    if m:
        return m.group(1)
    if not re.search(r"[][*?]", x):
        return None
    # The glob as written, past a make or option prefix, or past an option letter run (`-Ipi[p]`); one with
    # under two literal characters (`*`, `[a-z]*`) is named, not counted.
    y = re.sub(r"^[-@+]+", "", x)
    k = len(re.match(r"[A-Za-z]*", y).group()) if y != x else 0
    globs = {g for g in [x] + [y[j:] for j in range(k + 1)] if len(re.sub(r"\[[^]]*\]|[*?]", "", g)) >= 2}
    return next((n for n in GLOB_NAMES for g in globs if fnmatch.fnmatchcase(n, g)), None)


def _req_file(path):
    """True when a `-r` value names a file `scanned` reads as kind "requirements": a `REQ_FILE` basename
    outside any `vendor/` directory (`scanned` skips vendored code)."""
    return REQ_FILE.fullmatch(path.rsplit("/", 1)[-1]) is not None and "vendor/" not in path


def _pip_hashed(args):
    """True when the words after `pip` are exactly `install`/`download` and options this reader knows,
    `--require-hashes` among them: no option can then take the flag as its value, and no package is named
    outside a requirements file whose hashes pip checks. `--require-hashes` does not reach the isolated
    environment pip builds an sdist in, which fetches the sdist's build backend (setuptools, hatchling …)
    unhashed (#6706), so the install must also be unable to build one there: `--no-build-isolation` (pip
    then installs no build requirement) or `--only-binary` `:all:` as its last value (no sdist is built; a
    later `--only-binary` value of `:none:` or a name list is read as reopening sdists). A requirements
    file can reopen sdists with its own `--no-binary` line; `req_sites` counts any option line in one."""
    if not args or args[0] not in ("install", "download") or "--require-hashes" not in args:
        return False
    i, isolated, sdists = 1, True, True
    while i < len(args):
        if args[i] in PIP_NO_VALUE or (re.fullmatch(r"--requirement=[^-:][^:]*", args[i])
                                       and _req_file(args[i].split("=", 1)[1])):
            isolated = isolated and args[i] != "--no-build-isolation"
            if args[i].startswith("--only-binary="):
                sdists = args[i] != "--only-binary=:all:"
            i += 1
        elif (args[i] in PIP_VALUE and i + 1 < len(args) and not args[i + 1].startswith("-")
              and (args[i] == "--only-binary" or ":" not in args[i + 1] and _req_file(args[i + 1]))):
            # A `-r` URL's hashes are the server's; a `-r` file is credited only under a name `scanned` reads
            # as kind "requirements" (`req_sites`), so a tracked one's option lines are counted.
            if args[i] == "--only-binary":
                sdists = args[i + 1] != ":all:"
            i += 2
        else:
            return False
    return not (isolated and sdists)


def _credited(words, i):
    """True when the manager word at words[i] is a known-safe form: `npm ci` with options only, a read-only
    pip verb, or a hashed pip install. A manager path handed to another command (`tar x "$n/bin/npx"`) earns
    none: `echo`, `cp`, a function, `BASH_ENV` or a PATH shim can each run it (#6549 step back)."""
    name, args = _name(words[i]), words[i + 1:]
    if re.search(r"[][*?]", words[i]) or "@" in words[i].rsplit("/", 1)[-1]:
        return False  # a glob may expand to several words; `name@version` runs through corepack
    if name == "npm":
        return args[:1] == ["ci"] and all(x.startswith("-") for x in args[1:])
    if name == "pip":
        return args[:1] and args[0] in PIP_READ_ONLY or _pip_hashed(args)
    return False


def tool_sites(line, credit=True):
    """Package-manager fetch sites in one shell line (quotes already removed). Deny by default and fail
    closed: every manager name the broad `WORDS` split finds counts (so `P=pip`, `-mpip`, `{npm,i}` and
    `npx${IFS}x` each count where written), and a site is taken back only for a whole whitespace word that
    `_credited` reads as safe. A credit is read only from words before the first one starting `#`, and none
    at all where `credit` is false (the caller found quotes, a backslash, an unquoted `$` or a brace that
    may move a boundary or expand into words this reader does not see)."""
    n = len(GO_UNCHECKED.findall(line)) + len(PIP_ENV.findall(line))
    n += sum(1 for w in WORDS.split(line) if _name(w))
    n += sum(1 for w in re.split(r"[\s;|&(){}`<>,=$]+", line) if re.search(r"[][]", w) and _name(w))  # `pi[p]`
    if credit:
        for cmd in re.split("[" + re.escape(SEPARATORS) + "]", line):
            raw = cmd.split()
            live = raw[:next((i for i, x in enumerate(raw) if x.startswith("#")), len(raw))]
            n -= sum(1 for i, x in enumerate(live) if _name(x) and _credited(live, i))
    return n


# `${X:-npm}`, `${X/#/npm}` and every other operator form, innermost first; each static piece of the operand
# is one reading.
PARAM = re.compile(r"\$\{[#!]?[A-Za-z_0-9@*?-]+([^A-Za-z_0-9{}][^{}]*)\}")
PARAM_BARE = re.compile(r"\$\{[#!]?(?:[A-Za-z_][A-Za-z_0-9]*|[0-9]+|[@*#?$!-])\}")  # `n${X}pm` runs npm with X unset
SUBST = re.compile(r"\$\(|`")
VAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])")
ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
ANSI_ESC = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|c.|.)")
ANSI_NAMED = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
              "v": "\v"}
BRACE = re.compile(r"\{([^{}]*,[^{}]*)\}|\{(-?\w)\.\.(-?\w)(?:\.\.-?[0-9]+)?\}")
EXPAND_MAX = 256


def _expansions(word):
    """The static readings of shell text, quotes removed: each static piece of a `${name<op>word}` operand
    taken, and empty, and each `{a,b}` list and `{a..c}` sequence expanded, innermost first, with empty `$()`
    and backtick pairs dropped. Each reading is kept once (`{a,a}` repeated stays linear); None past
    EXPAND_MAX readings. A value computed at run time stays unread."""
    out, seen, todo = set(), set(), []

    def push(xs):
        for x in xs:
            if x not in seen:
                seen.add(x)
                todo.append(x)
    push([re.sub(r"\$\(\s*\)|`\s*`", "", word)])
    while todo:
        w = todo.pop()
        m = PARAM.search(w) or PARAM_BARE.search(w) or BRACE.search(w)
        if not m:
            out.add(w)
        elif m.re is PARAM_BARE:
            push([w[:m.start()] + w[m.end():]])
        elif m.re is PARAM:
            # Each static piece, and empty: an unset variable, subscripted too (`n${X[0]}pm`), or under a case or
            # transform operator (`n${X~}pm`, `n${X@U}pm`) expands to nothing.
            push(w[:m.start()] + x + w[m.end():] for x in set(re.split(r"[-:=+?/#%^,@]+", m.group(1))) | {""})
        else:
            if m.group(1) is not None:
                alts = m.group(1).split(",")
            else:
                a, b = m.group(2), m.group(3)
                if re.fullmatch(r"-?[0-9]+", a) and re.fullmatch(r"-?[0-9]+", b):
                    lo, hi = sorted((int(a), int(b)))
                    alts = [str(x) for x in range(lo, min(hi, lo + EXPAND_MAX) + 1)]
                elif len(a) == len(b) == 1:
                    alts = [chr(x) for x in range(min(ord(a), ord(b)), max(ord(a), ord(b)) + 1)]
                else:
                    alts = [m.group(0)[1:-1]]
            push(w[:m.start()] + x + w[m.end():] for x in alts)
        if len(out) > EXPAND_MAX or len(seen) > 8 * EXPAND_MAX:
            return None
    return out


def _unsub(line):
    """line with every command substitution (`$(...)`, `$((...))`, a backtick pair) cut to an empty `$()`, since
    one that prints nothing (`n$(true)pm`) glues the words around it; what it held is counted on the line itself."""
    out, i = "", 0
    while i < len(line):
        m = SUBST.search(line, i)
        if not m:
            return out + line[i:]
        out += line[i:m.start()] + "$()"
        if m.group() == "`":
            j = line.find("`", m.end())
            i = len(line) if j < 0 else j + 1
            continue
        depth, i = 1, m.end()
        while i < len(line) and depth:
            depth += (line[i] == "(") - (line[i] == ")")
            i += 1
    return out


def _ansi(m):
    """A bash `$'...'` string's text with its escapes decoded, so `$'\\x6e'pm` and `n$''pm` read as npm."""
    def esc(e):
        x = e.group(1)
        if x[0] in "xuU":
            return chr(int(x[1:], 16)) if int(x[1:], 16) < 0x110000 else ""
        if x[0] in "01234567":
            return chr(int(x, 8) & 0xFF)
        if x[0] == "c":
            return chr(ord(x[1].upper()) ^ 0x40)
        return ANSI_NAMED.get(x, x)
    return ANSI_ESC.sub(esc, m.group(1)).split("\0", 1)[0]  # bash ends the string at a NUL (`n$'\\0'pm` is npm)


def _unquote(line):
    """line as shell removes quotes: `$'...'` decoded, `$"` read as `"`, and each `$name` braced first, so a
    quote removed after it (`n$X""pm`) cannot glue it to the text that follows."""
    return re.sub(r"[\"'\\]", "", VAR.sub(r"${\1}", ANSI_C.sub(_ansi, line).replace('$"', '"')))


def _named(text):
    return sum(1 for w in WORDS.split(text) if _name(w) or w.rsplit("/", 1)[-1] in FETCHERS) + len(PIP_ENV.findall(text))


def hidden_sites(line):
    """Fetcher and manager names a line (quotes removed) holds only once statically expanded (`${X:-npm}`,
    `"${X:-npm i}"`, `{n,}pm`, `cu{r,}l`, `n$()pm`): the most any reading names beyond the line as written,
    PinError where the line has more than EXPAND_MAX readings. Never credited (`_shifts` already refuses a
    credit to a line holding `$`, `,` or `{x`)."""
    line = _unsub(line)
    if not re.search(r"\{|\$\(\s*\)|`\s*`", line):
        return 0
    e = _expansions(line)
    if e is None:  # refused, not counted: a fixed count past the cap could hide a name behind it
        raise PinError("a line expands to more than %d readings: %s" % (EXPAND_MAX, line[:80]))
    return max(0, max(_named(x) for x in e) - _named(line))


def text_sites(text):
    """Fetch sites in shell-like text: a word naming a fetcher, a Python network module or a
    `release download` or a bash `/dev/tcp` path. A comment line is read too (it may sit in a quoted
    string or heredoc) but never continues to the next line, as in shell; other continuations are
    joined. Quotes and backslashes are removed, not split at, so `cu""rl` and `c\\url` read as curl."""
    n, joined, prev = 0, [], ""
    for line in text.split("\n"):
        if prev.endswith("\\") and not prev.lstrip().startswith("#"):
            joined[-1] = joined[-1][:-1] + line  # shell removes backslash-newline outright
        else:
            joined.append(line)
        prev = joined[-1]
    for line in joined:
        credit = not _shifts(line)
        line = _unquote(line)
        n += sum(1 for w in WORDS.split(line) if w.rsplit("/", 1)[-1] in FETCHERS)
        n += len(NET_TEXT.findall(line)) + tool_sites(line, credit) + hidden_sites(line)
    return n


GH_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
GH_LIT = re.compile(r"'((?:[^']|'')*)'")
GH_WORDS = re.compile(r"\b(?:true|false|null|NaN|Infinity)\b|[0-9.eE+-]+")
SPELLED = sorted(FETCHERS) + ["corepack", "npm", "npx", "pip", "pnpm", "pnpx", "yarn", "PIP_", "pip_"]


GH_NO_TEXT = re.compile(r"\b(?:hashFiles|contains|startsWith|endsWith)\(")  # return a hash or a boolean
GH_COMPARED = re.compile(r"'(?:[^']|'')*'\s*(?:==|!=|<=|>=|<|>)|(?:==|!=|<=|>=|<|>)\s*'(?:[^']|'')*'")


def _gh_rendered(expr):
    """expr with the literals that never reach its output cut: each operand of a comparison, and every
    argument of a function that returns a hash or a boolean."""
    expr = GH_COMPARED.sub(" ", expr)
    while True:
        m = GH_NO_TEXT.search(expr)
        if not m:
            return expr
        depth, j = 1, m.end()
        while j < len(expr) and depth:
            depth += (expr[j] == "(") - (expr[j] == ")")
            j += 1
        expr = expr[:m.start()] + " " + expr[j:]


def _gh_chars(expr):
    """Every character an Actions expression can render from its own text: its string literals (`\\uXXXX`
    decoded, as fromJSON reads them), its keywords and its numbers. format, join, toJSON and fromJSON can
    reorder and repeat them, so the output is read as any string of these characters; a context value
    (`github.*`, `matrix.*`) is a run-time value and is not read."""
    expr = _gh_rendered(expr)
    lits = [x.replace("''", "'") for x in GH_LIT.findall(expr)]
    lits += [chr(int(u, 16)) for x in lits for u in re.findall(r"\\u([0-9A-Fa-f]{4})", x)]
    return set("".join(lits + GH_WORDS.findall(GH_LIT.sub(" ", expr))))


def gh_sites(text):
    """Names that an Actions expression renders into a run step before shell sees it, glued to the text
    around it (`${{ 'n' }}pm`, `${{ format('{0}pm', 'n') }} i`): one site per name a line can spell with
    at least one character an expression supplies, adjacent expressions and the text between them read
    as one stretch (fail closed: any order, any repeat)."""
    if "${{" not in text:
        return 0
    # Any expression may render empty (`n${{ '' }}pm`, `n${{ github.x }}pm`): the text with every one cut.
    n = max(0, text_sites(GH_EXPR.sub("", text)) - text_sites(text))
    for line in text.split("\n"):
        if "${{" not in line:
            continue
        # The line as a pattern: a literal character, or a set the expression at that point may repeat.
        pat, i = [], 0
        for m in GH_EXPR.finditer(line):
            pat += [(c, False) for c in line[i:m.start()]] + [(frozenset(_gh_chars(m.group(1))), True)]
            i = m.end()
        pat += [(c, False) for c in line[i:]]
        for name in SPELLED:
            # States (position, used an expression); a star element may be skipped or repeated.
            def close(states):
                out, todo = set(states), list(states)
                while todo:
                    p, used = todo.pop()
                    if p < len(pat) and pat[p][1] and (p + 1, used) not in out:
                        out.add((p + 1, used))
                        todo.append((p + 1, used))
                return out
            states = close({(p, False) for p in range(len(pat) + 1)})
            for c in name:
                nxt = set()
                for p, used in states:
                    if p < len(pat):
                        e, star = pat[p]
                        if star and c in e:
                            nxt.add((p, True))
                        elif not star and e == c:
                            nxt.add((p + 1, used))
                states = close(nxt)
            n += any(used for _, used in states)
    return n


def yaml_sites(text):
    """Fetch sites in every scalar of a YAML file (run, with, env and keys alike), read from the
    composed node tree, so escapes are decoded and a duplicate key cannot hide a value. A scalar
    alias counts each place it is used, from a per-node memo, so nested aliases cost linear time."""
    import yaml  # only the repository test needs it; `live` runs without PyYAML
    memo = {}

    def count(node):
        if id(node) not in memo:
            if isinstance(node, yaml.ScalarNode):
                memo[id(node)] = text_sites(node.value) + gh_sites(node.value)
            else:
                kids = node.value if isinstance(node, yaml.SequenceNode) else [x for kv in node.value for x in kv]
                memo[id(node)] = sum(count(k) for k in kids)
        return memo[id(node)]
    return sum(count(d) for d in yaml.compose_all(text, Loader=yaml.SafeLoader))


def _str(c):
    """A str or bytes constant's text (subprocess takes bytes on POSIX), else None."""
    if isinstance(c, ast.Constant) and isinstance(c.value, (str, bytes)):
        return c.value if isinstance(c.value, str) else c.value.decode("latin-1")
    return None


def _exact(c):
    return _str(c) is not None and _str(c).rsplit("/", 1)[-1] in FETCHERS


DYN_IMPORTS = frozenset(["import_module", "__import__"])


def _net(dotted):
    """The NET_MODULES entry a dotted name is or lies under, else None."""
    return next((m for m in NET_MODULES if dotted == m or dotted.startswith(m + ".")), None)


def _dyn(node, bound):
    """The modules a call to `import_module`/`__import__` (aliased too) with a constant name may return
    (the named module and its top package, since `__import__` returns the latter), else none."""
    if not (isinstance(node, ast.Call) and node.args and _str(node.args[0]) is not None and (
            isinstance(node.func, ast.Name) and any(m.rsplit(".", 1)[-1] in DYN_IMPORTS
                                                    for m in bound.get(node.func.id, {node.func.id}))
            or isinstance(node.func, ast.Attribute) and node.func.attr in DYN_IMPORTS)):
        return set()
    name = _str(node.args[0])
    return {name, name.split(".")[0]}


def py_sites(text):
    """Fetch sites in Python: each import of a network module, each module reached by attribute
    (`import urllib` then `urllib.request.urlopen`) and not imported by name, once per file per module,
    each string that is a fetcher's name (so `c = "curl"` counts where bound), each
    `import_module`/`__import__` of a network module named by a constant, and each other fetch site in any string but a
    docstring, wherever it is passed (an aliased runner or a command held in a variable hides none)."""
    tree = ast.parse(text)
    docs = {id(d.body[0].value) for d in ast.walk(tree)
            if isinstance(d, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and d.body
            and isinstance(d.body[0], ast.Expr) and isinstance(d.body[0].value, ast.Constant)}
    if any(isinstance(x, ast.Name) and x.id == "__doc__" or isinstance(x, ast.Attribute) and x.attr == "__doc__"
           for x in ast.walk(tree)):
        docs = set()  # a file that reads a docstring as data has its docstrings counted
    bound = {}  # each name to every module an import binds it to, from a first walk, whatever the order or scope
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                bound.setdefault(a.asname or a.name.split(".")[0], set()).add(a.name if a.asname else a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            for a in node.names:
                bound.setdefault(a.asname or a.name, set()).add((node.module or "") + "." + a.name)
    n, imported, reached = 0, set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if _net(a.name):
                    n += 1
                    imported.add(_net(a.name))
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            mod = node.module or ""
            if _net(mod):
                n += 1
                imported.add(_net(mod))
            else:  # `from http import client`, `from urllib import request`
                hit = {mod + "." + a.name for a in node.names} & set(NET_MODULES)
                n += len(hit)
                imported |= hit
        elif isinstance(node, ast.Attribute):
            chain, x = [], node
            while isinstance(x, ast.Attribute):
                chain.append(x.attr)
                x = x.value
            bases = bound.get(x.id, ()) if isinstance(x, ast.Name) else _dyn(x, bound)
            reached |= {_net(".".join([m] + chain[::-1])) for m in bases} - {None}
        elif _exact(node):
            n += 1
        elif _str(node) is not None and id(node) not in docs:
            n += text_sites(_str(node))
        elif isinstance(node, ast.keyword) and node.arg and PIP_ENV.fullmatch(node.arg):
            n += 1  # `dict(PIP_REQUIREMENT=x)`, `os.environ.update(PIP_X=y)`
        if any(_net(m) for m in _dyn(node, bound)):
            n += not text_sites(_str(node.args[0]))  # `import_module("requests")`; "urllib.request" counts as text
    return n + len(reached - imported)


def scanned():
    """{repo-relative path: kind} for every file fetch_sites reads: each tracked workflow and action
    (`.github/**.yml`, `.yaml`), Python file, script (by extension or `#!` line) and pip requirements
    file (`requirements*.txt`, `.in`), bar vendored code and this reader."""
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], check=True, stdout=subprocess.PIPE).stdout
    kinds = {}
    for n in (x.decode("utf-8") for x in out.split(b"\0") if x):
        if "/vendor/" in n or n == "tools/pins.py":
            continue
        if n.startswith(".github/") and n.endswith((".yml", ".yaml")):
            kinds[n] = "yaml"
        elif n.endswith(".py"):
            kinds[n] = "python"
        elif _req_file(n):
            kinds[n] = "requirements"
        elif n.endswith((".sh", ".bash", ".mk")) or n.rsplit("/", 1)[-1] == "Makefile":
            kinds[n] = "text"
        else:
            try:
                with open(ROOT / n, "rb") as f:
                    head = f.read(128)
            except OSError:
                continue
            if head.startswith(b"#!"):
                kinds[n] = "python" if b"python" in head.split(b"\n", 1)[0] else "text"
    return kinds


REQ_HASH = re.compile(r"--hash=sha256:[0-9a-f]{64}")
# A public PEP 440 version ending in a digit, so no pin can end in an archive extension, which pip reads as a
# local file (`six==1.16.0.tar.gz`), or carry a local `+` part (Security on #6723 at 00f08902).
REQ_PIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?=="
                     r"[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?")


def req_sites(text):
    """Lines of a pip requirements file that are not a plain hashed pin. Allow by exception: a line counts
    unless it is `name==version` followed only by `--hash=sha256:<64 hex>` words. So an option line counts
    (pip reads `--no-binary`, `--index-url`, `--find-links`, `-r`, `-c`, `-e` and the rest from the file
    itself, so one can reopen sdists under a credited `--only-binary=:all:` install and so fetch an
    unhashed build backend), and so does a direct reference (a URL, a path or `name @ URL`, which pip
    builds from source whatever `--only-binary` says), a `${VAR}` that pip expands, an extra or a marker.
    A file that is not plain ASCII, that holds `coding:` or `coding=` anywhere (pip decodes by BOM or
    declaration, so a UTF-7 file can spell an option line in ASCII), or that breaks a line other than at
    `\n` (a `\r` hides a declaration from a reader that splits there), counts one more for each. Lines are read as
    pip's `preprocess` reads them: a line ending in a backslash joins the next unless it is a comment line,
    then a `#` at the start or after whitespace ends it."""
    raw = text.split("\n")
    # Fail closed on how pip decodes: a `coding[:=]` anywhere (pip reads a declaration in the first two
    # `\n` lines, which a `\r` or `\f` does not end) or a line break other than `\n` counts one more.
    n = (not text.isascii()) + bool(re.search(r"coding[:=]", text)) + bool(re.search(r"[\r\v\f\x1c-\x1e]", text))
    logical, part = [], ""
    for line in raw:
        if re.match(r"\s*#", line) or not line.endswith("\\"):
            logical.append(part + line)
            part = ""
        else:
            part += line.strip("\\")  # both ends, as pip strips it
    logical.append(part)
    for line in logical:
        words = re.sub(r"(^|\s)#.*", "", line).split()
        n += bool(words) and not (REQ_PIN.fullmatch(words[0]) and all(REQ_HASH.fullmatch(w) for w in words[1:]))
    return n


def fetch_sites(path, kind):
    """How many direct network fetches the file at path holds; a file that does not parse raises."""
    text = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    return {"yaml": yaml_sites, "python": py_sites, "text": text_sites, "requirements": req_sites}[kind](text)


class PinError(Exception):
    pass


class Pin:
    def __init__(self, path, line, sha, name, source):
        self.path, self.line, self.sha, self.name, self.source = path, line, sha, name, source

    def where(self):
        return "%s:%d" % (self.path, self.line)


def parse(path, text):
    """Every pin in a pin file's text, in order; PinError naming file:line on any other line."""
    pins, last = [], None
    for n, raw in enumerate(text.split("\n"), 1):
        if raw == "" or raw.startswith("#"):
            last = None if raw == "" else last
            continue
        f = raw.split(" ")
        f = [x for x in f if x != ""]
        git = len(f) == 3 and GIT.fullmatch(f[2]) is not None
        if len(f) != 3 or not (COMMIT if git else HEX).fullmatch(f[0]) or not NAME.fullmatch(f[1]):
            raise PinError("%s:%d: not `<sha256> <name> <source>` or `<commit> <name> git+<https url>`" % (path, n))
        sha, name, source = f
        if URL.fullmatch(source) or git:
            pass
        elif ":" in source and NAME.fullmatch(source.split(":", 1)[0]):
            parent = [p for p in pins if p.name == source.split(":", 1)[0]]
            if not parent or not URL.fullmatch(parent[0].source):
                raise PinError("%s:%d: %s is not a member of an earlier downloaded pin" % (path, n, source))
        else:
            raise PinError("%s:%d: the source is neither an https URL nor <name>:<member>" % (path, n))
        same = [p for p in pins if p.name == name]
        if same and (last is None or last.name != name or same[0].sha != sha or not URL.fullmatch(source)):
            raise PinError("%s:%d: %s is pinned again; alternatives sit on consecutive lines with one "
                           "hash" % (path, n, name))
        last = Pin(path, n, sha, name, source)
        pins.append(last)
    return pins


def load(path):
    return parse(path, pathlib.Path(path).read_text(encoding="utf-8"))


def sources(path, name):
    found = [p for p in load(path) if p.name == name]
    if not found:
        raise PinError("%s: no pin named %s" % (path, name))
    return found


def downloads(path, name):
    """sources, refused for a git pin, which git fetches and checks itself."""
    found = sources(path, name)
    if GIT.fullmatch(found[0].source):
        raise PinError("%s: %s is a git commit; fetch it with git and check rev-parse" % (found[0].where(), name))
    return found


def git_check(source, commit):
    """None when the repository serves commit (and its tag, if named, points at it), else why not."""
    m = GIT.fullmatch(source)
    with tempfile.TemporaryDirectory() as d:
        run = lambda *a: subprocess.run(["git", "-c", "init.defaultBranch=x", *a], cwd=d, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        r = run("init", "-q")
        if r.returncode == 0:
            r = run("fetch", "-q", "--depth", "1", m.group(1), commit)
        if r.returncode != 0:
            return "does not serve commit %s: %s" % (commit, r.stderr.strip()[-200:])
        got = run("rev-parse", "FETCH_HEAD").stdout.strip()
        if got != commit:
            return "served %s for commit %s" % (got, commit)
        if m.group(2):
            r = run("ls-remote", m.group(1), m.group(2), m.group(2) + "^{}")
            refs = dict(reversed(x.split("\t")) for x in r.stdout.splitlines() if "\t" in x)
            got = refs.get(m.group(2) + "^{}") or refs.get(m.group(2))
            if got != commit:
                return "%s names %s, pinned %s" % (m.group(2), got, commit)
    return None


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def attempt(url, dest):
    """One curl try: (curl's exit status, the last HTTP status or 0 for none)."""
    r = subprocess.run(CURL + ["-o", dest, url], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
    code = r.stdout[-3:]
    return r.returncode, int(code) if re.fullmatch(r"[0-9]{3}", code) else 0


def transient(rc, code):
    """True for a failure worth another try: a passing network failure (CURL_TRANSPORT, an allowlist,
    so an exit not named there is never retried), or the host saying to come back (HTTP 408, 429, any
    5xx, 618 and the like included)."""
    if rc == CURL_HTTP_ERROR:
        return code in (408, 429) or code >= 500
    return rc in CURL_TRANSPORT


def download(url, dest, bound="last"):
    """True when url's bytes reached dest. A transient failure is retried on RETRY[bound]; any other
    ends at once. It never reads the bytes: the caller's hash check does, and is never retried."""
    retries, window = RETRY[bound]
    start, wait = clock(), 1
    for n in range(retries + 1):
        rc, code = attempt(url, dest)
        if rc == 0:
            return True
        print("%s: curl exit %d, HTTP %s" % (url, rc, code or "none"), file=sys.stderr)
        if n == retries or not transient(rc, code) or clock() - start > window:
            return False
        sleep(wait)
        wait *= 2
    return False


def _put(src, dest):
    """Copies src to dest through a temporary file beside dest, so dest is whole or untouched."""
    d = os.path.dirname(os.path.abspath(dest))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".pin-")
    os.close(fd)
    try:
        shutil.copyfile(src, tmp)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _drop(path):
    try:
        os.unlink(path)
    except OSError as e:
        print("::warning::%s could not be dropped from the cache: %s" % (path, e), file=sys.stderr)


def fetch(path, name, dest):
    """Writes the pinned bytes of name to dest: from PINS_CACHE when a file there hashes to the pin,
    else from its first source that serves them (and then into PINS_CACHE)."""
    pins = downloads(path, name)
    if not URL.fullmatch(pins[0].source):
        raise PinError("%s: %s is a member, not a download; verify it after extracting" % (pins[0].where(), name))
    d = os.path.dirname(os.path.abspath(dest))
    cache = os.path.join(os.environ["PINS_CACHE"], pins[0].sha) if os.environ.get("PINS_CACHE") else None
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".pin-")
    os.close(fd)
    try:
        if cache and os.path.isfile(cache):
            shutil.copyfile(cache, tmp)  # the copy is what is hashed and delivered, not the cache file
            got = sha256(tmp)
            if got == pins[0].sha:
                os.replace(tmp, dest)
                print("%s: sha256 %s from the cache" % (name, got))
                return
            print("::warning::%s: the cached %s hashes to %s, pinned %s; dropped, fetching afresh. If this "
                  "repeats, delete the cache entry this job restored so main saves a good one (#6188)"
                  % (pins[0].where(), name, got, pins[0].sha), file=sys.stderr)
            _drop(cache)
        for i, p in enumerate(pins):
            if not download(p.source, tmp, "last" if i == len(pins) - 1 else "fallthrough"):
                print("%s: %s did not download from %s" % (p.where(), name, p.source), file=sys.stderr)
                continue
            got = sha256(tmp)
            if got != p.sha:
                # Bytes that miss the pin end the fetch: no retry or other source is asked to outvote them.
                raise PinError("%s: %s from %s hashes to %s, pinned %s" % (p.where(), name, p.source, got, p.sha))
            if cache:
                try:
                    _put(tmp, cache)
                except OSError as e:  # the cache saves time only: a failed write never fails the fetch
                    print("::warning::%s: %s not cached: %s" % (p.where(), name, e), file=sys.stderr)
            os.replace(tmp, dest)
            print("%s: sha256 %s from %s" % (name, got, p.source))
            return
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    raise PinError("%s: %s did not download from any of its %d sources" % (pins[0].where(), name, len(pins)))


def verify(path, name, file):
    want = downloads(path, name)[0].sha
    got = sha256(file)
    if got != want:
        raise PinError("%s: %s hashes to %s, pinned %s" % (sources(path, name)[0].where(), file, got, want))
    print("%s: sha256 %s (pinned)" % (name, got))


def tracked():
    """Every tracked pin file (*.pins, *.pin), repo-relative, from git's NUL-separated listing."""
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", "*.pins", "*.pin"],
                         check=True, stdout=subprocess.PIPE).stdout
    return sorted(n.decode("utf-8") for n in out.split(b"\0") if n)


MEMBER_MAX = 1 << 30  # bytes `live` reads of one zip member


def member_sha256(zpath, member):
    """sha256 of a zip member, read in blocks; PinError past MEMBER_MAX, whatever the header says."""
    h, n = hashlib.sha256(), 0
    with zipfile.ZipFile(zpath) as z, z.open(member) as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            n += len(block)
            if n > MEMBER_MAX:
                raise PinError("%s is over %d bytes" % (member, MEMBER_MAX))
            h.update(block)
    return h.hexdigest()


def live(paths, fetcher=download, git=git_check):
    """Problems, one per source that no longer serves its pinned bytes; empty when all do."""
    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        for path in paths:
            try:
                pins = load(path)
            except (PinError, OSError, UnicodeDecodeError) as e:
                problems.append("%s: unreadable: %s" % (path, e))
                continue
            got = {}  # name -> the downloaded file whose bytes matched its pin
            for i, p in enumerate(pins):
                f = os.path.join(tmp, "%d" % i)
                if GIT.fullmatch(p.source):
                    why = git(p.source, p.sha)
                    if why:
                        problems.append("%s: %s: %s %s" % (p.where(), p.name, p.source, why))
                    else:
                        print("ok %s %s %s" % (p.where(), p.name, p.source))
                    continue
                if URL.fullmatch(p.source):
                    if not fetcher(p.source, f):
                        problems.append("%s: %s no longer downloads from %s" % (p.where(), p.name, p.source))
                        continue
                    h = sha256(f)
                    if h == p.sha:
                        got.setdefault(p.name, f)
                else:
                    parent, member = p.source.split(":", 1)
                    if parent not in got:
                        # A zip that did not download or missed its pin is never opened.
                        problems.append("%s: %s: its zip %s did not download with its pinned bytes" % (p.where(), p.name, parent))
                        continue
                    try:
                        h = member_sha256(got[parent], member)
                    except (zipfile.BadZipFile, KeyError, PinError) as e:
                        problems.append("%s: %s: %s" % (p.where(), p.name, e))
                        continue
                if h != p.sha:
                    problems.append("%s: %s from %s now hashes to %s, pinned %s" % (p.where(), p.name, p.source, h, p.sha))
                else:
                    print("ok %s %s %s" % (p.where(), p.name, p.source))
    return problems


def main(argv):
    try:
        if len(argv) == 4 and argv[0] == "fetch":
            fetch(argv[1], argv[2], argv[3])
        elif len(argv) == 4 and argv[0] == "verify":
            verify(argv[1], argv[2], argv[3])
        elif len(argv) == 3 and argv[0] == "get":
            print(sources(argv[1], argv[2])[0].sha)
        elif len(argv) == 3 and argv[0] == "source":
            print(sources(argv[1], argv[2])[0].source)
        elif len(argv) == 2 and argv[0] == "names":
            print("".join(n + "\n" for n in dict.fromkeys(p.name for p in load(argv[1]))), end="")
        elif argv[:1] == ["live"]:
            if not argv[1:]:
                os.chdir(ROOT)  # names in the report are repo-relative
            paths = argv[1:] or tracked()
            problems = live(paths)
            for p in problems:
                print("::error::pin no longer live: " + p)
            return 1 if problems else 0
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except PinError as e:
        print("::error::" + str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
